//! A longer job of a session, which is one of chennai's own commands run as a process of its own.
//! It reads and writes the project as on the command line, says what it does as
//! [events](crate::events), and writes into a folder of its own below the reports of the session.
//! What it prints for a person goes into `output.log` there.

use crate::events::{self, Event, StageState};
use crate::shared::context::ProjectContext;
use crate::shared::run::{Errors, Launch, Running, Scope};
use crate::wake::Waker;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

/// The file of a run folder with what the run said.
pub const EVENTS: &str = "events.jsonl";
/// The file of a run folder with what the run printed.
pub const LOG: &str = "output.log";
/// The folder below the reports of a session that holds the folders of its workflows.
pub const RUNS: &str = "runs";
/// The atom that a session gives to a run, under a name that no analysis has.
const ATOM_COPY: &str = "session.atom";
/// How long a run has to end by itself when it is told to.
const TIME_TO_END: Duration = Duration::from_secs(10);

#[derive(Debug, Clone)]
pub enum Kind {
    Scan,
    Audit { objective: Option<String>, token_budget: Option<u64> },
    /// Fixes for one finding.
    Patch(Box<crate::agent::finding::Finding>),
    /// A question for several agents.
    Question(String),
    Bom,
}

impl Kind {
    pub fn name(&self) -> &'static str {
        match self {
            Kind::Scan => "scan",
            Kind::Audit { .. } => "audit",
            Kind::Patch(_) => "patch",
            Kind::Question(_) => "question",
            Kind::Bom => "bom",
        }
    }

    /// What tells one workflow of a list from another of its kind.
    pub fn about(&self) -> String {
        match self {
            Kind::Audit { objective: Some(objective), .. } => objective.clone(),
            Kind::Patch(finding) => format!("{} {}", finding.id, finding.title),
            Kind::Question(question) => question.clone(),
            _ => String::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Waits for another workflow to end.
    Queued,
    Running,
    /// Was told to stop, and writes what it has.
    Stopping,
    Done,
    Failed,
    Stopped,
}

impl Status {
    pub fn is_over(self) -> bool {
        matches!(self, Status::Done | Status::Failed | Status::Stopped)
    }

    pub fn words(self) -> &'static str {
        match self {
            Status::Queued => "queued",
            Status::Running => "running",
            Status::Stopping => "stopping",
            Status::Done => "done",
            Status::Failed => "failed",
            Status::Stopped => "stopped",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Stage {
    pub name: String,
    pub ended: bool,
    pub skipped: bool,
    pub findings: Option<usize>,
    pub tokens: Option<u64>,
    pub seconds: Option<f64>,
}

/// What the events of a run add up to.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Record {
    /// The kind of run, and its process, as it said at its start.
    pub workflow: String,
    pub pid: u32,
    pub stages: Vec<Stage>,
    pub message: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    /// The tokens as they are counted against a budget, which follows their price.
    pub weighted_tokens: u64,
    pub findings: usize,
    pub questions: Vec<String>,
    pub error: Option<String>,
    /// The status that the run gave as its result.
    pub result: Option<String>,
}

impl Record {
    pub fn apply(&mut self, event: Event) {
        match event {
            Event::Started { workflow, pid } => (self.workflow, self.pid) = (workflow, pid),
            Event::Stage { name, state, findings, tokens, seconds } => {
                let name = crate::views::one_line(&name);
                let stage = Stage {
                    ended: state != StageState::Started,
                    skipped: state == StageState::Skipped,
                    findings,
                    tokens,
                    seconds,
                    name,
                };
                match self.stages.iter_mut().rev().find(|s| s.name == stage.name && !s.ended) {
                    Some(open) => *open = stage,
                    None => self.stages.push(stage),
                }
            }
            Event::Progress { message } => self.message = crate::views::one_line(&message),
            Event::Usage { input_tokens, output_tokens, weighted_tokens } => {
                (self.input_tokens, self.output_tokens) = (input_tokens, output_tokens);
                self.weighted_tokens = weighted_tokens;
            }
            Event::Finding { .. } => self.findings += 1,
            Event::Question { text } => self.questions.push(crate::agent::markdown::visible(&text)),
            Event::Result { status, .. } => self.result = Some(status),
            Event::Error { message } => self.error = Some(crate::agent::markdown::visible(&message)),
        }
    }

    /// What the run does now, in a few words.
    pub fn now(&self) -> &str {
        match self.stages.iter().rev().find(|s| !s.ended) {
            Some(stage) => &stage.name,
            None => &self.message,
        }
    }

    /// The record of the run that wrote into `folder`, when one did.
    pub fn read(folder: &Path) -> Option<Record> {
        let mut text = String::new();
        let file = File::open(folder.join(EVENTS)).ok()?;
        file.take(4 << 20).read_to_string(&mut text).ok()?;
        let mut record = Record::default();
        text.lines().filter_map(events::parse).for_each(|event| record.apply(event));
        Some(record)
    }
}

/// How a run is started.
#[derive(Debug, Clone)]
pub(super) struct Command {
    pub program: PathBuf,
    /// Without the options for the events and the atom.
    pub args: Vec<std::ffi::OsString>,
    pub environment: Vec<(String, String)>,
    pub context: Arc<ProjectContext>,
}

enum Message {
    Said(Event),
    /// The exit status, or why there is none.
    Ended(Result<Option<i32>, String>),
}

/// A run that goes on.
struct Going {
    /// Closed to end the run, with all that it started.
    input: Option<ChildStdin>,
    messages: mpsc::Receiver<Message>,
    kill: Arc<AtomicBool>,
}

pub struct Workflow {
    /// Its number in the hub, by which it is named.
    pub number: u32,
    pub session: super::SessionId,
    /// The name of its session.
    pub project: String,
    pub kind: Kind,
    pub status: Status,
    /// Where its reports are, which no other run writes to.
    pub folder: PathBuf,
    pub record: Record,
    /// Whether what it made has been taken into its session.
    pub taken: bool,
    started: Option<Instant>,
    took: Option<Duration>,
    command: Command,
    scope: Scope,
    going: Option<Going>,
}

impl Workflow {
    pub(super) fn new(
        number: u32,
        session: super::SessionId,
        project: &str,
        kind: Kind,
        folder: PathBuf,
        command: Command,
    ) -> Workflow {
        Workflow {
            number,
            session,
            project: project.into(),
            kind,
            status: Status::Queued,
            folder,
            record: Record::default(),
            taken: false,
            started: None,
            took: None,
            command,
            scope: Scope::default(),
            going: None,
        }
    }

    /// The same job once more, in a folder of its own.
    pub(super) fn once_more(&self, number: u32, folder: PathBuf) -> Workflow {
        let mut command = self.command.clone();
        for arg in &mut command.args {
            if let Ok(inside) = Path::new(arg).strip_prefix(&self.folder) {
                *arg = folder.join(inside).into_os_string();
            }
        }
        Workflow::new(number, self.session, &self.project, self.kind.clone(), folder, command)
    }

    /// How long it has run.
    pub fn time(&self) -> Duration {
        self.took.or_else(|| self.started.map(|at| at.elapsed())).unwrap_or_default()
    }

    /// A few words about where it is.
    pub fn words(&self) -> String {
        let name = self.kind.name();
        match self.status {
            Status::Running if !self.record.now().is_empty() => format!("{name}: {}", self.record.now()),
            status => format!("{name} {}", status.words()),
        }
    }

    /// Start the run, with a copy of `atom` when there is one to give.
    pub(super) fn start(&mut self, atom: Option<&Path>, waker: &Waker) {
        self.started = Some(Instant::now());
        if let Err(why) = self.spawn(atom, waker) {
            self.status = Status::Failed;
            self.took = Some(Duration::ZERO);
            self.record.error = Some(crate::agent::markdown::visible(&why));
        }
    }

    fn spawn(&mut self, atom: Option<&Path>, waker: &Waker) -> Result<(), String> {
        let fail = |e: std::io::Error| format!("{}: {e}", self.folder.display());
        std::fs::create_dir_all(&self.folder).map_err(fail)?;
        let events = self.folder.join(EVENTS);
        // What an earlier attempt said is not what this one says.
        File::create(&events).map_err(fail)?;
        let log = File::create(self.folder.join(LOG)).map_err(fail)?;
        let copy = atom.map(|atom| copy_atom(atom, &self.folder.join(ATOM_COPY))).transpose()?;

        let mut launch = self.command.context.run(|| Launch::itself(&self.command.program));
        launch.args(&self.command.args).arg("--events").arg(&events);
        if let Some(copy) = &copy {
            launch.arg("--atom-copy").arg(copy);
        }
        for (name, value) in &self.command.environment {
            launch.env(name, value);
        }
        for (name, value) in crate::shared::slots::environment() {
            launch.env(name, value);
        }
        launch.stdin(Stdio::piped()).stdout(log.try_clone().map_err(fail)?).stderr(Errors::File(log));
        let mut running = self.scope.run(|| launch.spawn()).map_err(|e| format!("it could not be started: {e}"))?;

        let input = running.take_stdin();
        let (tx, messages) = mpsc::channel();
        let kill = Arc::new(AtomicBool::new(false));
        let (stop, waker) = (kill.clone(), waker.clone());
        std::thread::spawn(move || watch(running, events, &stop, &tx, &waker));
        self.going = Some(Going { input, messages, kill });
        self.status = Status::Running;
        Ok(())
    }

    /// Take what the run said. Returns whether something changed.
    pub(super) fn poll(&mut self) -> bool {
        let Some(going) = &self.going else { return false };
        let mut changed = false;
        let mut ended = None;
        loop {
            match going.messages.try_recv() {
                Ok(Message::Said(event)) => self.record.apply(event),
                Ok(Message::Ended(status)) => ended = Some(status),
                Err(mpsc::TryRecvError::Disconnected) if ended.is_none() => {
                    ended = Some(Err("it was lost".into()));
                    break;
                }
                Err(_) => break,
            }
            changed = true;
        }
        if let Some(status) = ended {
            self.end(status);
            changed = true;
        }
        changed
    }

    fn end(&mut self, exit: Result<Option<i32>, String>) {
        let asked = self.status == Status::Stopping;
        self.going = None;
        self.took = self.started.map(|at| at.elapsed());
        self.status = match exit {
            Ok(Some(0)) if !asked => Status::Done,
            _ if asked || matches!(exit, Ok(Some(130))) => Status::Stopped,
            _ => Status::Failed,
        };
        if self.status == Status::Failed && self.record.error.is_none() {
            // A run that died says nothing, so it is said for it, also for a later look.
            let message = match exit {
                Ok(Some(code)) => format!("the run ended with status {code}; its log says why"),
                Ok(None) => "the run was ended by a signal before it was done".into(),
                Err(why) => why,
            };
            let line = events::Line { v: events::VERSION, event: Event::Error { message: message.clone() } };
            let file = File::options().append(true).open(self.folder.join(EVENTS));
            if let (Ok(mut file), Ok(line)) = (file, serde_json::to_string(&line)) {
                let _ = writeln!(file, "{line}");
            }
            self.record.error = Some(message);
        }
        // The copies are as large as the atom and are of no use once the run is over.
        if self.folder.join(ATOM_COPY).is_file() {
            for copy in [ATOM_COPY, crate::bom::atom_gen::ATOM_FILENAME] {
                let copy = self.folder.join(copy);
                let _ = std::fs::remove_file(crate::bom::atom_gen::left_out_path(&copy));
                let _ = std::fs::remove_file(copy);
            }
        }
    }

    /// Ask the run to stop in order, or end it at once when it was asked already. A queued one
    /// will not run.
    pub fn stop(&mut self) {
        match (self.status, &mut self.going) {
            (Status::Queued, _) => self.status = Status::Stopped,
            (Status::Running, Some(going)) => {
                let told = going.input.as_mut().is_some_and(|input| input.write_all(b"stop\n").is_ok());
                if !told {
                    going.input = None;
                }
                self.status = Status::Stopping;
            }
            (Status::Stopping, Some(going)) => going.kill.store(true, Ordering::SeqCst),
            _ => {}
        }
    }

    /// Tell the run to end with all that it started, without a report of what it did so far.
    pub(super) fn end_now(&mut self) {
        if let Some(going) = &mut self.going {
            going.input = None;
            self.status = Status::Stopping;
        } else if self.status == Status::Queued {
            self.status = Status::Stopped;
        }
    }

    /// Wait until the run that was told to end has ended, and end it when it takes too long.
    pub(super) fn wait(&mut self) {
        let told = Instant::now();
        while let Some(going) = &self.going {
            if told.elapsed() > TIME_TO_END {
                going.kill.store(true, Ordering::SeqCst);
            }
            self.poll();
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The files of the run that a person reads, the most useful first.
    pub fn results(&self) -> Vec<PathBuf> {
        results(&self.folder)
    }
}

/// The files of the run folder `folder` that a person reads, the most useful first.
pub fn results(folder: &Path) -> Vec<PathBuf> {
    let named = |dir: &Path, fits: &dyn Fn(&str) -> bool| {
        let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_file()) && e.file_name().to_str().is_some_and(fits))
            .map(|e| e.path())
            .collect();
        found.sort();
        found
    };
    let mut files = Vec::new();
    for patches in std::fs::read_dir(folder.join("patches")).into_iter().flatten().flatten() {
        files.extend(named(&patches.path(), &|n| n.ends_with(".patch")));
        files.extend(named(&patches.path(), &|n| n == "patches.md"));
    }
    files.extend(named(folder, &|n| n.starts_with("chennai_report_") && n.ends_with(".md")));
    files.extend(named(folder, &|n| n == "report.md"));
    files.extend(named(folder, &|n| n.starts_with("sbom-") && n.ends_with(".json")));
    files.extend(named(folder, &|n| n == LOG));
    files
}

/// Copy the atom of a session, with what atom says it left out of it.
fn copy_atom(from: &Path, to: &Path) -> Result<PathBuf, String> {
    let left_out = crate::bom::atom_gen::left_out_path;
    for (from, to) in [(left_out(from), left_out(to)), (from.to_path_buf(), to.to_path_buf())] {
        if from.is_file() {
            std::fs::copy(&from, &to).map_err(|e| format!("the atom could not be copied to {}: {e}", to.display()))?;
        }
    }
    Ok(to.to_path_buf())
}

/// Send what a run says until it has ended.
fn watch(mut running: Running, events: PathBuf, kill: &AtomicBool, to: &mpsc::Sender<Message>, waker: &Waker) {
    let mut read = 0;
    let mut say_new = || {
        let mut text = String::new();
        let Ok(mut file) = File::open(&events) else { return };
        if file.seek(SeekFrom::Start(read)).is_err() || file.take(1 << 20).read_to_string(&mut text).is_err() {
            return;
        }
        // A line that is being written is read the next time.
        let Some(whole) = text.rfind('\n').map(|at| at + 1) else { return };
        read += whole as u64;
        let mut any = false;
        for event in text[..whole].lines().filter_map(events::parse) {
            any = to.send(Message::Said(event)).is_ok();
        }
        if any {
            waker.wake();
        }
    };
    let ended = loop {
        say_new();
        match running.try_wait() {
            Ok(Some(status)) => break Ok(status.code()),
            Ok(None) => {}
            Err(e) => break Err(e.to_string()),
        }
        if kill.load(Ordering::SeqCst) {
            running.kill();
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    say_new();
    let _ = to.send(Message::Ended(ended));
    waker.wake();
}
