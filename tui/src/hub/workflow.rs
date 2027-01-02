//! A longer job of a session, which is one of chennai's own commands run as a process of its own.
//! It reads and writes the project as on the command line, says what it does as
//! [events](crate::events), and writes into a folder of its own below the reports of the session.
//! What it prints for a person goes into `output.log` there.

use crate::agent::seal;
use crate::analysis::current;
use crate::events::{self, Event, StageState};
use serde::{Deserialize, Serialize};
use crate::shared::context::ProjectContext;
use crate::shared::run::{Errors, Launch, Running, Scope};
use crate::wake::Waker;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

/// The file of a run folder with what the run said.
pub const EVENTS: &str = "events.jsonl";
/// The sealed file of a run folder with what its events added up to. Only a run that has one is
/// listed later, because a project can bring a folder with made up events.
pub const RECORD: &str = "record.json";
/// Locked while the interface that started a run follows it.
pub(super) const RUNNING: &str = "running.lock";
/// The most characters of what a run was asked about that its record keeps.
const ABOUT: usize = 200;
/// The most of a record that is read.
const MAX_RECORD: u64 = 1 << 20;
/// The most stages and questions that a record holds.
const MAX_STAGES: usize = 200;
const MAX_QUESTIONS: usize = 20;
/// The file of a run folder with what the run printed.
pub const LOG: &str = "output.log";
/// The folder below the reports of a session that holds the folders of its workflows.
pub const RUNS: &str = "runs";
/// The atom that a session gives to a run, under a name that no analysis has.
const ATOM_COPY: &str = "session.atom";
/// How long a run has to end what it started once its input is closed, before it is killed.
const TIME_TO_END: Duration = Duration::from_secs(10);
/// What a run is asked to do, in the order of how much.
const STOP: u8 = 1;
const END: u8 = 2;

#[derive(Debug, Clone)]
pub enum Kind {
    Scan,
    Audit { objective: Option<String>, token_budget: Option<u64> },
    /// Fixes for one finding.
    Patch(Box<crate::agent::finding::Finding>),
    /// A question for several agents.
    Question(String),
    Bom,
    /// Of what these words name, which are those of [`crate::reviews::Target`].
    Review(String),
    /// Writing a fuzz target, or running it, which the person allowed.
    Fuzz(crate::fuzz::page::Job),
}

impl Kind {
    pub fn name(&self) -> &'static str {
        match self {
            Kind::Scan => "scan",
            Kind::Audit { .. } => "audit",
            Kind::Patch(_) => "patch",
            Kind::Question(_) => "question",
            Kind::Bom => "bom",
            Kind::Review(_) => "review",
            Kind::Fuzz(_) => "fuzz",
        }
    }

    /// What tells one workflow of a list from another of its kind.
    pub fn about(&self) -> String {
        match self {
            Kind::Audit { objective: Some(objective), .. } => objective.clone(),
            Kind::Patch(finding) => format!("{} {}", finding.id, finding.title),
            Kind::Question(question) => question.clone(),
            Kind::Review(target) if target.is_empty() => "your changes".into(),
            Kind::Review(target) => target.clone(),
            Kind::Fuzz(job) => job.about(),
            _ => String::new(),
        }
    }

    /// What it was asked about, for a list that is read later: without the id of a finding.
    pub fn subject(&self) -> String {
        let subject = match self {
            Kind::Patch(finding) => finding.title.clone(),
            other => other.about(),
        };
        crate::views::one_line(&subject).chars().take(ABOUT).collect()
    }

    /// The record of a run of this kind before it has said anything.
    fn record(&self) -> Record {
        let name = self.name().to_string();
        Record { workflow: name.clone(), kind: name, about: self.subject(), ..Default::default() }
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
    /// Ended by itself, and its report says what it did not cover.
    Partial,
    Failed,
    Stopped,
}

impl Status {
    pub fn is_over(self) -> bool {
        matches!(self, Status::Done | Status::Partial | Status::Failed | Status::Stopped)
    }

    pub fn words(self) -> &'static str {
        match self {
            Status::Queued => "queued",
            Status::Running => "running",
            Status::Stopping => "stopping",
            Status::Done => "done",
            Status::Partial => "partial",
            Status::Failed => "failed",
            Status::Stopped => "stopped",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Stage {
    pub name: String,
    pub ended: bool,
    pub skipped: bool,
    pub findings: Option<usize>,
    pub tokens: Option<u64>,
    pub seconds: Option<f64>,
}

/// What the events of a run add up to.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Record {
    /// The kind of run, and its process, as it said at its start.
    pub workflow: String,
    pub pid: u32,
    pub stages: Vec<Stage>,
    pub message: String,
    /// How much of the run is over, where it said so.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub percent: Option<u8>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    /// The tokens as they are counted against a budget, which follows their price.
    pub weighted_tokens: u64,
    pub findings: usize,
    pub questions: Vec<String>,
    pub error: Option<String>,
    /// The status that the run gave as its result.
    pub result: Option<String>,
    /// The kind of run as it was asked for, and what it was asked about: the objective, the title
    /// of the finding or the question, on one line and cut.
    pub kind: String,
    pub about: String,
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
                let room = self.stages.len() < MAX_STAGES;
                match self.stages.iter_mut().rev().find(|s| s.name == stage.name && !s.ended) {
                    Some(open) => *open = stage,
                    None if room => self.stages.push(stage),
                    None => {}
                }
            }
            Event::Progress { message, percent } => {
                self.message = crate::views::one_line(&message);
                self.percent = percent.map(|p| p.min(100)).or(self.percent);
            }
            Event::Usage { input_tokens, output_tokens, weighted_tokens } => {
                (self.input_tokens, self.output_tokens) = (input_tokens, output_tokens);
                self.weighted_tokens = weighted_tokens;
            }
            Event::Finding { .. } => self.findings += 1,
            Event::Question { text } => {
                if self.questions.len() < MAX_QUESTIONS {
                    self.questions.push(crate::agent::markdown::visible(&text));
                }
            }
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

    /// The record of the run that wrote into `folder`, when this user's chennai sealed it there.
    pub fn read(folder: &Path) -> Option<Record> {
        let file = folder.join(RECORD);
        let metadata = file.symlink_metadata().ok()?;
        if !metadata.is_file() || metadata.len() > MAX_RECORD {
            return None;
        }
        serde_json::from_str(&seal::read(&file)?).ok()
    }

    fn write_new(&self, folder: &Path) {
        if std::fs::create_dir_all(folder).is_ok()
            && let Ok(text) = serde_json::to_string(self)
        {
            // What cannot be written is not listed later, which is all that happens.
            seal::write(&folder.join(RECORD), &text).ok();
        }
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
    /// The project was analyzed again before the run, into the folder that its session reads.
    Analyzed,
    /// The exit status, or why there is none.
    Ended(Result<Option<i32>, String>),
}

/// The atom that a session has for a run.
pub(super) struct Atom {
    pub path: PathBuf,
    /// For a run that would analyze older code again: what says whether the atom is about the
    /// code as it is now.
    pub check: Option<current::Spec>,
}

/// A run that goes on.
struct Going {
    messages: mpsc::Receiver<Message>,
    /// What the run is asked to do, which its thread passes on.
    asked: Arc<AtomicU8>,
    /// The lock that tells others that the run is followed. It goes when this does.
    _running: Option<Lock>,
}

/// A locked file, which is unlocked when this goes. Closing it is not enough: a program that
/// another thread is starting at that moment has a copy of it, which would keep the lock.
pub(super) struct Lock(pub(super) std::fs::File);

impl Drop for Lock {
    fn drop(&mut self) {
        self.0.unlock().ok();
    }
}

/// A lock in `folder` for as long as it is held. A run without one is only listed as ended while
/// it still runs.
pub(super) fn running_lock(folder: &Path) -> Option<Lock> {
    let file = std::fs::File::create_new(folder.join(RUNNING)).ok()?;
    file.try_lock().ok()?;
    Some(Lock(file))
}

/// Whether an interface still follows the run of `folder`.
pub(super) fn is_followed(folder: &Path) -> bool {
    let lock = folder.join(RUNNING);
    // Only a file is opened: a pipe would hold the reading back.
    lock.symlink_metadata().is_ok_and(|m| m.is_file())
        && std::fs::File::open(lock).is_ok_and(|f| matches!(f.try_lock_shared(), Err(std::fs::TryLockError::WouldBlock)))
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
    /// Whether the analysis that its session reads was made again for it.
    pub(super) analyzed: bool,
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
        let record = kind.record();
        Workflow {
            number,
            session,
            project: project.into(),
            kind,
            status: Status::Queued,
            folder,
            record,
            taken: false,
            analyzed: false,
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

    /// Start the run, with a copy of `atom` when there is one to give. A thread compares and
    /// copies the atom, starts the program and follows it.
    pub(super) fn start(&mut self, atom: Option<Atom>, waker: &Waker) {
        self.started = Some(Instant::now());
        let (tx, messages) = mpsc::channel();
        let asked = Arc::new(AtomicU8::new(0));
        let run = Run { command: self.command.clone(), folder: self.folder.clone(), scope: self.scope.clone() };
        let (asking, waker) = (asked.clone(), waker.clone());
        self.record.write_new(&self.folder);
        let running = running_lock(&self.folder);
        std::thread::spawn(move || {
            let ended = run.go(atom, &asking, &tx, &waker);
            let _ = tx.send(Message::Ended(ended));
            waker.wake();
        });
        self.going = Some(Going { messages, asked, _running: running });
        self.status = Status::Running;
    }

    /// Take what the run said. Returns whether something changed.
    pub(super) fn poll(&mut self) -> bool {
        let Some(going) = &self.going else { return false };
        let mut changed = false;
        let mut ended = None;
        loop {
            match going.messages.try_recv() {
                Ok(Message::Said(event)) => self.record.apply(event),
                Ok(Message::Analyzed) => self.analyzed = true,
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
            Ok(Some(0)) if !asked && self.record.result.as_deref() == Some("partial") => Status::Partial,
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
        self.record.write_new(&self.folder);
        // The atoms of a run are large and of no use once it is over. The run removed the copy
        // that it was given, but not what it made from it.
        for atom in copies(&self.folder) {
            let _ = std::fs::remove_file(atom);
        }
    }

    /// Ask the run to stop in order, or end it when it was asked already. A queued one
    /// will not run.
    pub fn stop(&mut self) {
        match (self.status, &self.going) {
            (Status::Queued, _) => self.status = Status::Stopped,
            (Status::Running, Some(going)) => {
                going.asked.fetch_max(STOP, Ordering::SeqCst);
                self.status = Status::Stopping;
            }
            (Status::Stopping, Some(_)) => self.end_now(),
            _ => {}
        }
    }

    /// Tell the run to end with all that it started, without a report of what it did so far.
    pub(super) fn end_now(&mut self) {
        if let Some(going) = &self.going {
            going.asked.store(END, Ordering::SeqCst);
            self.status = Status::Stopping;
        } else if self.status == Status::Queued {
            self.status = Status::Stopped;
        }
    }

    /// Wait until the run that was told to end has ended.
    pub(super) fn wait(&mut self) {
        while self.going.is_some() {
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
    // A link could show a file that is not the run's.
    let real = |dir: &Path| dir.symlink_metadata().is_ok_and(|m| m.is_dir());
    let patches = Some(folder.join("patches")).filter(|p| real(p));
    for patches in patches.into_iter().flat_map(std::fs::read_dir).flatten().flatten() {
        if !real(&patches.path()) {
            continue;
        }
        files.extend(named(&patches.path(), &|n| n.ends_with(".patch")));
        files.extend(named(&patches.path(), &|n| n == "patches.md"));
    }
    files.extend(named(folder, &|n| n.starts_with("chennai_report_") && n.ends_with(".md")));
    files.extend(named(folder, &|n| n == "report.md"));
    files.extend(named(folder, &|n| n.starts_with("sbom-") && n.ends_with(".json")));
    files.extend(named(folder, &|n| n == LOG));
    files
}

/// The atom to give a run: the session's when it is about the code as it is, else one that is made
/// now, and none where neither can be had, so that the run analyzes for itself.
fn atom_to_give(atom: Atom, analyzed: &dyn Fn()) -> Option<PathBuf> {
    let Some(spec) = atom.check else { return Some(atom.path) };
    if spec.named_elsewhere().is_some() {
        return Some(atom.path);
    }
    let subject = spec.subject();
    match subject.state() {
        current::State::Current => Some(atom.path),
        current::State::Unknown(_) => Some(atom.path),
        current::State::Older(_) if subject.barrier().is_some() => None,
        current::State::Older(_) => {
            let _one = seal::lock_analysis(subject.reports_dir()).ok()?;
            // Another may have analyzed it while this one waited.
            if subject.state() != current::State::Current {
                subject.analyze().ok()?;
            }
            analyzed();
            Some(subject.reports_dir().join(crate::bom::atom_gen::ATOM_FILENAME))
        }
    }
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

/// What the thread of a run needs of its workflow.
struct Run {
    command: Command,
    folder: PathBuf,
    scope: Scope,
}

impl Run {
    /// Prepare, start and follow the run. Returns its exit status.
    fn go(
        self,
        atom: Option<Atom>,
        asked: &Arc<AtomicU8>,
        to: &mpsc::Sender<Message>,
        waker: &Waker,
    ) -> Result<Option<i32>, String> {
        let fail = |e: std::io::Error| format!("{}: {e}", self.folder.display());
        let events = self.folder.join(EVENTS);
        // What an earlier attempt said is not what this one says.
        File::create(&events).map_err(fail)?;
        let log = File::create(self.folder.join(LOG)).map_err(fail)?;
        let context = self.command.context.clone();
        // An analysis that is made for the run is ended with it.
        let preparing = Arc::new(AtomicBool::new(true));
        end_with(self.scope.clone(), asked.clone(), preparing.clone());
        let atom = context.run(|| self.scope.run(|| {
            atom.and_then(|atom| atom_to_give(atom, &|| drop(to.send(Message::Analyzed))))
        }));
        preparing.store(false, Ordering::SeqCst);
        if asked.load(Ordering::SeqCst) > 0 {
            return Ok(Some(130));
        }
        let copy = atom.map(|atom| copy_atom(&atom, &self.folder.join(ATOM_COPY))).transpose()?;

        let mut launch = context.run(|| Launch::itself(&self.command.program));
        launch.args(&self.command.args).arg("--events").arg(&events);
        if let Some(copy) = &copy {
            launch.arg("--atom-copy").arg(copy);
            // Removed by the next chennai when this one is killed.
            for copy in copies(&self.folder) {
                launch.unfinished(copy);
            }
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
        let status = watch(running, input, events, asked, to, waker);
        // What a run that did not end well left behind, in groups of its own.
        if !matches!(status, Ok(Some(0))) {
            crate::shared::run::sweep();
        }
        status
    }
}

/// The copies of an atom that a run folder can hold.
fn copies(folder: &Path) -> Vec<PathBuf> {
    [ATOM_COPY, crate::bom::atom_gen::ATOM_FILENAME]
        .map(|name| folder.join(name))
        .into_iter()
        .flat_map(|copy| [crate::bom::atom_gen::left_out_path(&copy), copy])
        .collect()
}

/// End what `scope` runs when the run is asked to end while it is being prepared.
fn end_with(scope: Scope, asked: Arc<AtomicU8>, preparing: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        while preparing.load(Ordering::SeqCst) {
            if asked.load(Ordering::SeqCst) > 0 {
                return scope.end();
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    });
}

/// Send what a run says until it has ended, and pass on what it is asked to do.
fn watch(
    mut running: Running,
    mut input: Option<ChildStdin>,
    events: PathBuf,
    asked: &AtomicU8,
    to: &mpsc::Sender<Message>,
    waker: &Waker,
) -> Result<Option<i32>, String> {
    let mut read = 0;
    let mut say_new = || {
        let mut text = String::new();
        if !events.symlink_metadata().is_ok_and(|m| m.is_file()) {
            return;
        }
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
    let (mut told, mut closed) = (0, None::<Instant>);
    let ended = loop {
        say_new();
        let level = asked.load(Ordering::SeqCst);
        if level > told {
            told = level;
            let stopped = level == STOP && input.as_mut().is_some_and(|input| input.write_all(b"stop\n").is_ok());
            if !stopped {
                // The run ends all that it started when its input ends.
                input = None;
                closed = Some(Instant::now());
            }
        }
        match running.try_wait() {
            Ok(Some(status)) => break Ok(status.code()),
            Ok(None) => {}
            Err(e) => break Err(e.to_string()),
        }
        if closed.is_some_and(|at| at.elapsed() > TIME_TO_END) {
            running.kill();
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    say_new();
    ended
}
