//! The view of fuzz targets and runs, for both interfaces: what is listed, what is said about a row,
//! what can be done with it, and the question before code of the project runs. Drawing it is all that
//! an interface adds.

use super::store::{self, Ask};
use super::targets::{self, Target};
use super::{NOT_ALLOWED, Run, State, Verdict, known, words};
use crate::agent::markdown::visible;
use crate::views::one_line;
use crate::wake::Waker;
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::time::Duration;

/// The most targets and runs that are listed.
const TARGETS: usize = 40;
const RUNS: usize = 30;
/// How often a run that goes on is read again.
const EVERY: Duration = Duration::from_secs(1);
/// What the view shows of the output of a failing program.
const OUTPUT: usize = 4000;

/// What an interface has chennai do with a target, as a process of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Job {
    /// Write a harness, by the model when there is one. Runs nothing of the project.
    Prepare { target: String, template: bool },
    Run { target: String, seconds: Option<u64> },
    Resume { run: String, more: Option<u64> },
    Repeat { result: String },
    Minimize { result: String },
    /// Have recon and hunters say what to fuzz. Runs nothing of the project.
    Hunt,
    /// Have a model try to disprove a result. Runs nothing of the project.
    Review { result: String },
}

impl Job {
    /// Whether code of the project runs, so that the person has to allow it.
    pub fn runs_code(&self) -> bool {
        !matches!(self, Job::Prepare { .. } | Job::Hunt | Job::Review { .. })
    }

    /// Whether it leaves a report of its run.
    pub fn reports(&self) -> bool {
        matches!(self, Job::Run { .. } | Job::Resume { .. })
    }

    /// Whether a model is asked: for a harness, and to try to disprove what a run confirms.
    pub fn asks_model(&self) -> bool {
        matches!(self, Job::Prepare { template: false, .. } | Job::Run { .. } | Job::Resume { .. } | Job::Hunt | Job::Review { .. })
    }

    /// What it is about, for a list of workflows.
    pub fn about(&self) -> String {
        match self {
            Job::Prepare { target, .. } => format!("write a harness for {target}"),
            Job::Run { target, .. } => target.clone(),
            Job::Resume { run, .. } => format!("go on with {run}"),
            Job::Repeat { result } => format!("repeat {result}"),
            Job::Minimize { result } => format!("make the input of {result} smaller"),
            Job::Hunt => "look for what to fuzz".into(),
            Job::Review { result } => format!("try to disprove {result}"),
        }
    }

    /// The arguments of chennai. They never let a harness pass that nobody has seen: an interface
    /// shows it and then notes that it was seen.
    pub fn args(&self, project: &Path) -> Vec<String> {
        let mut args: Vec<String> = vec!["fuzz".into()];
        let mut add = |words: &[&str]| args.extend(words.iter().map(|w| w.to_string()));
        match self {
            Job::Prepare { target, template } => {
                add(&["prepare", target]);
                if *template {
                    add(&["--template"]);
                }
            }
            Job::Run { target, seconds } => {
                add(&["run", target]);
                if let Some(seconds) = seconds {
                    add(&["--time", &seconds.to_string()]);
                }
            }
            Job::Resume { run, more } => {
                add(&["resume", run]);
                if let Some(more) = more {
                    add(&["--more-time", &more.to_string()]);
                }
            }
            Job::Repeat { result } => add(&["repeat", result]),
            Job::Minimize { result } => add(&["minimize", result]),
            Job::Hunt => add(&["hunt"]),
            Job::Review { result } => add(&["review", result]),
        }
        if self.runs_code() {
            add(&["--allow-fuzz"]);
        }
        add(&["--path", &project.to_string_lossy()]);
        args
    }

    /// The target that runs.
    fn target(&self, project: &Path) -> Result<String, String> {
        match self {
            Job::Prepare { target, .. } | Job::Run { target, .. } => Ok(target.clone()),
            Job::Hunt => Err("a hunt has no target".into()),
            Job::Resume { run, .. } => Ok(store::find_run(project, Some(run))?.target),
            Job::Repeat { result } | Job::Minimize { result } | Job::Review { result } => Ok(store::find_result(project, result)?.0.target),
        }
    }
}

/// What a person is asked before code of the project runs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Question {
    pub title: String,
    pub lines: Vec<String>,
    /// The files of a harness that nobody has let run yet, for the person to read.
    pub unseen: Vec<PathBuf>,
    /// The content of all files of the target when it was asked.
    digest: Option<String>,
}

pub fn question(project: &Path, job: &Job) -> Result<Question, String> {
    let name = job.target(project)?;
    let mut lines = vec![
        "This executes code of the project, in a container without a network. The project is mounted read-only.".to_string(),
        "It takes at most 2 processors, 2 GB of memory and 1 GB of disk.".to_string(),
    ];
    // A fuzz test of the project has no files of its own until it runs for the first time.
    let target = store::load(project, &name).ok();
    let unseen: Vec<PathBuf> = match &target {
        Some(target) if target.unseen => {
            lines.push(match target.writer {
                store::Writer::Model => "A model wrote this harness, and nobody has let it run yet. Read these files first:".into(),
                _ => "This harness is new or was changed since it last ran. Read these files first:".into(),
            });
            store::own_files(&target.folder)?.iter().map(|f| target.folder.join(f)).collect()
        }
        _ => Vec::new(),
    };
    Ok(Question { title: format!("Fuzz {}?", visible(&name)), lines, unseen, digest: target.map(|t| t.digest) })
}

/// Note the yes to [`question`]: the files that were shown may run. A harness that was changed in the
/// meantime is asked about again.
pub fn agree(project: &Path, job: &Job, asked: &Question) -> Result<(), String> {
    let changed = || "the harness was changed while the question was open. Look at it again".to_string();
    let Some(digest) = &asked.digest else {
        return if question(project, job)? == *asked { Ok(()) } else { Err(changed()) };
    };
    let target = store::load(project, &job.target(project)?)?;
    if target.digest != *digest {
        return Err(changed());
    }
    if asked.unseen.is_empty() { Ok(()) } else { store::accept(&target) }
}

/// Refuse a job that runs code when nobody allowed it.
pub fn check(job: &Job, allowed: bool) -> Result<(), String> {
    if job.runs_code() && !allowed { Err(NOT_ALLOWED.into()) } else { Ok(()) }
}

/// The targets and runs of a project as they were read last.
#[derive(Debug, Clone, Default)]
pub struct Data {
    pub project: PathBuf,
    pub targets: Vec<Target>,
    pub runs: Vec<Run>,
}

/// A line of the list. The numbers are places in [`Data`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Row {
    Head(&'static str),
    Said(&'static str),
    Target(usize),
    Run(usize),
    /// A result of a run.
    Result(usize, usize),
}

/// What can be done with a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    Run,
    Write,
    Template,
    Pause,
    Stop,
    Resume,
    Repeat,
    Minimize,
    Review,
    Hunt,
}

impl Act {
    pub fn words(self) -> &'static str {
        match self {
            Act::Run => "Run",
            Act::Write => "Write a harness",
            Act::Template => "Use a template",
            Act::Pause => "Pause",
            Act::Stop => "Stop and judge",
            Act::Resume => "Go on",
            Act::Repeat => "Repeat",
            Act::Minimize => "Make smaller",
            Act::Review => "Try to disprove",
            Act::Hunt => "Hunt",
        }
    }

    /// Its key in both interfaces.
    pub fn key(self) -> char {
        match self {
            Act::Run => 'r',
            Act::Write => 'w',
            Act::Template => 't',
            Act::Pause => 'p',
            Act::Stop => 's',
            Act::Resume => 'c',
            Act::Repeat => 'a',
            Act::Minimize => 'm',
            Act::Review => 'v',
            Act::Hunt => 'h',
        }
    }
}

/// What an action comes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Todo {
    Job(Job),
    /// Said to a run that goes on, which may belong to another chennai.
    Ask(String, Ask),
}

impl Data {
    /// Read everything, which can take a second. It is for a thread.
    pub fn read(project: &Path) -> Result<Data, String> {
        let targets = targets::find(project, &known::known_reach(project), None)?;
        Ok(Data { project: project.into(), targets, runs: store::runs(project) })
    }

    pub fn is_going(&self) -> bool {
        self.runs.iter().any(|r| !r.state.is_over())
    }

    pub fn rows(&self) -> Vec<Row> {
        let mut rows = Vec::new();
        if !self.runs.is_empty() {
            rows.push(Row::Head("Runs"));
        }
        let mut seen: Vec<&str> = Vec::new();
        for (at, run) in self.runs.iter().enumerate().take(RUNS) {
            rows.push(Row::Run(at));
            // The results of an older run are those of the latest or repaired, and are shown in its detail.
            // Until a run has judged what failed, those of the one before it stay.
            if !seen.contains(&run.target.as_str()) {
                rows.extend((0..run.results.len()).map(|n| Row::Result(at, n)));
                if !run.results.is_empty() || matches!(run.state, State::Done | State::Stopped) {
                    seen.push(&run.target);
                }
            }
        }
        if !self.runs.is_empty() {
            rows.push(Row::Said(words::NOT_SAFE));
        }
        rows.push(Row::Head("Targets"));
        if self.targets.is_empty() {
            rows.push(Row::Said("No function that reads input was found in a language that chennai can fuzz. A program can be one: chennai fuzz prepare --help"));
        }
        rows.extend((0..self.targets.len().min(TARGETS)).map(Row::Target));
        if self.targets.len() > TARGETS {
            rows.push(Row::Said("The others are listed by: chennai fuzz targets --all"));
        }
        rows
    }

    /// What a row stands for, which stays the same when other runs or targets come before it.
    pub fn key(&self, row: Row) -> Option<String> {
        match row {
            Row::Target(at) => self.targets.get(at).map(|t| format!("target {}", t.name)),
            Row::Run(at) => self.runs.get(at).map(|r| format!("run {}", r.id)),
            Row::Result(at, n) => self.result(at, n).map(|(r, f)| format!("result {} {}", r.id, f.id)),
            _ => None,
        }
    }

    /// The run that `before` did not have, if there is one.
    pub fn new_run(&self, before: &Data) -> Option<Row> {
        let known = |run: &Run| before.runs.iter().any(|r| r.id == run.id);
        self.runs.iter().take(RUNS).position(|run| !known(run)).map(Row::Run)
    }

    pub fn can_choose(row: Row) -> bool {
        !matches!(row, Row::Head(_) | Row::Said(_))
    }

    /// The text of a row, and what stands at its end.
    pub fn line(&self, row: Row) -> (String, String) {
        let (left, right) = match row {
            Row::Head(text) | Row::Said(text) => (text.to_string(), String::new()),
            Row::Target(at) => {
                let Some(t) = self.targets.get(at) else { return Default::default() };
                let state = match (&t.cannot, t.ready) {
                    (Some(_), _) => "cannot run",
                    (None, true) => "ready",
                    (None, false) => "no harness",
                };
                let line = t.line.map_or(String::new(), |l| format!(":{l}"));
                let name = if t.function.is_empty() { &t.name } else { &t.function };
                (format!("{name}  {state}"), format!("{}{line}", t.file))
            }
            Row::Run(at) => {
                let Some(run) = self.runs.get(at) else { return Default::default() };
                let when = chrono::DateTime::from_timestamp(run.started, 0)
                    .map_or(String::new(), |t| t.with_timezone(&chrono::Local).format("%-d %b %H:%M").to_string());
                let far = match run.state {
                    State::Running => format!(", {} %, {} inputs", words::percent(run), words::count(run.executions)),
                    _ => String::new(),
                };
                (format!("{}: {}{far}", run.target, words::summary(run)), when)
            }
            Row::Result(at, n) => {
                let Some((run, found)) = self.result(at, n) else { return Default::default() };
                let verdict = if found.verdict == Verdict::Confirmed {
                    found.review.as_ref().map_or(" (not reviewed)".into(), |r| format!(" ({})", words::reviewed(r)))
                } else { format!(" ({})", words::verdict(found.verdict)) };
                (format!("{}{verdict}", words::title(run, found)), words::where_is(found))
            }
        };
        (one_line(&left).to_string(), one_line(&right).to_string())
    }

    pub fn result(&self, run: usize, n: usize) -> Option<(&Run, &super::Found)> {
        let run = self.runs.get(run)?;
        Some((run, run.results.get(n)?))
    }

    /// Everything about a row, in lines. It is the text of `chennai fuzz show`.
    pub fn detail(&self, row: Row) -> String {
        match row {
            Row::Target(at) => self.targets.get(at).map(|t| self.about_target(t)).unwrap_or_default(),
            Row::Run(at) => self.runs.get(at).map(|r| visible(&words::run(&self.project, r))).unwrap_or_default(),
            Row::Result(at, n) => self.result(at, n).map(|(r, f)| words::whole(&self.project, r, f, OUTPUT)).unwrap_or_default(),
            _ => String::new(),
        }
    }

    fn about_target(&self, target: &Target) -> String {
        let mut out = words::target(target);
        if target.untrusted.is_none() {
            out.push_str("`chennai fuzz targets` analyzes the code and says which targets untrusted input reaches.\n");
        }
        if let Ok(ready) = store::load(&self.project, &target.name) {
            out.push_str(&format!("\nIts files in {}, which you can change:\n", ready.folder.display()));
            for file in store::own_files(&ready.folder).unwrap_or_default().iter().take(40) {
                out.push_str(&format!("  {file}\n"));
            }
            for case in ready.spec.cases.iter().take(60) {
                out.push_str(&format!("  {} {}: {}\n", if case.control { "valid" } else { "case " }, case.file, case.about));
            }
        } else if target.cannot.is_none() && !target.ready {
            out.push_str("\nIt needs a harness, which a model writes, or a template without a model. Nothing runs when it is written.\n");
        }
        let suspects = super::hunt::kept(&self.project).told(&target.file, &target.function);
        if !suspects.is_empty() {
            out.push_str(&format!("\nWhat a hunter suspects, of which nothing was run:\n{suspects}\n"));
        }
        visible(&out)
    }

    /// What can be done with a row, the most likely first.
    pub fn acts(&self, row: Row) -> Vec<Act> {
        match row {
            Row::Target(at) => match self.targets.get(at) {
                Some(t) if t.cannot.is_some() => Vec::new(),
                Some(t) if t.ready => vec![Act::Run, Act::Hunt],
                Some(_) => vec![Act::Write, Act::Template, Act::Hunt],
                None => Vec::new(),
            },
            Row::Run(at) => match self.runs.get(at).map(|r| (r.state, r.seconds < r.budget)) {
                Some((State::Paused | State::Failed, _)) | Some((State::Stopped, true)) => vec![Act::Resume, Act::Run],
                Some((state, _)) if state.is_over() => vec![Act::Run],
                Some(_) => vec![Act::Pause, Act::Stop],
                None => Vec::new(),
            },
            Row::Result(at, n) => match self.result(at, n) {
                Some((_, f)) if f.verdict == Verdict::Confirmed && f.lost.is_empty() => vec![Act::Repeat, Act::Minimize, Act::Review],
                Some((_, f)) if f.verdict == Verdict::Confirmed => vec![Act::Repeat, Act::Review],
                Some(_) => vec![Act::Repeat],
                None => Vec::new(),
            },
            _ => Vec::new(),
        }
    }

    pub fn todo(&self, row: Row, act: Act) -> Option<Todo> {
        if !self.acts(row).contains(&act) {
            return None;
        }
        let name = match row {
            Row::Target(at) => self.targets.get(at)?.name.clone(),
            Row::Run(at) => self.runs.get(at)?.target.clone(),
            Row::Result(at, n) => self.result(at, n)?.1.id.clone(),
            _ => return None,
        };
        let id = || match row {
            Row::Run(at) => self.runs.get(at).map(|r| r.id.clone()),
            _ => None,
        };
        Some(match act {
            Act::Run => Todo::Job(Job::Run { target: name, seconds: None }),
            Act::Write => Todo::Job(Job::Prepare { target: name, template: false }),
            Act::Template => Todo::Job(Job::Prepare { target: name, template: true }),
            Act::Resume => Todo::Job(Job::Resume { run: id()?, more: None }),
            Act::Repeat => Todo::Job(Job::Repeat { result: name }),
            Act::Minimize => Todo::Job(Job::Minimize { result: name }),
            Act::Hunt => Todo::Job(Job::Hunt),
            Act::Review => Todo::Job(Job::Review { result: name }),
            Act::Pause => Todo::Ask(id()?, Ask::Pause),
            Act::Stop => Todo::Ask(id()?, Ask::Stop),
        })
    }

    /// Where a row is in the code, for an editor.
    pub fn place(&self, row: Row) -> Option<(String, Option<u32>)> {
        match row {
            Row::Target(at) => self.targets.get(at).map(|t| (t.file.clone(), t.line)),
            Row::Run(at) => self.runs.get(at).map(|r| (r.file.clone(), r.line)),
            Row::Result(at, n) => {
                let place = self.result(at, n)?.1.own_place()?;
                Some((place.file.clone(), place.line))
            }
            _ => None,
        }
        .filter(|(file, _)| !file.is_empty())
    }
}

/// Pass what a person asked to a run that goes on.
pub fn ask(project: &Path, run: &str, what: Ask) -> Result<String, String> {
    let run = store::find_run(project, Some(run))?;
    if run.state.is_over() {
        return Err(format!("{} is over", run.id));
    }
    store::ask(project, &run, what)?;
    Ok(format!("{} was asked to {}", run.target, if what == Ask::Pause { "pause" } else { "stop" }))
}

/// What a view that is open gets. The reading ends when this goes.
pub struct Following {
    arrived: mpsc::Receiver<Result<Data, String>>,
    _open: Arc<()>,
}

impl Following {
    /// The latest that arrived, if anything did.
    pub fn take(&self) -> Option<Result<Data, String>> {
        self.arrived.try_iter().last()
    }
}

/// Follow the targets and runs of a project. What is sent first is everything; after that the runs are
/// read again every second, and sent when one changed.
pub fn follow(project: &Path, waker: &Waker) -> Following {
    let (tx, arrived) = mpsc::channel();
    let _open = Arc::new(());
    let open = Arc::downgrade(&_open);
    let (project, waker) = (project.to_path_buf(), waker.clone());
    std::thread::spawn(move || {
        let _wake = waker.on_drop();
        let tx = tx;
        let mut data = match Data::read(&project) {
            Ok(data) => data,
            Err(why) => return drop(tx.send(Err(why))),
        };
        let ready = |runs: &[Run]| ((store::names(&project), super::hunt::kept(&project)), serde_json::to_string(runs).unwrap_or_default());
        let mut last = ready(&data.runs);
        if tx.send(Ok(data.clone())).is_err() {
            return;
        }
        waker.wake();
        loop {
            std::thread::sleep(EVERY);
            let runs = store::runs(&project);
            let now = ready(&runs);
            if open.strong_count() == 0 {
                return;
            }
            if now == last {
                continue;
            }
            // A new harness changes which targets are ready, and a hunt their order.
            if now.0 != last.0 {
                data.targets = targets::find(&project, &known::known_reach(&project), None).unwrap_or(data.targets);
            }
            (data.runs, last) = (runs, now);
            if tx.send(Ok(data.clone())).is_err() {
                return;
            }
            waker.wake();
        }
    });
    Following { arrived, _open }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fuzz::Found;

    fn data() -> Data {
        let found = |id: &str, verdict| Found { id: id.into(), verdict, kind: "panic".into(), ..Default::default() };
        let run = |id: &str, state, results| Run { id: id.into(), target: "files".into(), state, results, budget: 9, ..Default::default() };
        let target = |name: &str, ready| Target { name: name.into(), function: name.into(), ready, ..Default::default() };
        Data {
            project: "/p".into(),
            targets: vec![target("files", true), target("header", false)],
            runs: vec![
                run("2", State::Running, vec![found("fuzz-1", Verdict::Confirmed), found("fuzz-2", Verdict::Flaky)]),
                run("1", State::Paused, vec![found("fuzz-1", Verdict::Confirmed)]),
            ],
        }
    }

    #[test]
    fn rows_and_what_can_be_done_with_them() {
        let data = data();
        let rows = data.rows();
        let results = rows.iter().filter(|r| matches!(r, Row::Result(..))).count();
        assert_eq!(results, 2, "only the latest run of a target has its results below it");
        // A run that has not judged anything yet does not hide those of the run before it.
        let mut started = data.clone();
        started.runs[0].results.clear();
        assert!(started.rows().contains(&Row::Result(1, 0)));
        let mut before = data.clone();
        before.runs.remove(0);
        assert_eq!((data.new_run(&before), data.new_run(&data)), (Some(Row::Run(0)), None));
        assert!(rows.contains(&Row::Said(words::NOT_SAFE)));
        assert_eq!(data.acts(Row::Target(1)), [Act::Write, Act::Template, Act::Hunt]);
        assert_eq!(data.acts(Row::Run(0)), [Act::Pause, Act::Stop]);
        assert_eq!(data.acts(Row::Run(1))[0], Act::Resume);
        assert_eq!(data.acts(Row::Result(0, 1)), [Act::Repeat]);
        assert_eq!(data.todo(Row::Run(0), Act::Pause), Some(Todo::Ask("2".into(), Ask::Pause)));
        assert_eq!(data.todo(Row::Target(1), Act::Run), None);
    }

    #[test]
    fn what_runs_code_needs_a_yes_and_never_accepts_a_harness_by_itself() {
        let jobs = [
            Job::Prepare { target: "a".into(), template: true },
            Job::Run { target: "a".into(), seconds: Some(5) },
            Job::Resume { run: "a".into(), more: None },
            Job::Repeat { result: "a".into() },
            Job::Minimize { result: "a".into() },
            Job::Review { result: "a".into() },
            Job::Hunt,
        ];
        for job in jobs {
            let args = job.args(Path::new("/p"));
            assert!(!args.contains(&"--accept-harness".to_string()));
            assert_eq!(args.contains(&"--allow-fuzz".to_string()), job.runs_code());
            assert_eq!(check(&job, false).is_err(), job.runs_code());
            assert!(check(&job, true).is_ok());
        }
    }

    #[test]
    fn a_harness_that_changed_while_the_question_was_open_is_not_let_through() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path();
        let spec = super::super::spec::Spec {
            name: "a".into(),
            image: "golang:1".into(),
            run: super::super::spec::Program { command: vec!["/x".into(), "{file}".into()], ..Default::default() },
            ..Default::default()
        };
        let files = vec![("harness/main.go".to_string(), b"package main".to_vec()), ("seeds/a".to_string(), b"a".to_vec())];
        let saved = super::super::prepare::save(project, &spec, &files, store::Writer::Model, false).unwrap();
        let job = Job::Run { target: "a".into(), seconds: None };
        let asked = question(project, &job).unwrap();
        assert!(asked.unseen.iter().any(|f| f.ends_with("harness/main.go")), "{asked:?}");
        agree(project, &job, &asked).unwrap();
        assert!(question(project, &job).unwrap().unseen.is_empty());
        std::fs::write(saved.folder.join("harness/main.go"), "package main // changed").unwrap();
        let again = question(project, &job).unwrap();
        assert!(!again.unseen.is_empty());
        assert!(agree(project, &job, &asked).is_err());
        // The same files with other content are not what was asked about either.
        std::fs::write(saved.folder.join("harness/main.go"), "package main // again").unwrap();
        assert!(agree(project, &job, &again).is_err());
        assert!(!question(project, &job).unwrap().unseen.is_empty());
    }
}
