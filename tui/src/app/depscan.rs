//! dep-scan beside a session: its run, what it found and the command for both.

use super::{App, BgStatus, BgTaskInfo, InitPhase};
use crate::bom::store::BomStore;
use crate::depscan::run::{self, Failure, Progress, Request};
use crate::depscan::{Assessment, INSTALL, NETWORK, PartKind, assess, kept, table};
use crate::shared::run::{Scope, scope_is_over};
use crate::views;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

/// The name of the task in the list of what runs.
pub const TASK: &str = "dep-scan";

pub const USAGE: &str = ":depscan shows the results. :depscan scan starts it, :depscan offline does so without the \
    network, :depscan fresh makes an SBOM for it, :depscan stop ends it. :depscan vulnerabilities, memory or pqc shows one part";

/// What is kept, and whether cdxgen is there to make an SBOM.
type Read = Result<(Option<Assessment>, bool), String>;

/// What is there after a run, and the SBOM when one was made.
type Outcome = Result<(Option<Assessment>, bool, Option<BomStore>), Failure>;

enum Step {
    Stage(String),
    Done(Box<Outcome>),
}

struct Job {
    /// What is started for the run, so that it can be ended without the rest of the session.
    scope: Scope,
    steps: mpsc::Receiver<Step>,
    started: Instant,
    stage: String,
    stopping: bool,
    /// The seconds that the screen was last told of.
    told: u64,
}

/// What a session has of dep-scan.
#[derive(Default)]
pub struct Depscan {
    /// The results of the last run that ended well.
    pub found: Option<Arc<Assessment>>,
    /// Why there are results that are not shown.
    pub refused: Option<String>,
    /// Why the last run of this session has no results.
    pub failed: Option<Failure>,
    /// Whether an SBOM can be made for a scan.
    pub can_renew: bool,
    job: Option<Job>,
    reading: Option<mpsc::Receiver<Read>>,
    /// The project and its reports, once the session is ready.
    place: Option<(PathBuf, PathBuf)>,
}

impl Depscan {
    pub fn is_running(&self) -> bool {
        self.job.is_some()
    }

    pub fn progress(&self) -> Option<Progress> {
        let job = self.job.as_ref()?;
        Some(Progress { stage: job.stage.clone(), seconds: job.started.elapsed().as_secs(), stopping: job.stopping })
    }

    /// What to say where there are no results to show.
    pub fn nothing(&self) -> String {
        match &self.refused {
            Some(why) => why.clone(),
            None => format!("dep-scan has not looked at this project yet. {NETWORK}"),
        }
    }
}

/// What is kept in `reports`, compared with the SBOM of the files that are shown.
fn read(boms: &[PathBuf], project: &Path, reports: &Path) -> Read {
    let kept = kept::open(reports)?;
    let found = kept.map(|kept| assess::assess(&kept, &kept::digest_of(&kept::shown_boms(boms, project, reports))));
    Ok((found, crate::bom::find_cdxgen().is_ok()))
}

impl App {
    fn note_depscan(&self, status: Option<BgStatus>) {
        if let Ok(mut tasks) = self.bg_progress.lock() {
            tasks.retain(|t| t.name != TASK);
            tasks.extend(status.map(|status| BgTaskInfo { name: TASK.into(), status }));
        }
    }

    /// The files of the SBOM that is shown.
    fn bom_files(&self) -> Vec<PathBuf> {
        self.bom_store.iter().flat_map(|b| &b.bom_files).map(|f| PathBuf::from(&f.path)).collect()
    }

    /// Read the results that are kept, and compare them with the SBOM that is shown now.
    pub(super) fn read_depscan(&mut self) {
        let Some((project, reports)) = self.depscan.place.clone() else { return };
        // Most projects have none, and then no thread is wanted.
        if reports.join(kept::FOLDER).symlink_metadata().is_err() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        let (waker, boms) = (self.waker.clone(), self.bom_files());
        self.context.spawn(move || {
            let _wake = waker.on_drop();
            let tx = tx;
            let _ = tx.send(read(&boms, &project, &reports));
        });
        self.depscan.reading = Some(rx);
    }

    /// Start dep-scan over the project. `offline` keeps it from the network, and `fresh` has an SBOM made
    /// for it in the place of the one that is there.
    pub fn start_depscan(&mut self, offline: bool, fresh: bool) -> Result<(), String> {
        if self.depscan.job.is_some() {
            return Err("dep-scan is running already".into());
        }
        if self.init_phase == InitPhase::Starting {
            return Err("the project is still being analyzed; start dep-scan after it".into());
        }
        let (project, reports) = self.depscan.place.clone().ok_or("dep-scan needs the folder with the source code. Give it with --source")?;
        let scope = Scope::default();
        let (tx, steps) = mpsc::channel();
        let over = Arc::new(AtomicBool::new(false));
        self.depscan.failed = None;
        self.note_depscan(Some(BgStatus::Running));
        self.depscan.job =
            Some(Job { scope: scope.clone(), steps, started: Instant::now(), stage: "starting".into(), stopping: false, told: 0 });

        // The time that is shown goes on, and the run ends with the session, whose scope is not the one
        // of the run.
        let (waker, clock, ends) = (self.waker.clone(), over.clone(), scope.clone());
        self.context.spawn(move || {
            let mut since = Instant::now();
            while !clock.load(Ordering::SeqCst) {
                if scope_is_over() {
                    return ends.end();
                }
                std::thread::sleep(Duration::from_millis(100));
                if since.elapsed() >= Duration::from_secs(1) {
                    since = Instant::now();
                    waker.wake();
                }
            }
        });
        let waker = self.waker.clone();
        let renews = fresh || !self.bom_store.as_ref().is_some_and(|b| b.loaded);
        let boms = self.bom_files();
        self.context.spawn(move || {
            struct Over(Arc<AtomicBool>);
            impl Drop for Over {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::SeqCst);
                }
            }
            let _wake = waker.on_drop();
            let _over = Over(over);
            let tx = tx;
            let say = |stage: &str| {
                let _ = tx.send(Step::Stage(stage.to_string()));
                waker.wake();
            };
            let request = Request { project, reports, boms, fresh, offline };
            let done = scope.run(|| run::scan(&request, &say)).and_then(|()| {
                let made = renews.then(|| crate::startup::existing_bom(&request.project, &request.reports)).filter(|b| b.loaded);
                let boms = if made.is_some() { &[] } else { &request.boms[..] };
                let (found, can_renew) = read(boms, &request.project, &request.reports)?;
                Ok((found, can_renew, made))
            });
            let _ = tx.send(Step::Done(Box::new(done)));
        });
        Ok(())
    }

    /// End the run. Results of an earlier one stay. Returns whether there was a run.
    pub fn stop_depscan(&mut self) -> bool {
        let Some(job) = &mut self.depscan.job else { return false };
        if !job.stopping {
            job.stopping = true;
            let scope = job.scope.clone();
            // The programs get a moment to end.
            self.context.spawn(move || scope.end());
        }
        true
    }

    /// Read what is kept at the start, and take what the run has to say. Returns whether something
    /// changed on the screen.
    pub(crate) fn poll_depscan(&mut self, source_root: Option<&str>, reports: &Path) -> bool {
        if self.depscan.place.is_none()
            && let Some(project) = source_root.map(PathBuf::from).filter(|p| p.is_dir())
        {
            self.depscan.place = Some((project, reports.to_path_buf()));
            self.read_depscan();
        }
        let mut changed = false;
        if let Some(read) = self.depscan.reading.as_ref().and_then(|r| r.try_recv().ok()) {
            self.depscan.reading = None;
            changed = true;
            match read {
                Ok((found, can_renew)) => {
                    self.depscan.found = found.map(Arc::new);
                    self.depscan.refused = None;
                    self.depscan.can_renew = can_renew;
                    self.renew_components();
                }
                Err(why) => (self.depscan.found, self.depscan.refused) = (None, Some(why)),
            }
        }
        let mut steps = Vec::new();
        let mut gone = false;
        if let Some(job) = &self.depscan.job {
            loop {
                match job.steps.try_recv() {
                    Ok(step) => steps.push(step),
                    Err(e) => break gone = e == mpsc::TryRecvError::Disconnected,
                }
            }
        }
        if gone && !steps.iter().any(|s| matches!(s, Step::Done(_))) {
            steps.push(Step::Done(Box::new(Err("it ended without an answer".to_string().into()))));
        }
        for step in steps {
            changed = true;
            match step {
                Step::Stage(stage) => {
                    if let Some(job) = &mut self.depscan.job {
                        job.stage = stage;
                    }
                }
                Step::Done(done) => self.end_depscan(*done),
            }
        }
        if let Some(job) = &mut self.depscan.job {
            let seconds = job.started.elapsed().as_secs();
            changed |= std::mem::replace(&mut job.told, seconds) != seconds;
        }
        changed
    }

    fn end_depscan(&mut self, done: Outcome) {
        let stopped = self.depscan.job.take().is_some_and(|j| j.stopping);
        match done {
            Ok((found, can_renew, made)) => {
                self.depscan.reading = None;
                self.depscan.can_renew = can_renew;
                self.note_depscan(Some(BgStatus::Done));
                if let Some(found) = found {
                    self.status = format!("dep-scan has looked at the project: {}", found.counts());
                    self.depscan.found = Some(Arc::new(found));
                    self.depscan.refused = None;
                }
                if let Some(made) = made {
                    self.put_bom(made);
                }
                self.renew_components();
                // A list of results that is on the screen is about the last run.
                if self.output.is_some() && self.detail_query_kind.as_deref() == Some(table::KIND) {
                    self.show_depscan(None);
                }
            }
            Err(_) if stopped => {
                self.note_depscan(None);
                self.status = "dep-scan was stopped, and what is shown is from before".into();
            }
            Err(failure) => {
                self.note_depscan(Some(BgStatus::Failed(views::one_line(&failure.why))));
                self.status = format!("dep-scan found nothing out: {}", views::one_line(&failure.why));
                self.depscan.failed = Some(failure);
            }
        }
    }

    /// Show the results in the Output panel, those of one part or of all.
    fn show_depscan(&mut self, part: Option<PartKind>) {
        self.view = None;
        match self.depscan.found.clone() {
            Some(found) => self.install_table(table::table(&found, part), Some(table::KIND.into())),
            None => {
                let how = "`:depscan scan` starts it, and `:depscan offline` does so with the database that is there.";
                let why = format!("{} {how} It is installed with `{INSTALL}`.", self.depscan.nothing());
                self.install_table(views::explanation("dep-scan", &why), None);
            }
        }
    }

    /// The details of a row of the results. Returns whether it has any.
    pub(super) fn open_depscan_row(&mut self, cells: &[crate::model::Cell]) -> bool {
        let found = self.depscan.found.clone();
        let Some(row) = found.as_deref().and_then(|f| table::row(f, cells)) else {
            self.status = "this row says why there is nothing more to show".into();
            return false;
        };
        let detail = table::detail(row, self.source_root.as_deref().map(Path::new));
        self.show_detail(detail);
        self.status = "Right goes into the detail pane".into();
        true
    }

    /// `:depscan` with what is asked of it.
    pub(super) fn depscan_command(&mut self, line: &str) {
        let asked = line.trim_start_matches(":depscan").trim();
        let part = PartKind::ALL.into_iter().find(|p| p.command() == asked);
        let (status, ok) = match asked {
            "scan" | "offline" | "fresh" | "fresh offline" => match self.start_depscan(asked.ends_with("offline"), asked.starts_with("fresh")) {
                Ok(()) if asked.ends_with("offline") => ("dep-scan runs beside the session, without the network. `:depscan stop` ends it".to_string(), true),
                Ok(()) => (format!("dep-scan runs beside the session. {NETWORK} `:depscan stop` ends it"), true),
                Err(why) => (why, false),
            },
            "stop" => match self.stop_depscan() {
                true => ("dep-scan is being stopped".into(), true),
                false => ("dep-scan does not run".into(), false),
            },
            "" => {
                self.show_depscan(None);
                (self.depscan_status(), true)
            }
            _ if part.is_some() => {
                self.show_depscan(part);
                (self.depscan_status(), true)
            }
            _ => (USAGE.into(), false),
        };
        self.status = status.lines().next().unwrap_or_default().into();
        self.repl.record(line, status, ok);
    }

    /// Where the results are from and what limits them, or what runs.
    fn depscan_status(&self) -> String {
        if let Some(progress) = self.depscan.progress() {
            return progress.text();
        }
        let mut said = Vec::new();
        if let Some(failure) = &self.depscan.failed {
            said.push(format!("The last run failed: {}.", failure.why.trim_end_matches('.')));
            said.extend(failure.said.iter().cloned());
        }
        if let Some(found) = &self.depscan.found {
            said.push(format!("{} Found: {}.", found.origin(), found.counts()));
            said.extend(found.outdated().map(String::from));
            said.extend(found.about_sbom().map(|s| match self.depscan.can_renew {
                true => format!("{s} `:depscan fresh` makes a new one first."),
                false => s.to_string(),
            }));
            said.extend(found.remarks.iter().cloned());
            said.extend(found.parts.iter().flat_map(|p| p.notes.iter().map(|n| format!("{}: {n}", p.kind.title()))));
        } else {
            said.push("there are no results of dep-scan".into());
        }
        said.join("\n")
    }
}
