//! The scan of the rules in the background, and what its result does to the screen.

use super::{Looked, Outcome, Progress};
use crate::agent::finding::{Finding, FindingSet, Origin};
use crate::agent::fingerprint::relative_file;
use crate::agent::record::RunRecord;
use crate::agent::threat_model::ThreatModel;
use crate::agent::triage;
use crate::agent::{AgentCtx, rate, review};
use crate::app::{App, BgStatus, Panel};
use crate::evidence::Evidence;
use crate::scan::{self, run};
use crate::views::{View, one_line};
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};

/// What [`Findings::looking`] says from when the scan of the whole project is due.
const REST: &str = "the rest of the project";

/// The scan of the whole project that follows the one of the analysis that is open.
#[derive(Default)]
pub struct Whole {
    due: bool,
    /// Whether what is shown was complete by itself, which it is not said to be while this is due.
    was_complete: bool,
    job: Option<mpsc::Receiver<Step>>,
    /// The thread asks the engine of the session.
    holds_engine: bool,
}

impl Whole {
    /// Whether its thread reads the analysis.
    pub(crate) fn is_busy(&self) -> bool {
        self.job.is_some()
    }

    pub(crate) fn is_running(&self) -> bool {
        self.due || self.job.is_some()
    }
}

enum Step {
    Looking(run::Looking),
    /// With the parts of the project that could not be analyzed.
    Done(Result<(Outcome, Vec<String>), String>),
}

/// What is said above findings of a project whose main part was not analyzed.
fn of_the_rest(missed: &[String]) -> String {
    let missed = match missed {
        [] => "The main part of this project".into(),
        missed => format!("The code in {}", one_line(&missed.join(", "))),
    };
    format!("{missed} was not analyzed. These findings are from the rest of the project and from earlier runs.")
}

/// The findings of a scan as they are shown: without those that are out of scope.
fn shown(
    findings: FindingSet,
    mut left_out: Vec<String>,
    root: Option<&str>,
    reports: Option<&Path>,
) -> (Vec<Finding>, Vec<String>) {
    let (refuted, shown): (Vec<_>, Vec<_>) = findings.findings.into_iter().partition(Finding::refuted);
    if !refuted.is_empty() {
        left_out.push(format!("{} finding(s) are out of scope by the project's threat model.", refuted.len()));
    }
    let mut shown = shown;
    if let Some(root) = root {
        crate::findings::kept::add_of_runs(Path::new(root), reports, &mut shown, &refuted, &mut left_out);
    }
    (shown.into_iter().map(|finding| relative_steps(finding, root)).collect(), left_out)
}

/// Apply the rules, and what the threat model of the project says about their findings.
fn run(ctx: &AgentCtx) -> Result<Outcome, String> {
    let root = ctx.source_root.clone();
    let read = scan::run::add_findings(ctx)?;
    let complete = scan::run::compare_files(ctx) && read;
    let threat_model = root.as_deref().map(Path::new).and_then(ThreatModel::load);
    if let Some(model) = &threat_model {
        review::apply_scope_rules(ctx, model);
    }
    triage::apply_to(ctx);
    let mut findings = std::mem::take(&mut *ctx.findings.lock().unwrap());
    rate::rate(&mut findings, threat_model.as_ref());
    let left_out = std::mem::take(&mut ctx.run.lock().unwrap().scan_notes);
    let (findings, left_out) = shown(findings, left_out, root.as_deref(), ctx.reports_dir.as_deref());
    Ok(Outcome { findings, left_out, complete })
}

/// Name the files on the path as the finding does, relative to the project.
fn relative_steps(mut finding: Finding, root: Option<&str>) -> Finding {
    for step in finding.proof.witness.iter_mut().flat_map(|w| &mut w.steps) {
        step.file = relative_file(root, &step.file);
    }
    finding
}

impl App {
    /// Whether the Output panel shows the findings.
    pub fn showing_findings(&self) -> bool {
        self.findings.open
            && self.output.is_none()
            && self.flows.is_none()
            && !self.chat_in_front()
            && (self.chat.transcript.is_empty() || self.findings.before_agent)
    }

    /// Put the findings into the Output panel.
    pub fn show_findings(&mut self) {
        if self.chat_in_front() {
            self.status = "the agent is still running; press Esc to stop it".into();
            return;
        }
        self.output = None;
        self.flows = None;
        self.detail = None;
        self.detail_focused = false;
        self.view = None;
        self.findings.open = true;
        self.findings.before_agent = true;
        self.focus = Panel::Output;
        self.status = self.findings_status();
    }

    fn findings_status(&self) -> String {
        match (&self.findings.progress, self.findings.open_count()) {
            (Progress::Done, 0) if !self.findings.all.is_empty() => "all findings are set aside".into(),
            (Progress::Done, 0) if self.findings.looking.is_some() => {
                "no findings yet, the rest of the project is still to be looked at".into()
            }
            (Progress::Done, 0) if !self.findings.complete => "no findings, but the scan is not complete".into(),
            (Progress::Done, 0) => "no findings".into(),
            (Progress::Done, n) => format!("{n} finding(s), not reviewed"),
            (Progress::Failed(_), _) => "the rules were not applied".into(),
            (Progress::Waiting | Progress::Running, _) => "the rules are being applied".into(),
        }
    }

    /// Start the scan once an analysis is open, and take its result when it is there. Returns
    /// whether the scan was started or ended.
    pub fn poll_findings(&mut self, source_root: Option<&str>, reports_dir: &Path) -> bool {
        if self.chat.active {
            // Its answer is to be seen when it is done.
            self.findings.before_agent = false;
        }
        let waiting = self.findings.progress == Progress::Waiting;
        if waiting {
            if self.engine.is_some() || self.backend.is_some() {
                self.start_scan(source_root, reports_dir);
            } else {
                let why = self.missing_analysis();
                self.finish_scan(Err(why));
            }
        }
        let result = match self.findings.result.as_ref().map(mpsc::Receiver::try_recv) {
            Some(Ok(result)) => result,
            Some(Err(mpsc::TryRecvError::Disconnected)) => {
                // The next request must not fail because the thread stopped while it had the engine.
                if let Some(engine) = &self.engine {
                    engine.clear_poison();
                }
                Err("the scan stopped unexpectedly".into())
            }
            // A scan that was started just now, or one that had no analysis to start with.
            _ => return waiting | self.poll_whole(),
        };
        self.findings.result = None;
        self.finish_scan(result);
        self.poll_whole();
        true
    }

    /// What `chennai scan` would be asked to look at for this session, when there is such a thing.
    fn whole_scan(&self) -> Option<run::Options> {
        let spec = self.analysis.spec.as_ref()?;
        // A binary has one analysis, which blint would make again.
        if spec.language.as_deref() == Some("binary") {
            return None;
        }
        let path = match &spec.atom {
            Some(atom) if spec.named_atom => atom.clone(),
            _ => spec.source.clone(),
        };
        Some(run::Options {
            path,
            source: Some(spec.source.clone()),
            engine: spec.engine.clone(),
            reports_dir: spec.named_reports.then(|| spec.reports_dir.clone()),
            ..Default::default()
        })
    }

    /// Start the scan of the whole project when its turn has come, and take what it says. Returns
    /// whether something changed.
    fn poll_whole(&mut self) -> bool {
        let mut changed = false;
        let settled = self.findings.result.is_none()
            && !self.analysis.is_running()
            && self.init_phase == crate::app::InitPhase::Ready
            && !self.bg_progress.lock().is_ok_and(|tasks| tasks.iter().any(|t| t.status == BgStatus::Running));
        if self.whole.due && self.whole.job.is_none() && settled {
            self.whole.due = false;
            match self.whole_scan() {
                Some(options) => self.start_whole(options),
                None => {
                    self.findings.looking = None;
                    self.findings.complete = self.whole.was_complete;
                }
            }
            changed = true;
        }
        while let Some(job) = &self.whole.job {
            match job.try_recv() {
                Ok(Step::Looking(run::Looking::At(part))) => self.findings.looking = Some(one_line(&part)),
                Ok(Step::Looking(run::Looking::EngineFree)) => self.whole.holds_engine = false,
                Ok(Step::Done(result)) => self.finish_whole(result),
                Err(mpsc::TryRecvError::Disconnected) => self.finish_whole(Err("the scan stopped unexpectedly".into())),
                Err(mpsc::TryRecvError::Empty) => break,
            }
            changed = true;
        }
        changed
    }

    fn start_whole(&mut self, options: run::Options) {
        let held = self.engine.clone().map(|engine| run::Held { atom: PathBuf::from(&self.atom_path), engine });
        self.whole.holds_engine = held.is_some();
        self.findings.looking = Some(REST.into());
        // Where the analyzers write when no folder is named.
        let reports = options.reports_dir.clone().or_else(|| {
            options.source.as_deref().map(crate::shared::places::reports)
        });
        // What this session could not open is left as it is: another chennai may have it.
        let failed = (self.engine.is_none() && self.backend.is_none()).then(|| match &self.findings.progress {
            Progress::Failed(why) => why.clone(),
            _ => "it could not be opened".into(),
        });
        let (tx, rx) = mpsc::channel();
        self.whole.job = Some(rx);
        let waker = self.waker.clone();
        self.context.spawn(move || {
            let _wake = waker.on_drop();
            let tx = tx;
            let say = |step| {
                let _ = tx.send(Step::Looking(step));
                waker.wake();
            };
            let found = run::for_interface(&options, held, failed.as_deref(), &say).map(|looked| {
                let root = options.source.as_deref().map(|s| s.to_string_lossy().into_owned());
                let (findings, left_out) = shown(looked.findings, looked.left_out, root.as_deref(), reports.as_deref());
                (Outcome { findings, left_out, complete: looked.complete }, looked.missed)
            });
            let _ = tx.send(Step::Done(found));
        });
    }

    fn finish_whole(&mut self, result: Result<(Outcome, Vec<String>), String>) {
        self.whole.job = None;
        self.whole.holds_engine = false;
        self.findings.looking = None;
        match result {
            Ok((mut outcome, missed)) => {
                // What was decided while the scan ran stays.
                for finding in &mut outcome.findings {
                    if let Some(old) = self.findings.all.iter().find(|f| f.fingerprint == finding.fingerprint) {
                        finding.set_triage(old.triage.clone());
                    }
                }
                let mut earlier = self.found_earlier();
                // What the rules said in a workflow and do not say of the whole project now was
                // repaired, unless this scan did not look everywhere.
                if outcome.complete {
                    earlier.retain(|f| f.origin() == Origin::Agent || outcome.findings.iter().any(|o| o.is_same(f)));
                }
                crate::findings::merge_into(&mut outcome.findings, &earlier);
                self.findings.whole = true;
                let analyzed = self.engine.is_some() || self.backend.is_some();
                if !analyzed && outcome.findings.is_empty() {
                    // Nothing was found in the rest, which says nothing about the main part: the reason
                    // why it was not analyzed stays.
                    self.findings.left_out = outcome.left_out;
                    self.findings.missed = missed;
                    return self.look_again_when_due();
                }
                self.analysis.note = (!analyzed).then(|| of_the_rest(&missed));
                if matches!(self.findings.progress, Progress::Done) {
                    self.findings.renew(outcome);
                } else {
                    self.findings.accept(outcome);
                }
                self.refresh_round();
                self.findings.missed = missed;
                self.status = self.findings_status();
            }
            // What the session says already is about all there is.
            Err(_) if matches!(self.findings.progress, Progress::Failed(_)) => {}
            Err(why) => {
                let note = format!("The rest of the project was not analyzed: {}", one_line(&why));
                self.findings.missed.push("the rest of the project".into());
                self.findings.complete = false;
                if !self.findings.left_out.contains(&note) {
                    self.findings.left_out.push(note.clone());
                }
                self.status = note;
            }
        }
        self.look_again_when_due();
    }

    /// Another analysis can come while the scan runs, which is then not over.
    fn look_again_when_due(&mut self) {
        if self.whole.due {
            self.still_to_be_looked_at();
        }
    }

    /// Why there is no analysis although all tasks of the start are done.
    fn missing_analysis(&self) -> String {
        let tasks = self.bg_progress.lock().unwrap();
        let failed = tasks.iter().filter_map(|t| match &t.status {
            BgStatus::Failed(why) if t.name != "cdxgen" => Some(format!("{} failed: {}", t.name, one_line(why))),
            _ => None,
        });
        match failed.collect::<Vec<_>>().join("; ") {
            why if !why.is_empty() => format!("{}. `chennai scan` on the same folder shows all messages of the analyzer", why.trim_end_matches('.')),
            _ if self.project_language.as_deref() == Some("binary") => "there is no blint report for this file. \
                 `blint -i <file> -o <folder of the file>` makes one, and chennai reads it at the next start"
                .into(),
            // The status says what went wrong with the engine.
            _ if !self.non_atom && !self.status.is_empty() => one_line(&self.status),
            _ => "there is no analysis of the code".into(),
        }
    }

    pub(crate) fn start_scan(&mut self, source_root: Option<&str>, reports_dir: &Path) {
        // What is shown is of the whole project, so the new analysis is looked at as part of it.
        if self.findings.refreshing && self.findings.whole && self.whole_scan().is_some() {
            self.findings.refreshing = false;
            self.still_to_be_looked_at();
            return;
        }
        let root = source_root.map(String::from).or_else(|| self.source_root.clone());
        let engine = self.engine.clone();
        let backend = self.backend.as_ref().map(|b| b.clone_box());
        self.findings.analyzer = match (&engine, &backend) {
            (None, Some(backend)) => backend.backend_name().into(),
            _ => "atom".into(),
        };
        self.findings.root = root.as_deref().map(PathBuf::from);
        self.findings.reports = Some(reports_dir.to_path_buf());
        // While an analysis takes the place of another, the findings of the old one stay.
        if !self.findings.refreshing {
            self.findings.progress = Progress::Running;
        }
        // The views and tools need the same folders.
        self.source_root = self.source_root.take().or_else(|| root.clone());
        let reports = self.deferred_reports_dir.take().unwrap_or_else(|| reports_dir.to_string_lossy().into_owned());
        self.deferred_reports_dir = Some(reports);
        let reports_dir = reports_dir.to_path_buf();
        let (tx, rx) = mpsc::channel();
        self.findings.result = Some(rx);
        let waker = self.waker.clone();
        self.context.spawn(move || {
            let _wake = waker.on_drop();
            let tx = tx;
            let evidence = Evidence::load(root.as_deref().map(Path::new), Some(&reports_dir), &[]);
            let record = RunRecord { evidence: Some(Arc::new(evidence)), ..Default::default() };
            let ctx = AgentCtx::without_model(engine, backend, root, reports_dir, record);
            let _ = tx.send(run(&ctx));
        });
    }

    /// The whole project is still to be looked at, so what is shown is not said to be all.
    fn still_to_be_looked_at(&mut self) {
        self.whole.due = true;
        self.whole.was_complete = self.findings.complete;
        self.findings.complete = false;
        self.findings.looking = Some(REST.into());
    }

    pub fn finish_scan(&mut self, result: Result<Outcome, String>) {
        let idle = self.output.is_none()
            && self.flows.is_none()
            && self.pending.is_none()
            && !self.chat.active
            && self.chat.transcript.is_empty();
        // What the whole project has is found next, where there is more than this analysis.
        let more = self.whole_scan().is_some();
        let from_workflows = self.found_earlier();
        let result = result.map(|mut outcome| {
            crate::findings::merge_into(&mut outcome.findings, &from_workflows);
            outcome
        });
        if self.findings.refreshing {
            self.findings.refreshing = false;
            self.status = match result {
                Ok(outcome) => {
                    self.findings.renew(outcome);
                    self.refresh_round();
                    if more {
                        self.still_to_be_looked_at();
                    }
                    format!("analyzed again: {}", self.findings_status())
                }
                Err(why) => {
                    let note = format!("The rules could not be applied to the new analysis: {why}. These findings are from before.");
                    self.analysis.note = Some(note.clone());
                    if more {
                        self.still_to_be_looked_at();
                    }
                    note
                }
            };
            return;
        }
        match result {
            Ok(outcome) => {
                self.findings.accept(outcome);
                self.refresh_round();
                if more {
                    self.still_to_be_looked_at();
                }
                self.status = self.findings_status();
                if !self.showing_findings() {
                    self.status.push_str("; press f to see them");
                }
                // The screen of blint is more useful than one without findings.
                if idle && !more && self.findings.analyzer == "blint" && self.findings.all.is_empty() {
                    self.show_view(View::Signals);
                    self.status = "the rules have no findings, so this is what blint reports".into();
                }
            }
            Err(why) => {
                self.findings.open = true;
                self.findings.progress = Progress::Failed(why);
                self.status = "the rules were not applied; f shows why".into();
                if more {
                    self.still_to_be_looked_at();
                }
            }
        }
        // Without an agent the first key goes to the result. Whoever has pressed a key stays put.
        if idle && !self.touched && !(self.agent_enabled && self.focus == Panel::Repl) {
            self.focus = Panel::Output;
        }
    }

    /// Take the findings of a workflow into those of the session, with what was reviewed. Returns
    /// how many are new and how many replaced one. What was decided about a finding stays.
    pub fn merge_findings(&mut self, mut found: Vec<Finding>) -> (usize, usize) {
        let mut looked = Looked::new(self.findings.root().and_then(Path::to_str), self.findings.reports.as_deref());
        // Kept with the digest that says later whether it still counts. In the list it has the one
        // that decisions are recorded with.
        let recorded: Vec<Finding> = found.iter().map(|f| crate::findings::as_recorded(f, &mut looked)).collect();
        for finding in &mut found {
            if finding.code_digest.is_none() {
                finding.code_digest = Some(triage::code_digest(finding, &mut looked.sources));
            }
        }
        crate::findings::merge_into(&mut self.from_workflows, &recorded);
        if self.scan_is_running() {
            // They are added when the scan is there.
            return (0, 0);
        }
        let mut all = std::mem::take(&mut self.findings.all);
        let counts = crate::findings::merge_into(&mut all, &found);
        let outcome = Outcome {
            findings: all,
            left_out: std::mem::take(&mut self.findings.left_out),
            complete: self.findings.complete,
        };
        self.findings.renew(outcome);
        self.refresh_round();
        counts
    }

    /// What workflows of this session reported about code that is still as it was.
    pub(crate) fn found_earlier(&self) -> Vec<Finding> {
        let mut looked = Looked::new(self.findings.root().and_then(Path::to_str), self.findings.reports.as_deref());
        let mut found = self.from_workflows.clone();
        found.retain(|f| crate::findings::still_counts(f, &mut looked));
        for finding in found.iter_mut().filter(|f| f.sink.line.is_none()) {
            finding.code_digest = Some(triage::code_digest(finding, &mut looked.sources));
        }
        found
    }

    /// Whether the findings are still being completed with those of the whole project.
    pub fn is_looking_at_more(&self) -> bool {
        self.whole.is_running()
    }

    pub fn scan_is_running(&self) -> bool {
        self.findings.progress == Progress::Running || self.findings.result.is_some()
    }

    /// Whether a request to the engine would have to wait.
    pub fn engine_is_busy(&self) -> bool {
        self.engine.as_ref().is_some_and(|e| self.scan_is_running() || self.whole.holds_engine || e.try_lock().is_err())
    }
}
