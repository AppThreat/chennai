//! The scan of the rules in the background, and what its result does to the screen.

use super::{Outcome, Progress};
use crate::agent::finding::Finding;
use crate::agent::fingerprint::relative_file;
use crate::agent::record::RunRecord;
use crate::agent::threat_model::ThreatModel;
use crate::agent::triage;
use crate::agent::{AgentCtx, rate, review};
use crate::app::{App, BgStatus, Panel};
use crate::evidence::Evidence;
use crate::scan;
use crate::views::{View, one_line};
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};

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
    let (refuted, shown): (Vec<_>, Vec<_>) = findings.findings.into_iter().partition(Finding::refuted);
    let mut left_out = std::mem::take(&mut ctx.run.lock().unwrap().scan_notes);
    if !refuted.is_empty() {
        left_out.push(format!("{} finding(s) are out of scope by the project's threat model.", refuted.len()));
    }
    let shown = shown.into_iter().map(|finding| relative_steps(finding, root.as_deref())).collect();
    Ok(Outcome { findings: shown, left_out, complete })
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
            && !self.agent_active
            && (self.agent_transcript.is_empty() || self.findings.before_agent)
    }

    /// Put the findings into the Output panel.
    pub fn show_findings(&mut self) {
        if self.agent_active {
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
        if self.agent_active {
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
            _ => return waiting,
        };
        self.findings.result = None;
        self.finish_scan(result);
        true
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
        let root = source_root.map(String::from).or_else(|| self.source_root.clone());
        let engine = self.engine.clone();
        let backend = self.backend.as_ref().map(|b| b.clone_box());
        self.findings.analyzer = match (&engine, &backend) {
            (None, Some(backend)) => backend.backend_name().into(),
            _ => "atom".into(),
        };
        self.findings.root = root.as_deref().map(PathBuf::from);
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

    pub fn finish_scan(&mut self, result: Result<Outcome, String>) {
        let idle = self.output.is_none()
            && self.flows.is_none()
            && self.pending.is_none()
            && !self.agent_active
            && self.agent_transcript.is_empty();
        let from_workflows = self.from_workflows.clone();
        let result = result.map(|mut outcome| {
            crate::findings::merge_into(&mut outcome.findings, &from_workflows);
            outcome
        });
        if self.findings.refreshing {
            self.findings.refreshing = false;
            self.status = match result {
                Ok(outcome) => {
                    self.findings.renew(outcome);
                    format!("analyzed again: {}", self.findings_status())
                }
                Err(why) => {
                    let note = format!("The rules could not be applied to the new analysis: {why}. These findings are from before.");
                    self.analysis.note = Some(note.clone());
                    note
                }
            };
            return;
        }
        match result {
            Ok(outcome) => {
                self.findings.accept(outcome);
                self.status = self.findings_status();
                if !self.showing_findings() {
                    self.status.push_str("; press f to see them");
                }
                // The screen of blint is more useful than one without findings.
                if idle && self.findings.analyzer == "blint" && self.findings.all.is_empty() {
                    self.show_view(View::Signals);
                    self.status = "the rules have no findings, so this is what blint reports".into();
                }
            }
            Err(why) => {
                self.findings.open = true;
                self.findings.progress = Progress::Failed(why);
                self.status = "the rules were not applied; f shows why".into();
            }
        }
        // Without an agent the first key goes to the result. Whoever has pressed a key stays put.
        if idle && !self.touched && !(self.agent_enabled && self.focus == Panel::Repl) {
            self.focus = Panel::Output;
        }
    }

    /// Take the findings of a workflow into those of the session, with what was reviewed. Returns
    /// how many are new and how many replaced one. What was decided about a finding stays.
    pub fn merge_findings(&mut self, found: Vec<Finding>) -> (usize, usize) {
        crate::findings::merge_into(&mut self.from_workflows, &found);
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
        counts
    }

    pub fn scan_is_running(&self) -> bool {
        self.findings.progress == Progress::Running || self.findings.result.is_some()
    }

    /// Whether a request to the engine would have to wait.
    pub fn engine_is_busy(&self) -> bool {
        self.engine.as_ref().is_some_and(|e| self.scan_is_running() || e.try_lock().is_err())
    }
}
