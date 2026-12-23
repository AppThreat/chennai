//! The findings of the rules in the interface: the scan in the background, which finding and which
//! step of its path is chosen, and the code around that step.

use crate::agent::finding::{Finding, Location, Severity};
use crate::agent::fingerprint::relative_file;
use crate::agent::record::RunRecord;
use crate::agent::shell::confine_path;
use crate::agent::threat_model::ThreatModel;
use crate::agent::{AgentCtx, rate, review};
use crate::app::{App, BgStatus, ListState, Panel, contains};
use crate::evidence::Evidence;
use crate::scan::{self, rules};
use crate::views::{View, one_line, wrap};
use ratatui::layout::Rect;
use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::thread;

/// Larger files are not shown.
const MAX_FILE: u64 = 2 * 1024 * 1024;
/// The most characters of a line of code.
const MAX_LINE: usize = 400;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Progress {
    /// No analysis is open yet.
    #[default]
    Waiting,
    Running,
    Done,
    /// The rules could not be applied, and why.
    Failed(String),
}

/// The part of the view that the arrow keys move in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Pane {
    #[default]
    List,
    Path,
    Code,
}

/// What the background thread sends.
#[derive(Default)]
pub struct Outcome {
    /// Without those that the threat model puts out of scope.
    pub findings: Vec<Finding>,
    /// What was not reported and not looked at, in sentences.
    pub left_out: Vec<String>,
    pub complete: bool,
}

/// The code of one file, or why it is not shown.
pub struct Code {
    pub file: String,
    pub lines: Result<Vec<String>, String>,
}

/// One entry in the list of places: a step of the path, or another place that input comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    pub role: &'static str,
    pub file: String,
    pub line: Option<u32>,
    pub method: String,
    pub code: String,
}

/// The state of the findings view.
#[derive(Default)]
pub struct Findings {
    pub progress: Progress,
    /// The findings, those with the same call next to each other.
    pub all: Vec<Finding>,
    pub left_out: Vec<String>,
    pub complete: bool,
    /// The name of the analyzer whose paths were looked at.
    pub analyzer: String,
    /// Whether the view is to be shown when no other result is.
    pub open: bool,
    /// Whether the view is shown although a finished answer of the agent is there.
    pub before_agent: bool,
    pub pane: Pane,
    /// Indexes `all`. One more entry at the end stands for what was left out.
    pub list: ListState,
    /// Indexes the places of the chosen finding.
    pub places: ListState,
    /// The finding that `places` belongs to.
    chosen: Option<usize>,
    /// How far the code is scrolled away from the chosen step.
    pub code_offset: isize,
    pub code: Option<Code>,
    /// The first line shown of the list, which has headings between the findings.
    pub list_top: usize,
    pub list_area: Option<Rect>,
    /// The screen rows of the findings.
    pub list_rows: Vec<(u16, usize)>,
    pub path_area: Option<Rect>,
    /// The screen rows of the places.
    pub path_rows: Vec<(u16, usize)>,
    pub code_area: Option<Rect>,
    root: Option<PathBuf>,
    result: Option<mpsc::Receiver<Result<Outcome, String>>>,
}

impl Findings {
    /// Whether the last entry of the list is about what was left out.
    pub fn has_notes(&self) -> bool {
        !self.all.is_empty() && !(self.left_out.is_empty() && self.complete)
    }

    pub fn entries(&self) -> usize {
        self.all.len() + usize::from(self.has_notes())
    }

    /// Whether the arrow keys scroll text: the code, or what is said when there are no findings.
    pub fn scrolls_text(&self) -> bool {
        self.pane == Pane::Code || self.all.is_empty()
    }

    pub fn selected(&self) -> Option<&Finding> {
        self.all.get(self.list.selected)
    }

    /// Where the path of the chosen finding goes, and where else input comes from.
    pub fn places_of_selected(&self) -> Vec<Place> {
        self.selected().map(places).unwrap_or_default()
    }

    /// Start at the dangerous call when another finding was chosen.
    fn follow(&mut self) {
        if self.chosen != Some(self.list.selected) {
            let places = self.places_of_selected();
            let end = places.iter().position(|p| p.role == "sink").unwrap_or(0);
            self.places = ListState { selected: end, visible: self.places.visible, ..Default::default() };
            self.chosen = Some(self.list.selected);
            self.code_offset = 0;
        }
    }

    /// Read the file of the chosen step, unless it is already there.
    pub fn load_code(&mut self) -> Option<Place> {
        self.follow();
        let place = self.places_of_selected().into_iter().nth(self.places.selected)?;
        if self.code.as_ref().is_none_or(|c| c.file != place.file) {
            let lines = match &self.root {
                Some(root) => read_code(root, &place.file),
                None => Err("The folder with the source code is not known. Give it with --source.".into()),
            };
            self.code = Some(Code { file: place.file.clone(), lines });
        }
        Some(place)
    }

    /// What the rules looked for, in words.
    pub fn looked_for(&self) -> String {
        let kinds: BTreeSet<&str> = rules::RULES.iter().map(|r| r.reaches).collect();
        kinds.into_iter().collect::<Vec<_>>().join(", ")
    }

    fn accept(&mut self, outcome: Outcome) {
        let analyzer = std::mem::take(&mut self.analyzer);
        *self = Findings {
            progress: Progress::Done,
            all: by_call(outcome.findings),
            left_out: outcome.left_out,
            complete: outcome.complete,
            analyzer,
            open: true,
            root: self.root.take(),
            ..Default::default()
        };
    }
}

/// Findings at the same call next to each other, in the order of the most important of each call.
fn by_call(findings: Vec<Finding>) -> Vec<Finding> {
    let mut groups: Vec<Vec<Finding>> = Vec::new();
    for finding in findings {
        match groups.iter_mut().find(|g| same_call(&g[0], &finding)) {
            Some(group) => group.push(finding),
            None => groups.push(vec![finding]),
        }
    }
    groups.into_iter().flatten().collect()
}

pub fn same_call(a: &Finding, b: &Finding) -> bool {
    a.sink.file == b.sink.file && a.sink.line == b.sink.line
}

fn places(finding: &Finding) -> Vec<Place> {
    let at = |role, l: &Location| Place {
        role,
        file: l.file.clone(),
        line: l.line,
        method: String::new(),
        code: l.tag.clone().unwrap_or_default(),
    };
    let steps = finding.proof.witness.as_ref().map(|w| w.steps.as_slice()).unwrap_or_default();
    let mut places: Vec<Place> = steps
        .iter()
        .enumerate()
        .map(|(i, s)| Place {
            role: match i {
                i if i + 1 == steps.len() => "sink",
                0 => "source",
                _ => "step",
            },
            file: s.file.clone(),
            line: s.line,
            method: s.method.clone(),
            code: s.code.clone(),
        })
        .collect();
    if places.is_empty() {
        places = vec![at("source", &finding.source), at("sink", &finding.sink)];
    }
    places.extend(finding.other_sources.iter().map(|s| at("also from", s)));
    places
}

/// The lines of a file inside `root`, without control characters.
fn read_code(root: &Path, file: &str) -> Result<Vec<String>, String> {
    if file.is_empty() {
        return Err("The analyzer names no file for this step.".into());
    }
    if !root.join(file).exists() {
        return Err("The file is not in the project folder.".into());
    }
    let path = confine_path(root, file)
        .map_err(|_| "The file is outside the project folder, so it is not read.".to_string())?;
    let cannot = |e: std::io::Error| format!("The file could not be read: {e}.");
    let metadata = path.metadata().map_err(cannot)?;
    if !metadata.is_file() {
        return Err("This is not a file.".into());
    }
    if metadata.len() > MAX_FILE {
        return Err(format!("The file is larger than {} MiB, so it is not shown.", MAX_FILE / 1024 / 1024));
    }
    let mut bytes = Vec::new();
    // The file may grow after its size was asked for.
    std::fs::File::open(&path).and_then(|f| f.take(MAX_FILE).read_to_end(&mut bytes)).map_err(cannot)?;
    Ok(String::from_utf8_lossy(&bytes).split('\n').map(code_line).collect())
}

fn code_line(line: &str) -> String {
    let cut = line.trim_end_matches('\r').char_indices().nth(MAX_LINE).map_or(line.len(), |(at, _)| at);
    one_line(&line[..cut].trim_end_matches('\r').replace('\t', "    "))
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
    /// The finding that is chosen in the findings view, for what acts on one.
    pub fn selected_finding(&self) -> Option<&Finding> {
        self.findings.selected()
    }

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
            self.status = "the agent is still running; press c to stop it".into();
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
        match (&self.findings.progress, self.findings.all.len()) {
            (Progress::Done, 0) if !self.findings.complete => "no findings, but the scan is not complete".into(),
            (Progress::Done, 0) => "no findings".into(),
            (Progress::Done, n) => format!("{n} finding(s), not reviewed"),
            (Progress::Failed(_), _) => "the rules were not applied".into(),
            (Progress::Waiting | Progress::Running, _) => "the rules are being applied".into(),
        }
    }

    /// Start the scan once an analysis is open, and take its result when it is there. The event
    /// loop calls this for every frame.
    pub fn poll_findings(&mut self, source_root: Option<&str>, reports_dir: &Path) {
        if self.agent_active {
            // Its answer is to be seen when it is done.
            self.findings.before_agent = false;
        }
        if self.findings.progress == Progress::Waiting {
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
            _ => return,
        };
        self.findings.result = None;
        self.finish_scan(result);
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

    fn start_scan(&mut self, source_root: Option<&str>, reports_dir: &Path) {
        let root = source_root.map(String::from).or_else(|| self.source_root.clone());
        let engine = self.engine.clone();
        let backend = self.backend.as_ref().map(|b| b.clone_box());
        self.findings.analyzer = match (&engine, &backend) {
            (None, Some(backend)) => backend.backend_name().into(),
            _ => "atom".into(),
        };
        self.findings.root = root.as_deref().map(PathBuf::from);
        self.findings.progress = Progress::Running;
        // The views and tools need the same folders.
        self.source_root = self.source_root.take().or_else(|| root.clone());
        let reports = self.deferred_reports_dir.take().unwrap_or_else(|| reports_dir.to_string_lossy().into_owned());
        self.deferred_reports_dir = Some(reports);
        let reports_dir = reports_dir.to_path_buf();
        let (tx, rx) = mpsc::channel();
        self.findings.result = Some(rx);
        thread::spawn(move || {
            let evidence = Evidence::load(root.as_deref().map(Path::new), Some(&reports_dir), &[]);
            let record = RunRecord { evidence: Some(Arc::new(evidence)), ..Default::default() };
            let ctx = AgentCtx::without_model(engine, backend, root, reports_dir, record);
            let _ = tx.send(run(&ctx));
        });
    }

    pub(crate) fn finish_scan(&mut self, result: Result<Outcome, String>) {
        let idle = self.output.is_none()
            && self.flows.is_none()
            && self.pending.is_none()
            && !self.agent_active
            && self.agent_transcript.is_empty();
        match result {
            Ok(outcome) => {
                self.findings.accept(outcome);
                self.status = self.findings_status();
                if !self.showing_findings() {
                    self.status.push_str("; press f to see them");
                }
            }
            Err(why) => {
                self.findings.open = true;
                self.findings.progress = Progress::Failed(why);
                self.status = "the rules were not applied; f shows why".into();
                // What blint reports by itself is more useful than the reason why there are no flows.
                if idle && self.findings.analyzer == "blint" {
                    self.show_view(View::Signals);
                    self.status = "blint lists no data flows for the rules, so this is what blint reports".into();
                }
            }
        }
        // Without an agent the first key goes to the result. Whoever has pressed a key stays put.
        if idle && !self.touched && !(self.agent_enabled && self.focus == Panel::Repl) {
            self.focus = Panel::Output;
        }
    }

    pub fn scan_is_running(&self) -> bool {
        self.findings.progress == Progress::Running
    }

    /// Whether a request to the engine would have to wait.
    pub fn engine_is_busy(&self) -> bool {
        self.engine.as_ref().is_some_and(|e| self.scan_is_running() || e.try_lock().is_err())
    }

    /// The list that the arrow keys move in, or none for the code, which only scrolls.
    pub fn findings_list(&mut self) -> Option<(&mut ListState, usize)> {
        self.findings.follow();
        let places = self.findings.places_of_selected().len();
        self.findings.code_offset = 0;
        match self.findings.pane {
            Pane::List => {
                let entries = self.findings.entries();
                Some((&mut self.findings.list, entries))
            }
            Pane::Path => Some((&mut self.findings.places, places)),
            Pane::Code => None,
        }
    }

    /// Go from the list to the path and on to the code.
    pub fn next_pane(&mut self) {
        self.findings.pane = match self.findings.pane {
            _ if self.findings.all.is_empty() => return,
            Pane::List if self.selected_finding().is_some() => Pane::Path,
            _ => Pane::Code,
        };
    }

    /// Go back towards the list. What was left out has no path between it and the list.
    pub fn previous_pane(&mut self) {
        self.findings.pane = match self.findings.pane {
            Pane::Code if self.selected_finding().is_some() => Pane::Path,
            _ => Pane::List,
        };
    }

    /// Choose another step of the path without leaving the pane.
    pub fn move_step(&mut self, down: bool) {
        self.findings.follow();
        self.findings.code_offset = 0;
        let places = self.findings.places_of_selected().len();
        if down { self.findings.places.down(places) } else { self.findings.places.up() }
    }

    pub fn scroll_code(&mut self, lines: isize) {
        self.findings.code_offset += lines;
    }

    /// Handle a click in the findings view. Returns whether it was in one of its panes.
    pub fn click_findings(&mut self, col: u16, row: u16) -> bool {
        if !self.showing_findings() {
            return false;
        }
        let inside = |area: Option<Rect>| area.is_some_and(|a| contains(&a, col, row));
        let entry = |rows: &[(u16, usize)]| rows.iter().find(|(y, _)| *y == row).map(|(_, i)| *i);
        if inside(self.findings.list_area) {
            self.findings.pane = Pane::List;
            if let Some(i) = entry(&self.findings.list_rows) {
                self.findings.list.select(i, self.findings.entries());
            }
        } else if inside(self.findings.path_area) {
            self.findings.pane = Pane::Path;
            if let Some(i) = entry(&self.findings.path_rows) {
                self.findings.places.selected = i;
                self.findings.code_offset = 0;
            }
        } else if inside(self.findings.code_area) {
            self.findings.pane = Pane::Code;
        } else {
            return false;
        }
        true
    }

    /// Scroll the pane of the findings view under the pointer. Returns whether there was one.
    pub fn scroll_findings(&mut self, col: u16, row: u16, down: bool) -> bool {
        if !self.showing_findings() {
            return false;
        }
        let inside = |area: Option<Rect>| area.is_some_and(|a| contains(&a, col, row));
        if inside(self.findings.code_area) || self.findings.all.is_empty() {
            self.scroll_code(if down { 3 } else { -3 });
        } else if inside(self.findings.path_area) {
            self.move_step(down);
        } else if inside(self.findings.list_area) {
            let entries = self.findings.entries();
            if down { self.findings.list.down(entries) } else { self.findings.list.up() }
        } else {
            return false;
        }
        true
    }
}

/// What the view says when there is no finding to show, as lines of at most `width` characters.
pub fn without_findings(findings: &Findings, width: usize) -> Vec<String> {
    let looked = format!(
        "They follow the data flows that {} lists, and look for untrusted input that reaches: {}.",
        findings.analyzer,
        findings.looked_for()
    );
    let more = "The other views do not depend on the rules: v goes through them, and Ctrl+P lists everything.";
    let mut parts: Vec<String> = match &findings.progress {
        Progress::Waiting => vec!["The rules start when the analysis of the code is there.".into()],
        Progress::Running => vec!["The rules are being applied to the code. The other views can be used.".into(), looked],
        Progress::Failed(why) => vec![format!("The rules were not applied: {why}. So nothing is known about findings.")],
        Progress::Done => vec![
            "The rules reported nothing. That does not show that the code is safe.".into(),
            if findings.complete {
                format!("All paths that {} lists were read.", findings.analyzer)
            } else {
                "The scan is not complete: some of the code or some of the paths were not looked at.".into()
            },
            looked,
        ],
    };
    let notes = !findings.left_out.is_empty();
    if notes {
        parts.push("What was left out:".into());
    }
    let mut lines = Vec::new();
    for part in &parts {
        lines.extend(wrap(part, width));
        lines.push(String::new());
    }
    if notes {
        lines.pop();
        lines.extend(notes_lines(findings, width));
        lines.push(String::new());
    }
    // Without an analyzer there is nothing to view.
    if !findings.analyzer.is_empty() {
        lines.extend(wrap(more, width));
    }
    lines
}

/// What was left out, each sentence after a dash.
pub fn notes_lines(findings: &Findings, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    for note in &findings.left_out {
        for (i, line) in wrap(note, width.saturating_sub(2)).into_iter().enumerate() {
            lines.push(format!("{}{line}", if i == 0 { "- " } else { "  " }));
        }
    }
    lines
}

pub fn severity_name(severity: &Severity) -> &'static str {
    match severity {
        Severity::Critical => "CRITICAL",
        Severity::High => "HIGH",
        Severity::Medium => "MEDIUM",
        Severity::Low => "LOW",
        Severity::Info => "INFO",
    }
}

#[cfg(test)]
pub mod tests;
