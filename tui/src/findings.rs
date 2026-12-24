//! The findings of the rules in the interface: the scan in the background, which finding and which
//! step of its path is chosen, and the code around that step.

use crate::shared::programs::RealPath;
use crate::agent::explain::explain_with;
use crate::agent::finding::{Finding, Location, Severity};
use crate::agent::fingerprint::relative_file;
use crate::agent::record::RunRecord;
use crate::agent::shell::confine_path;
use crate::agent::threat_model::ThreatModel;
use crate::agent::triage::{self, Decisions, POSTPONE_DAYS, Triage, TriageState};
use crate::agent::{AgentCtx, rate, review};
use crate::app::{App, BgStatus, ListState, Panel, contains};
use crate::evidence::Evidence;
use crate::scan::{self, own};
use crate::views::{View, one_line, wrap};
use ratatui::layout::Rect;
use std::collections::BTreeSet;
use std::io::Read;
use std::path::{MAIN_SEPARATOR, Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::thread;

/// Larger files are not shown.
const MAX_FILE: u64 = 2 * 1024 * 1024;
/// The most characters of a line of code.
const MAX_LINE: usize = 400;
/// The most characters of a reason.
const MAX_REASON: usize = 500;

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
    /// The finding in words, in the place of the path and the code.
    Explained,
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
    /// The findings, those with the same call next to each other. Those that a decision sets
    /// aside are at the end.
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
    /// What is said about the chosen finding in [`Pane::Explained`].
    pub explained: String,
    /// The reason for dismissing the chosen finding, while it is typed.
    pub asking: Option<String>,
    /// The ids of the findings in the order of the scan.
    order: Vec<String>,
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
        matches!(self.pane, Pane::Code | Pane::Explained) || self.all.is_empty()
    }

    pub fn selected(&self) -> Option<&Finding> {
        self.all.get(self.list.selected)
    }

    /// How many findings are not set aside. They come first in the list.
    pub fn open_count(&self) -> usize {
        self.all.iter().filter(|f| !set_aside(f)).count()
    }

    /// Put the findings into the order of the list.
    fn arrange(&mut self) {
        let mut all = std::mem::take(&mut self.all);
        all.sort_by_key(|f| self.order.iter().position(|id| *id == f.id));
        let (aside, open): (Vec<_>, Vec<_>) = all.into_iter().partition(set_aside);
        self.all = by_call(open);
        self.all.extend(by_call(aside));
        self.chosen = None;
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
        let kinds: BTreeSet<&str> = own::active().rules.iter().map(|r| r.reaches).collect();
        kinds.into_iter().collect::<Vec<_>>().join(", ")
    }

    fn accept(&mut self, outcome: Outcome) {
        let analyzer = std::mem::take(&mut self.analyzer);
        *self = Findings {
            progress: Progress::Done,
            order: outcome.findings.iter().map(|f| f.id.clone()).collect(),
            all: outcome.findings,
            left_out: outcome.left_out,
            complete: outcome.complete,
            analyzer,
            open: true,
            root: self.root.take(),
            ..Default::default()
        };
        self.arrange();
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

/// Whether a decision takes the finding out of the reports.
pub fn set_aside(finding: &Finding) -> bool {
    finding.triage.as_ref().is_some_and(Triage::hides)
}

/// Whether the finding goes from one place to another. Others are about a single call, or a record
/// of the analyzer.
pub fn has_path(finding: &Finding) -> bool {
    let steps = finding.proof.witness.as_ref().map_or(0, |w| w.steps.len());
    let ends = (&finding.source.file, finding.source.line) != (&finding.sink.file, finding.sink.line);
    steps > 1 || ends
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
    if !has_path(finding) {
        // The whole weakness is at one place.
        let code = finding.proof.witness.as_ref().and_then(|w| w.steps.last()).map(|s| s.code.clone());
        places = vec![Place { code: code.unwrap_or_default(), ..at("place", &finding.sink) }];
    } else if places.is_empty() {
        places = vec![at("source", &finding.source), at("sink", &finding.sink)];
    }
    places.extend(finding.other_sources.iter().map(|s| at("also from", s)));
    places
}

/// The lines of a file inside `root`, without control characters.
pub(crate) fn read_code(root: &Path, file: &str) -> Result<Vec<String>, String> {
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

/// Keep a decision about `finding`, or take it back without one.
fn record(root: Option<&Path>, finding: &Finding, triage: Option<Triage>) -> Result<(), String> {
    let root = root.ok_or("the folder with the source code is not known")?;
    let root = root.real_path().map_err(|e| e.to_string())?;
    // Another run may have decided about something else in the meantime.
    let change = || {
        let mut decisions = Decisions::load(&root)?;
        match triage {
            Some(triage) => decisions.decide(finding, triage)?,
            None if decisions.clear(finding) => {}
            None => return Err("there is no decision of yours about this finding".into()),
        }
        decisions.save(&root)
    };
    // The status has one line, and the folder is known.
    change().map_err(|e: String| e.replace(&format!("{}{MAIN_SEPARATOR}", root.display()), ""))
}

impl App {
    /// Tell the chosen finding in words, or go back to its path and code.
    pub fn explain_finding(&mut self) {
        if self.findings.pane == Pane::Explained {
            self.findings.pane = Pane::List;
            self.findings.code_offset = 0;
            return;
        }
        if self.has_chosen() {
            self.tell();
            self.findings.pane = Pane::Explained;
            self.findings.code_offset = 0;
        }
    }

    fn tell(&mut self) {
        let root = self.findings.root.as_deref().map(|r| r.to_string_lossy().into_owned());
        let how = "a accepts it, x dismisses it and z postpones it.";
        let text = self.findings.selected().map(|f| explain_with(f, root.as_deref(), how));
        self.findings.explained = text.unwrap_or_default();
    }

    /// Whether there is a finding to act on. The status says so when there is none.
    fn has_chosen(&mut self) -> bool {
        let chosen = self.showing_findings() && self.selected_finding().is_some();
        if chosen {
            self.focus = Panel::Output;
        } else {
            self.status = "choose a finding first".into();
        }
        chosen
    }

    /// Say that the chosen finding is real. It stays in the list.
    pub fn accept_finding(&mut self) {
        self.decide(Some(Triage { state: TriageState::Accepted, reason: None, until: None }));
    }

    pub fn postpone_finding(&mut self) {
        let today = chrono::Local::now().date_naive();
        let until = today.checked_add_days(chrono::Days::new(POSTPONE_DAYS));
        self.decide(Some(Triage { state: TriageState::Postponed, reason: None, until }));
    }

    /// Take the decision about the chosen finding back.
    pub fn reopen_finding(&mut self) {
        self.decide(None);
    }

    /// Ask why the chosen finding is dismissed.
    pub fn ask_reason(&mut self) {
        if self.has_chosen() {
            self.findings.asking = Some(String::new());
        }
    }

    pub fn type_reason(&mut self, c: char) {
        if let Some(reason) = &mut self.findings.asking
            && reason.chars().count() < MAX_REASON
        {
            reason.push(c);
        }
    }

    /// Dismiss the chosen finding for the reason that was typed.
    pub fn dismiss_finding(&mut self) {
        let reason = self.findings.asking.as_deref().unwrap_or_default().trim().to_string();
        if reason.is_empty() {
            self.status = "a reason is needed, so that others can follow the decision".into();
            return;
        }
        self.findings.asking = None;
        self.decide(Some(Triage { state: TriageState::Dismissed, reason: Some(reason), until: None }));
    }

    fn decide(&mut self, triage: Option<Triage>) {
        if !self.has_chosen() {
            return;
        }
        let at = self.findings.list.selected;
        let finding = &mut self.findings.all[at];
        let id = finding.id.clone();
        let words = triage.as_ref().map_or("open again".into(), Triage::words);
        if let Err(why) = record(self.findings.root.as_deref(), finding, triage.clone()) {
            self.status = one_line(&format!("not recorded: {why}"));
            return;
        }
        let was_aside = set_aside(finding);
        finding.set_triage(triage);
        let aside = set_aside(finding);
        self.findings.arrange();
        self.findings.list.selected = if aside && !was_aside {
            // The next open finding is where this one was.
            at.min(self.findings.open_count().saturating_sub(1))
        } else {
            self.findings.all.iter().position(|f| f.id == id).unwrap_or(0)
        };
        if self.findings.pane == Pane::Explained && !aside {
            self.tell();
        } else {
            self.findings.pane = Pane::List;
        }
        self.findings.code_offset = 0;
        self.status = one_line(&format!("{id} is {words}"));
    }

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
        let waker = self.waker.clone();
        thread::spawn(move || {
            let _wake = waker.on_drop();
            let tx = tx;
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
            Pane::Code | Pane::Explained => None,
        }
    }

    /// Go from the list to the path and on to the code.
    pub fn next_pane(&mut self) {
        self.findings.pane = match self.findings.pane {
            _ if self.findings.all.is_empty() => return,
            Pane::List if self.selected_finding().is_some() => Pane::Path,
            Pane::Explained => Pane::Explained,
            _ => Pane::Code,
        };
    }

    /// Go back towards the list. What was left out has no path between it and the list.
    pub fn previous_pane(&mut self) {
        self.findings.pane = match self.findings.pane {
            Pane::Code if self.selected_finding().is_some() => Pane::Path,
            _ => {
                self.findings.code_offset = 0;
                Pane::List
            }
        };
    }

    /// Choose another step of the path without leaving the pane.
    pub fn move_step(&mut self, down: bool) {
        self.findings.follow();
        self.findings.code_offset = 0;
        if self.findings.pane == Pane::Explained {
            self.findings.pane = Pane::Path;
        }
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
        if self.findings.asking.is_some() {
            // The reason belongs to the finding that is chosen.
            return true;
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
            if self.findings.pane != Pane::Explained {
                self.findings.pane = Pane::Code;
            }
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
        if self.findings.asking.is_some() {
            return true;
        }
        let inside = |area: Option<Rect>| area.is_some_and(|a| contains(&a, col, row));
        if inside(self.findings.code_area) || self.findings.all.is_empty() {
            self.scroll_code(if down { 3 } else { -3 });
        } else if inside(self.findings.path_area) {
            self.move_step(down);
        } else if inside(self.findings.list_area) {
            let entries = self.findings.entries();
            if self.findings.pane == Pane::Explained {
                // The text is about the finding that was chosen.
                self.findings.pane = Pane::List;
                self.findings.code_offset = 0;
            }
            if down { self.findings.list.down(entries) } else { self.findings.list.up() }
        } else {
            return false;
        }
        true
    }
}

/// What the view says when there is no finding to show, as lines of at most `width` characters.
pub fn without_findings(findings: &Findings, width: usize) -> Vec<String> {
    let analyzer = &findings.analyzer;
    let looked = if analyzer == "blint" {
        "blint does not follow values through a binary, so they only use the weaknesses that it reports.".into()
    } else {
        format!(
            "They follow the data flows that {analyzer} lists, and look for untrusted input that reaches: {}. They \
             also look for single calls that are a weakness by themselves, and use what {analyzer} reports.",
            findings.looked_for()
        )
    };
    let more = "The other views do not depend on the rules: v goes through them, and Ctrl+P lists everything.";
    let mut parts: Vec<String> = match &findings.progress {
        Progress::Waiting => vec!["The rules start when the analysis of the code is there.".into()],
        Progress::Running => vec!["The rules are being applied to the code. The other views can be used.".into(), looked],
        Progress::Failed(why) => vec![
            format!("The rules were not applied: {why}. So nothing is known about findings."),
            "`chennai doctor` on the folder says which analyzer or program is missing.".into(),
        ],
        Progress::Done => vec![
            "The rules reported nothing. That does not show that the code is safe.".into(),
            if findings.complete && analyzer == "blint" {
                "All records of blint were read.".into()
            } else if findings.complete {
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

/// The finding in words, with the indentation that the text has.
pub fn explained_lines(findings: &Findings, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    for line in findings.explained.lines() {
        let text = line.trim_start();
        let indent = (line.len() - text.len()).min(width / 2);
        let wrapped = wrap(text, width.saturating_sub(indent));
        lines.extend(wrapped.iter().map(|l| format!("{:indent$}{l}", "")));
        if text.is_empty() {
            lines.push(String::new());
        }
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
