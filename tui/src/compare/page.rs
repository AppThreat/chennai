//! The page of a comparison in the terminal interface: what is listed, which line is chosen, and
//! the other reports that can be chosen. A thread reads the files.

use super::{Run, Side, before, compare, lists, listed_sections, meaning, newest, others, toggle};
use crate::agent::diff::{Diff, Entry};
use crate::agent::finding::Severity;
use crate::app::App;
use crate::hub;
use crate::keys::Action;
use ratatui::layout::Rect;
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};

/// The most findings of a section that are listed. All of them are in the export.
const LISTED: usize = 200;
/// The lines that a page key moves by.
const PAGE: usize = 10;

/// The severities in the order of their filter keys, `1` to `5`.
pub const SEVERITIES: [Severity; 5] =
    [Severity::Critical, Severity::High, Severity::Medium, Severity::Low, Severity::Info];

/// What a comparison is opened for.
#[derive(Debug, Clone)]
pub enum Chosen {
    /// The latest scan or audit of the project, with the one before it.
    Latest,
    /// The run in this folder, with the one before it.
    Run(PathBuf),
    /// The saved report, with this file.
    File(PathBuf),
}

/// One line of the list.
#[derive(Debug, Clone, PartialEq)]
pub enum Line {
    /// The name of a section, how many of its findings are listed, and how many it has.
    Head { name: &'static str, listed: usize, all: usize },
    Said(&'static str),
    /// A finding of the section at this place in [`Diff::sections`].
    Entry { section: usize, at: usize },
    /// Findings that are only in the export.
    More(usize),
    Blank,
}

/// The reports to choose from, and the chosen one.
#[derive(Debug, Default, Clone)]
pub struct Picker {
    pub chosen: usize,
}

struct Read {
    new: Option<Side>,
    old: Option<Side>,
    sides: Vec<Side>,
    result: Option<Result<Arc<Diff>, String>>,
}

pub struct Page {
    reports_dir: PathBuf,
    pub new: Option<Side>,
    pub old: Option<Side>,
    /// The other reports that `new` can be compared with.
    pub sides: Vec<Side>,
    /// Nothing while the reports are read, or while none is chosen.
    pub result: Option<Result<Arc<Diff>, String>>,
    /// Only findings of these severities are listed. None chosen lists all.
    pub severities: Vec<Severity>,
    pub unchanged_open: bool,
    /// The chosen line of [`Page::lines`], and the first one shown.
    pub at: usize,
    pub top: usize,
    pub picker: Option<Picker>,
    /// Where the lines, the severities and the reports to choose are on the screen, for clicks.
    pub rows: Vec<(u16, usize)>,
    pub chips: Vec<(Rect, Severity)>,
    pub picker_rows: Vec<(Rect, usize)>,
    waiting: Option<mpsc::Receiver<Read>>,
}

/// The most scans and audits that are looked at.
const LOOKED_AT: usize = 30;

/// The runs of the project that are over, with their reports below `reports_dir`.
fn ended_runs(reports_dir: &Path) -> Vec<Run> {
    let past = hub::read_past(&reports_dir.join(hub::workflow::RUNS), LOOKED_AT, hub::reports);
    past.iter().filter(|p| !p.running).filter_map(|p| Run::new(p.kind(), &p.folder)).collect()
}

fn read(reports_dir: &Path, chosen: Chosen) -> Read {
    let runs = ended_runs(reports_dir);
    let saved = Some(Side::saved(reports_dir)).filter(Side::is_there);
    let previous = |run: &Run| before(run, &runs).map(Side::of_run);
    let (new, old, why) = match chosen {
        Chosen::File(file) => (saved, Some(Side::file(file)), "there is no report to compare the file with"),
        Chosen::Run(folder) => {
            let run = runs.iter().find(|r| r.folder == folder).filter(|r| Side::of_run(r).is_there());
            (run.map(Side::of_run), run.and_then(previous), "this run left no report to compare")
        }
        Chosen::Latest => {
            let why = "no scan or audit left a report yet; :compare FILE compares the saved report with a file";
            match newest(&runs) {
                Some(run) => (Some(Side::of_run(run)), previous(run), why),
                None => (saved, None, why),
            }
        }
    };
    let Some(new) = new else {
        return Read { new: None, old: None, sides: Vec::new(), result: Some(Err(why.into())) };
    };
    let sides = others(runs, Some(reports_dir), &new);
    let result = old.as_ref().map(|old| compare(old, &new).map(Arc::new));
    Read { new: Some(new), old, sides, result }
}

impl Page {
    fn new(reports_dir: &Path, waiting: mpsc::Receiver<Read>) -> Page {
        Page {
            reports_dir: reports_dir.to_path_buf(),
            new: None,
            old: None,
            sides: Vec::new(),
            result: None,
            severities: Vec::new(),
            unchanged_open: false,
            at: 0,
            top: 0,
            picker: None,
            rows: Vec::new(),
            chips: Vec::new(),
            picker_rows: Vec::new(),
            waiting: Some(waiting),
        }
    }

    /// A page of what has been compared, for a test.
    #[cfg(test)]
    pub(crate) fn of(diff: Diff) -> Page {
        let (_, waiting) = mpsc::channel();
        let mut page = Page::new(Path::new("."), waiting);
        page.new = Some(Side::saved(Path::new(".")));
        page.old = Some(Side::file("old.json".into()));
        (page.result, page.waiting) = (Some(Ok(Arc::new(diff))), None);
        page.settle();
        page
    }

    pub fn is_reading(&self) -> bool {
        self.waiting.is_some()
    }

    pub fn diff(&self) -> Option<&Diff> {
        match &self.result {
            Some(Ok(diff)) => Some(diff),
            _ => None,
        }
    }

    pub fn entry(&self, section: usize, at: usize) -> Option<&Entry> {
        self.diff()?.sections()[section].1.get(at)
    }

    pub fn lines(&self) -> Vec<Line> {
        let Some(diff) = self.diff() else { return Vec::new() };
        let mut lines = Vec::new();
        for (section, name, entries) in listed_sections(diff) {
            let listed: Vec<usize> =
                (0..entries.len()).filter(|&i| lists(&self.severities, &entries[i].severity)).collect();
            if !lines.is_empty() {
                lines.push(Line::Blank);
            }
            lines.push(Line::Head { name, listed: listed.len(), all: entries.len() });
            if let Some(said) = meaning(name).filter(|_| !entries.is_empty()) {
                lines.push(Line::Said(said));
            }
            if name == "Unchanged" && !self.unchanged_open {
                continue;
            }
            lines.extend(listed.iter().take(LISTED).map(|&at| Line::Entry { section, at }));
            if listed.len() > LISTED {
                lines.push(Line::More(listed.len() - LISTED));
            }
        }
        lines
    }

    /// Whether the line can be chosen: a finding, or the folded section.
    fn chooses(line: &Line) -> bool {
        matches!(line, Line::Entry { .. } | Line::Head { name: "Unchanged", .. })
    }

    /// Keep the chosen line on one that can be chosen.
    fn settle(&mut self) {
        let lines = self.lines();
        let from = self.at.min(lines.len().saturating_sub(1));
        let found = (from..lines.len()).find(|&i| Self::chooses(&lines[i]));
        self.at = found.or_else(|| (0..from).rev().find(|&i| Self::chooses(&lines[i]))).unwrap_or(0);
    }

    fn step(&mut self, down: bool, times: usize) {
        let lines = self.lines();
        for _ in 0..times {
            let next = match down {
                true => (self.at + 1..lines.len()).find(|&i| Self::chooses(&lines[i])),
                false => (0..self.at).rev().find(|&i| Self::chooses(&lines[i])),
            };
            match next {
                Some(next) => self.at = next,
                // The heading above the first finding comes back into view.
                None if !down => return self.top = 0,
                None => return,
            }
        }
    }

    /// The chosen finding.
    pub fn chosen(&self) -> Option<&Entry> {
        match self.lines().get(self.at)? {
            Line::Entry { section, at } => self.entry(*section, *at),
            _ => None,
        }
    }

    pub fn toggle_severity(&mut self, severity: Severity) {
        toggle(&mut self.severities, severity);
        self.settle();
    }

    pub fn toggle_unchanged(&mut self) {
        self.unchanged_open = !self.unchanged_open;
        self.settle();
    }
}

impl App {
    /// Open the comparison of reports below `reports_dir`.
    pub fn open_compare(&mut self, reports_dir: &Path, chosen: Chosen) {
        // A file is named from the folder of the project.
        let chosen = match (chosen, self.findings.root()) {
            (Chosen::File(file), Some(root)) => Chosen::File(root.join(file)),
            (chosen, _) => chosen,
        };
        let reports = reports_dir.to_path_buf();
        let page = self.page_reading(reports_dir, move || read(&reports, chosen));
        (self.compare, self.review, self.fuzz) = (Some(Box::new(page)), None, None);
        self.status.clear();
    }

    fn page_reading(&self, reports_dir: &Path, work: impl FnOnce() -> Read + Send + 'static) -> Page {
        let (tx, rx) = mpsc::channel();
        let waker = self.waker.clone();
        std::thread::spawn(move || {
            let _wake = waker.on_drop();
            let tx = tx;
            let _ = tx.send(work());
        });
        Page::new(reports_dir, rx)
    }

    /// Take what was read for the page. Returns whether something arrived.
    pub fn poll_compare(&mut self) -> bool {
        let Some(page) = &mut self.compare else { return false };
        let read = match page.waiting.as_ref().map(mpsc::Receiver::try_recv) {
            Some(Ok(read)) => read,
            Some(Err(mpsc::TryRecvError::Disconnected)) => {
                page.waiting = None;
                page.result = Some(Err("reading the reports stopped unexpectedly".into()));
                return true;
            }
            _ => return false,
        };
        page.waiting = None;
        (page.new, page.old, page.result) = (read.new, read.old, read.result);
        page.sides = read.sides;
        // Without a run before it, one of the others is to be chosen.
        if page.old.is_none() && page.new.is_some() && !page.sides.is_empty() {
            page.picker = Some(Picker::default());
        }
        (page.at, page.top) = (0, 0);
        page.settle();
        true
    }

    /// Compare with the report that is chosen in the picker.
    fn compare_chosen(&mut self) {
        let Some(page) = &self.compare else { return };
        let Some(picker) = &page.picker else { return };
        let (Some(new), Some(old)) = (page.new.clone(), page.sides.get(picker.chosen).cloned()) else { return };
        let (sides, severities, open) = (page.sides.clone(), page.severities.clone(), page.unchanged_open);
        let reports = page.reports_dir.clone();
        let mut next = self.page_reading(&reports, move || {
            let result = Some(compare(&old, &new).map(Arc::new));
            Read { new: Some(new), old: Some(old), sides, result }
        });
        (next.severities, next.unchanged_open) = (severities, open);
        self.compare = Some(Box::new(next));
    }

    /// A key of the comparison.
    pub fn compare_key(&mut self, action: Action, severity: Option<usize>) {
        let Some(page) = &mut self.compare else { return };
        if let Some(picker) = &mut page.picker {
            let last = page.sides.len().saturating_sub(1);
            match action {
                Action::Up => picker.chosen = picker.chosen.saturating_sub(1),
                Action::Down => picker.chosen = (picker.chosen + 1).min(last),
                Action::Top => picker.chosen = 0,
                Action::Bottom => picker.chosen = last,
                Action::Enter => self.compare_chosen(),
                Action::Leave | Action::Choose => page.picker = None,
                _ => {}
            }
            return;
        }
        match action {
            Action::Up => page.step(false, 1),
            Action::Down => page.step(true, 1),
            Action::PageUp => page.step(false, PAGE),
            Action::PageDown => page.step(true, PAGE),
            Action::Top => page.step(false, usize::MAX / 2),
            Action::Bottom => page.step(true, LISTED * 6),
            Action::Unchanged => page.toggle_unchanged(),
            Action::Severity => {
                if let Some(severity) = severity.and_then(|at| SEVERITIES.get(at)) {
                    page.toggle_severity(severity.clone());
                }
            }
            Action::Choose if !page.sides.is_empty() => page.picker = Some(Picker::default()),
            Action::Choose if !page.is_reading() => self.status = "there is no other report to compare with".into(),
            Action::Enter => self.open_compared(),
            Action::Editor => self.edit_compared(),
            Action::Leave => self.compare = None,
            _ => {}
        }
    }

    /// Open the chosen finding in the list of the session, or say where it is.
    fn open_compared(&mut self) {
        let Some(page) = &mut self.compare else { return };
        if matches!(page.lines().get(page.at), Some(Line::Head { .. })) {
            return page.toggle_unchanged();
        }
        let Some(entry) = page.chosen().cloned() else { return };
        let known = self.findings.all.iter().find(|f| f.fingerprint == entry.fingerprint).map(|f| f.id.clone());
        match known {
            Some(id) => {
                self.compare = None;
                self.focus = crate::app::Panel::Output;
                self.jump_to_finding(&id);
            }
            None => {
                let line = entry.line.map(|n| format!(":{n}")).unwrap_or_default();
                let place = crate::views::one_line(&format!("{}{line}", entry.file)).to_string();
                self.status = format!("not in the findings of this session; it was at {place} (o opens the file)");
            }
        }
    }

    fn edit_compared(&mut self) {
        let Some(entry) = self.compare.as_ref().and_then(|p| p.chosen()).cloned() else { return };
        let root = self.findings.root().map(Path::to_path_buf);
        self.open_file_in_editor(root.as_deref(), &entry.file, entry.line);
    }

    /// The comparison on screen as Markdown, when there is one.
    pub(crate) fn compared_markdown(&self) -> Option<String> {
        let page = self.compare.as_ref()?;
        let diff = super::noted(page.diff()?, page.old.as_ref()?, page.new.as_ref()?);
        Some(diff.render_markdown())
    }

    /// A click on a line, a severity or a report to choose.
    pub fn click_compare(&mut self, col: u16, row: u16) {
        let Some(page) = &mut self.compare else { return };
        let at = |area: &Rect| crate::app::contains(area, col, row);
        if page.picker.is_some() {
            if let Some(&(_, side)) = page.picker_rows.iter().find(|(area, _)| at(area)) {
                page.picker = Some(Picker { chosen: side });
                self.compare_chosen();
            }
            return;
        }
        if let Some((_, severity)) = page.chips.iter().find(|(area, _)| at(area)) {
            return page.toggle_severity(severity.clone());
        }
        let Some(&(_, line)) = page.rows.iter().find(|(y, _)| *y == row) else { return };
        if page.lines().get(line).is_some_and(Page::chooses) {
            let again = page.at == line;
            page.at = line;
            let folds = matches!(page.lines().get(line), Some(Line::Head { .. }));
            if again || folds {
                self.open_compared();
            }
        }
    }
}
