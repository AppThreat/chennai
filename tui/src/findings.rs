//! The findings of the rules as an interface shows them: the scan in the background, which of them
//! are listed and in which groups, which finding and which step of its path is chosen, the code
//! around that step, and what a person decides. Nothing here draws, so that every interface shows
//! the same.

mod code;
mod decide;
mod kept;
pub mod editor;
mod list;
mod markdown;
mod nav;
pub mod per_file;
mod round;
mod scan;
mod text;

pub use code::{has_path, read_code};
pub use decide::{Choice, Undo, name_of};
pub(crate) use decide::{MAX_REASON, cut_reason, record_one};
pub use kept::{found_by, found_by_audit, found_by_words};
pub(crate) use kept::{Looked, of_fuzz_runs, as_recorded, still_counts};
pub use list::Grouping;
pub use round::{Counts, Did, Round, about_words};
pub use markdown::markdown_of;
pub use scan::Whole;
pub(crate) use text::REACHES;
pub use text::{explained_lines, notes_lines, plain_title, severity_mark, severity_name, short_title, without_findings};

use crate::agent::finding::{Finding, Origin, Severity};
use crate::agent::triage::Triage;
use crate::app::ListState;
use crate::scan::own;
use ratatui::layout::Rect;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::mpsc;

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
    /// What is still being looked at, while the findings are not yet those of the whole project.
    pub looking: Option<String>,
    /// The parts of the project that could not be analyzed.
    pub missed: Vec<String>,
    /// The findings are those that `chennai scan` of the project has.
    pub(crate) whole: bool,
    /// The name of the analyzer whose paths were looked at.
    pub analyzer: String,
    /// Whether the view is to be shown when no other result is.
    pub open: bool,
    /// Whether the view is shown although a finished answer of the agent is there.
    pub before_agent: bool,
    pub pane: Pane,
    /// Indexes `visible`. One more entry at the end stands for what was left out.
    pub list: ListState,
    /// The findings that the list shows, in its order, as indexes into `all`: those that the
    /// filter lets through, group by group, with those that are set aside at the end.
    pub visible: Vec<usize>,
    /// The words that a finding has to have to be listed.
    pub filter: String,
    /// Only findings of these severities are listed, or all of them when there is none.
    pub severities: Vec<Severity>,
    /// The interface reads the code of the places itself, away from its own thread, so
    /// [`Findings::sync`] reads no file.
    pub code_elsewhere: bool,
    /// Whether the filter is being typed.
    pub filtering: bool,
    pub grouping: Grouping,
    /// The id of the finding that was last chosen by hand, which the filter and the grouping come
    /// back to.
    wanted: Option<String>,
    /// The id of the finding that the list put the choice on.
    put: Option<String>,
    /// Indexes the places of the chosen finding.
    pub places: ListState,
    /// The finding that `places` belongs to, as an index into `all`.
    chosen: Option<usize>,
    /// How far the code is scrolled away from the chosen step.
    pub code_offset: isize,
    /// How many characters the code is scrolled to the right.
    pub code_column: usize,
    pub code: Option<Code>,
    /// What is said about the chosen finding in [`Pane::Explained`].
    pub explained: String,
    /// The reason for dismissing the chosen finding, while it is typed.
    pub asking: Option<String>,
    /// The decisions of this session, the last at the end.
    undo: Vec<Undo>,
    /// The pane beside the list on a narrow screen, which shows one at a time.
    tab: Option<Pane>,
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
    /// The names of the tabs on the screen.
    pub tab_areas: Vec<(Rect, Pane)>,
    root: Option<PathBuf>,
    /// Another number each time that the findings or the decisions about them change, so that what
    /// was made from them can tell.
    revision: u64,
    /// Where the BOMs and reports of the project are.
    reports: Option<PathBuf>,
    result: Option<mpsc::Receiver<Result<Outcome, String>>>,
    /// The scan that runs is of an analysis that takes the place of the one shown.
    pub(crate) refreshing: bool,
}

impl Findings {
    /// Whether the last entry of the list is about what was left out.
    pub fn has_notes(&self) -> bool {
        let whole = self.filter.is_empty() && self.severities.is_empty();
        !self.all.is_empty() && whole && !(self.left_out.is_empty() && self.complete)
    }

    pub fn entries(&self) -> usize {
        self.visible.len() + usize::from(self.has_notes())
    }

    /// Whether the arrow keys scroll text: the code, or what is said when there are no findings.
    pub fn scrolls_text(&self) -> bool {
        matches!(self.pane, Pane::Code | Pane::Explained) || self.all.is_empty()
    }

    /// The folder that the places of the findings are in.
    pub fn root(&self) -> Option<&std::path::Path> {
        self.root.as_deref()
    }

    /// Say which folder the places are in, for a session that was not made by a start, such as
    /// one of a test.
    pub fn set_root(&mut self, root: PathBuf) {
        self.root = Some(root);
    }

    pub fn selected(&self) -> Option<&Finding> {
        self.visible.get(self.list.selected).and_then(|i| self.all.get(*i))
    }

    /// How many findings are not set aside.
    pub fn open_count(&self) -> usize {
        self.all.iter().filter(|f| !set_aside(f)).count()
    }

    /// The tab that a narrow screen shows beside the list.
    pub fn tab(&self) -> Pane {
        match self.pane {
            Pane::List => self.tab.unwrap_or(Pane::Code),
            pane => pane,
        }
    }

    /// What the rules looked for, in words.
    pub fn looked_for(&self) -> String {
        let kinds: BTreeSet<&str> = own::active().rules.iter().map(|r| r.reaches).collect();
        kinds.into_iter().collect::<Vec<_>>().join(", ")
    }

    /// [`Findings::accept`] for the findings of the same code analyzed again: what the person has
    /// chosen and typed stays.
    pub(crate) fn renew(&mut self, outcome: Outcome) {
        let chosen = self.selected().map(|f| f.id.clone());
        let code = self.selected().and_then(|f| f.code_digest.clone());
        let filter = std::mem::take(&mut self.filter);
        let severities = std::mem::take(&mut self.severities);
        let undo = std::mem::take(&mut self.undo);
        let asking = self.asking.take();
        let (filtering, open, before_agent) = (self.filtering, self.open, self.before_agent);
        let (pane, tab, list_top) = (self.pane, self.tab, self.list_top);
        self.accept(outcome);
        (self.filter, self.severities, self.undo, self.filtering) = (filter, severities, undo, filtering);
        (self.open, self.before_agent, self.tab, self.list_top) = (open, before_agent, tab, list_top);
        if let Some(id) = &chosen {
            self.pick(id);
        }
        if pane != Pane::Explained {
            self.pane = pane;
        }
        // A reason is not to be recorded for another finding, or other code, than it was typed for.
        let same = self.selected().map(|f| (&f.id, &f.code_digest)) == chosen.as_ref().map(|id| (id, &code));
        if same {
            self.asking = asking;
        }
    }

    fn accept(&mut self, outcome: Outcome) {
        let analyzer = std::mem::take(&mut self.analyzer);
        *self = Findings {
            progress: Progress::Done,
            order: outcome.findings.iter().map(|f| f.id.clone()).collect(),
            all: outcome.findings,
            left_out: outcome.left_out,
            complete: outcome.complete,
            looking: self.looking.take(),
            missed: std::mem::take(&mut self.missed),
            whole: self.whole,
            analyzer,
            grouping: self.grouping,
            code_elsewhere: self.code_elsewhere,
            open: true,
            root: self.root.take(),
            reports: self.reports.take(),
            ..Default::default()
        };
        self.arrange();
        self.sync();
    }
}

/// Put `found` into `all`. One that is there already, by fingerprint or as the same flow, is
/// replaced unless it was reviewed and the new one was not, and keeps what was decided about it. An
/// agent's record of a flow that is listed under another fingerprint only adds what was looked at.
/// Returns how many were added and how many changed.
pub fn merge_into(all: &mut Vec<Finding>, found: &[Finding]) -> (usize, usize) {
    let (mut added, mut replaced) = (0, 0);
    for new in found {
        let at = all.iter().position(|old| old.fingerprint == new.fingerprint);
        let Some(at) = at.or_else(|| all.iter().position(|old| old.is_same(new))) else {
            all.push(new.clone());
            added += 1;
            continue;
        };
        let old = &mut all[at];
        let of_the_rules = |f: &Finding| f.origin() == Origin::Rules;
        if old.fingerprint != new.fingerprint && (of_the_rules(old) || !of_the_rules(new)) {
            let takes = old.review.is_none() && new.review.is_some()
                || old.reproduction.is_none() && new.reproduction.is_some();
            old.review = old.review.take().or_else(|| new.review.clone());
            old.reproduction = old.reproduction.take().or_else(|| new.reproduction.clone());
            replaced += usize::from(takes);
            continue;
        }
        let mut new = new.clone();
        new.triage = old.triage.take().or(new.triage);
        if old.review.is_some() && new.review.is_none() {
            if old.fingerprint == new.fingerprint {
                old.triage = new.triage;
                continue;
            }
            new.review = old.review.take();
        }
        *old = new;
        replaced += 1;
    }
    (added, replaced)
}

/// Whether two findings are about the same call.
pub fn same_call(a: &Finding, b: &Finding) -> bool {
    a.sink.file == b.sink.file && a.sink.line == b.sink.line
}

/// Whether a decision takes the finding out of the reports.
pub fn set_aside(finding: &Finding) -> bool {
    finding.triage.as_ref().is_some_and(Triage::hides)
}

#[cfg(test)]
pub mod tests;
