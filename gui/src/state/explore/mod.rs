//! The state of the Explore section: the command line, the results that it and the quick views
//! gave, and what is chosen in them.
//!
//! The core runs the commands. Each result is kept here with where the user was in it, so that
//! back and forward come to it again, also after the agent has taken the core's output.

mod console;
mod explainer;
mod flow_set;
mod flows;
mod table;

use super::source::CodePane;
use super::tabs::{Places, Tabs};
use super::{Jobs, Open, SectionState, State, Tabbed};
use chennai::flows::scope::Scope;
use chennai::model::{FlowSet, ResultTable};
use chennai::present::{FileIndex, Spot};
use chennai::views::View;
use rune::{TextEdit, Tx};
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

pub use console::Suggestions;
pub use explainer::{Explained, ROOMY};
pub use flow_set::FlowReason;
pub use flows::FlowsShown;
use super::graph::GraphShown;
pub use table::TableShown;

/// The most results that are kept.
const KEPT: usize = 20;
/// The most rows that the results keep together, one that alone has more being the exception.
const KEPT_ROWS: usize = 100_000;

pub enum Data {
    Table(Box<TableShown>),
    Flows(FlowsShown),
}

/// A result, with where the user is in it.
pub struct Outcome {
    /// The core's number of the result.
    pub number: u64,
    /// The command or the view that gave it.
    pub asked: String,
    pub view: Option<View>,
    pub data: Data,
    /// The graph of the result, made when it is first shown, and whether it is shown.
    pub graph: Option<Box<GraphShown>>,
    pub as_graph: bool,
    /// Whether the rows say relations, once that was worked out.
    pub related: std::cell::OnceCell<bool>,
}

impl Outcome {
    fn rows(&self) -> usize {
        match &self.data {
            Data::Table(t) => t.table.rows.len(),
            Data::Flows(f) => f.set.flows.iter().map(|flow| 1 + flow.steps.len()).sum(),
        }
    }
}

#[derive(Default)]
pub struct ExploreState {
    /// The command line.
    pub line: TextEdit,
    pub suggestions: Option<Suggestions>,
    pub results: Vec<Outcome>,
    /// The result that is shown.
    pub at: usize,
    /// Set once the code of a graph was shown in a small window, or hidden in a wide one.
    pub code_flipped: bool,
    /// Whether a graph of flows shows only the chosen one.
    pub flow_scope: Scope,
    /// The question why flows are dismissed, while it is open.
    pub flow_reason: Option<FlowReason>,
    /// The file that the chosen row or step is in.
    pub spot: Option<Spot>,
    pub doc: CodePane,
    /// Counts the changes of filter and order, so that a late answer is told apart.
    pub(super) generation: Arc<AtomicU64>,
    /// The number of the last result that was taken from the core.
    taken: u64,
    /// The files of the project, to find the file that a row names.
    pub files: Option<Arc<FileIndex>>,
    pub tabs: Tabs<ExploreTab>,
    /// New results go to another tab, so that the one that is shown stays.
    pub pinned: bool,
    /// What gave the result that this tab had when the program was left. Nothing is run by
    /// itself.
    pub restored: Option<Restored>,
    pub places: Places,
    explainer: explainer::Explainer,
    /// The tab whose command the engine works on.
    pub(super) asked_in: Option<u64>,
}

/// What a tab of results has of its own.
#[derive(Default)]
pub struct ExploreTab {
    pub line: TextEdit,
    pub results: Vec<Outcome>,
    pub at: usize,
    pub spot: Option<Spot>,
    pub doc: CodePane,
    pub pinned: bool,
    pub places: Places,
    pub restored: Option<Restored>,
}

/// A query of an earlier time, which the user can run again.
#[derive(Debug, Clone, PartialEq)]
pub struct Restored {
    /// The command line, or the title of the view.
    pub asked: String,
    pub view: Option<View>,
}

impl Tabbed for ExploreState {
    type Kept = ExploreTab;

    fn tabs(&self) -> &Tabs<ExploreTab> {
        &self.tabs
    }

    fn tabs_mut(&mut self) -> &mut Tabs<ExploreTab> {
        &mut self.tabs
    }

    fn trade(&mut self, kept: &mut ExploreTab) {
        use std::mem::swap;
        swap(&mut self.line, &mut kept.line);
        swap(&mut self.results, &mut kept.results);
        swap(&mut self.at, &mut kept.at);
        swap(&mut self.spot, &mut kept.spot);
        swap(&mut self.doc, &mut kept.doc);
        swap(&mut self.pinned, &mut kept.pinned);
        swap(&mut self.places, &mut kept.places);
        swap(&mut self.restored, &mut kept.restored);
        self.suggestions = None;
        // The details of a row that is left would not be taken, so it is not chosen any more.
        if let Some(Data::Table(table)) = kept.results.get_mut(kept.at).map(|r| &mut r.data)
            && table.waiting
        {
            table.waiting = false;
            table.chosen = None;
        }
    }
}

impl ExploreState {
    pub fn shown_result(&self) -> Option<&Outcome> {
        self.results.get(self.at)
    }

    pub fn table(&self) -> Option<&TableShown> {
        match &self.shown_result()?.data {
            Data::Table(t) => Some(t),
            Data::Flows(_) => None,
        }
    }

    pub fn table_mut(&mut self) -> Option<&mut TableShown> {
        match &mut self.results.get_mut(self.at)?.data {
            Data::Table(t) => Some(t),
            Data::Flows(_) => None,
        }
    }

    pub fn flows(&self) -> Option<&FlowsShown> {
        match &self.shown_result()?.data {
            Data::Flows(f) => Some(f),
            Data::Table(_) => None,
        }
    }

    pub fn flows_mut(&mut self) -> Option<&mut FlowsShown> {
        match &mut self.results.get_mut(self.at)?.data {
            Data::Flows(f) => Some(f),
            Data::Table(_) => None,
        }
    }

    /// Keep the core's output or flows when they are a result that was not taken yet. Returns
    /// whether they were.
    fn take(&mut self, project: &mut Open) -> bool {
        let app = &project.driver.app;
        let number = app.result_number();
        if number == self.taken {
            return false;
        }
        let data = if let Some(flows) = &app.flows {
            let mut shown = FlowsShown::new(flows.clone());
            shown.renew(app);
            Data::Flows(shown)
        } else if let Some(table) = &app.output {
            Data::Table(Box::new(TableShown::new(table.clone(), app.detail_query_kind.clone())))
        } else {
            return false;
        };
        self.taken = number;
        // The core keeps the last view after a command that is not one.
        let view = app.view.filter(|v| app.asked == v.title());
        // A result belongs to the tab that asked for it, and goes with it when that was closed.
        let shown = self.tabs.current();
        let asked = self.asked_in.map(|id| self.tabs.index_of(id));
        if app.pending.is_none() {
            self.asked_in = None;
        }
        if asked == Some(None) {
            return false;
        }
        let asked = asked.flatten();
        let elsewhere = asked.is_some_and(|at| self.select(at));
        self.add(number, app.asked.clone(), view, data);
        if elsewhere && let Some(at) = self.tabs.index_of(shown) {
            self.select(at);
            return false;
        }
        true
    }

    fn add(&mut self, number: u64, asked: String, view: Option<View>, mut data: Data) {
        if self.pinned && !self.results.is_empty() {
            self.add_tab();
        }
        if let Data::Table(table) = &mut data {
            table.key_by(number);
        }
        self.restored = None;
        self.results.push(Outcome { number, asked, view, data, graph: None, as_graph: false, related: Default::default() });
        let mut rows: usize = self.results.iter().map(Outcome::rows).sum();
        while self.results.len() > 1 && (self.results.len() > KEPT || rows > KEPT_ROWS) {
            rows -= self.results.remove(0).rows();
        }
        self.at = self.results.len() - 1;
        self.forget_place();
    }

    /// Keep a table that did not come from the core's screen, and show it.
    pub fn add_table(&mut self, asked: &str, table: ResultTable, kind: Option<&str>) {
        let number = self.next_own();
        self.add(number, asked.into(), None, Data::Table(Box::new(TableShown::new(table.into(), kind.map(String::from)))));
    }

    /// Keep flows that did not come from the core's screen, and show them.
    pub fn add_flows(&mut self, asked: &str, set: FlowSet) {
        let number = self.next_own();
        self.add(number, asked.into(), None, Data::Flows(FlowsShown::new(set)));
    }

    /// Numbers for those results, apart from the ones of the core.
    fn next_own(&self) -> u64 {
        let kept = self.tabs.list.iter().flat_map(|t| &t.kept.results);
        self.results.iter().chain(kept).map(|r| r.number).fold(1 << 62, |a, b| a.max(b + 1))
    }

    /// The result with this number, in whichever tab it is.
    pub(super) fn outcome_mut(&mut self, number: u64) -> Option<&mut Outcome> {
        let kept = self.tabs.list.iter_mut().flat_map(|t| &mut t.kept.results);
        self.results.iter_mut().chain(kept).find(|r| r.number == number)
    }

    /// The key that the rows of the shown table scroll under.
    pub(super) fn table_key(&self) -> Vec<String> {
        let table = self.shown_result().filter(|r| matches!(r.data, Data::Table(_)));
        table.map(|r| TableShown::viewport(r.number)).into_iter().collect()
    }

    fn forget_place(&mut self) {
        self.spot = None;
        self.doc = CodePane::default();
    }

    /// Show the file of `spot` beside the result, read on a thread.
    pub(super) fn show(&mut self, spot: Option<Spot>, project: &Open, jobs: &Jobs) {
        self.spot = spot.map(|mut spot| {
            if let Some(file) = self.files.as_ref().and_then(|f| f.resolve(&spot.file)) {
                spot.file = file.to_string();
            }
            spot
        });
        let Some(spot) = &self.spot else {
            self.doc = CodePane::default();
            return;
        };
        self.doc.read(&spot.file, project.root(), jobs, |s| &mut s.explore.doc);
    }
}

impl SectionState for ExploreState {
    fn opened(&mut self, project: &mut Open, jobs: &Jobs) {
        let (Some(root), reports) = (project.root(), project.driver.reports_dir().to_path_buf()) else { return };
        jobs.run(
            move || FileIndex::new(&chennai::scan::own_files(&root, &reports).unwrap_or_default()),
            |s, index, _| s.explore.files = Some(Arc::new(index)),
        );
    }

    fn refresh(&mut self, project: &mut Open, jobs: &Jobs) {
        if self.take(project)
            && let Some(flows) = self.flows()
        {
            let spot = flows.spot();
            self.show(spot, project, jobs);
        }
        self.take_detail(project, jobs);
    }
}

impl State {
    /// Scroll to the chosen line of Explore, if that was asked for and its code is there.
    pub fn centre_explore(&mut self, now: f64, tx: &mut Tx) -> bool {
        if !self.explore.doc.due(now) {
            return false;
        }
        let Some(spot) = &self.explore.spot else { return false };
        if self.explore.doc.as_ref().is_none_or(|d| d.file != spot.file) {
            return false;
        }
        self.explore.doc.scrolled();
        if let Some(line) = spot.line {
            tx.scroll_center_in_instant(crate::views::explore::CODE, crate::views::code::line_key(line));
        }
        if let Some(flows) = self.explore.flows() {
            tx.scroll_into_view_in("explore-steps", format!("step-{}", flows.step));
        }
        true
    }

    /// Change the core for Explore. What the core says about it is shown beside the command
    /// line, so it needs no message of its own.
    pub(crate) fn explore_command(&mut self, tx: &mut Tx, change: impl FnOnce(&mut chennai::app::App)) {
        let before = self.toasts.len();
        self.command(tx, change);
        if self.section == super::Section::Explore {
            self.toasts.truncate(before);
        }
    }

    pub(super) fn explore_tab_shown(&mut self, tx: &mut Tx) {
        let Some(project) = self.hub.project(self.shown) else { return };
        let explore = &mut self.explore;
        explore.doc.resume(project.root(), &self.jobs, |s| &mut s.explore.doc);
        explore.doc.back(tx);
        if explore.table().is_some_and(|t| t.ordering) {
            explore.reorder(&self.jobs);
        }
        self.renew_flows(tx);
        self.follow_explained();
    }

    /// Put the shown result into a tab of its own too.
    pub fn result_in_new_tab(&mut self, tx: &mut Tx) {
        let Some(shown) = self.explore.shown_result() else { return };
        let asked = shown.asked.clone();
        let view = shown.view;
        let data = match &shown.data {
            Data::Table(t) => Data::Table(Box::new(t.again())),
            Data::Flows(f) => Data::Flows(FlowsShown::new((*f.set).clone())),
        };
        let number = self.explore.next_own();
        self.new_tab(tx);
        self.explore.add(number, asked, view, data);
        if let Some(project) = self.hub.project(self.shown) {
            let spot = self.explore.flows().map_or_else(|| self.explore.table().and_then(TableShown::spot), FlowsShown::spot);
            self.explore.show(spot, &project, &self.jobs);
        }
        if self.explore.table().is_some_and(|t| !t.filter.text.is_empty() || t.sort.is_some()) {
            self.explore.reorder(&self.jobs);
        }
        self.renew_flows(tx);
    }

    /// Run the query that the tab had before the program was last left.
    pub fn query_again(&mut self, tx: &mut Tx) {
        let Some(restored) = self.explore.restored.clone() else { return };
        self.explore_command(tx, |app| match restored.view {
            Some(view) => app.show_view(view),
            None => app.execute(&restored.asked),
        });
    }

    /// Keep the shown tab as it is: the next result comes in another one.
    pub fn pin_result(&mut self) {
        self.explore.pinned = !self.explore.pinned;
    }

    /// Go to the result before the one that is shown, or after it.
    pub fn explore_go(&mut self, forward: bool, tx: &mut Tx) {
        let at = self.explore.at;
        let next = if forward { at + 1 } else { at.wrapping_sub(1) };
        if next >= self.explore.results.len() {
            return;
        }
        self.explore.at = next;
        self.explore.forget_place();
        if let Some(project) = self.hub.project(self.shown) {
            project.driver.app.failure = None;
            let spot = self.explore.flows().map_or_else(|| self.explore.table().and_then(TableShown::spot), FlowsShown::spot);
            self.explore.show(spot, &project, &self.jobs);
            self.explore.doc.center(tx);
        }
        self.renew_flows(tx);
        self.follow_explained();
    }

    /// Give up the request that the engine works on.
    pub fn cancel_running(&mut self, tx: &mut Tx) {
        self.explore_command(tx, |app| {
            app.cancel_flow();
            app.status = "cancelled".into();
        });
    }
}
