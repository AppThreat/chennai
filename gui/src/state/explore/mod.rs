//! The state of the Explore section: the command line, the results that it and the quick views
//! gave, and what is chosen in them.
//!
//! The core runs the commands. Each result is kept here with where the user was in it, so that
//! back and forward come to it again, also after the agent has taken the core's output.

mod console;
mod flows;
mod table;

use super::source::{self, Doc};
use super::{Jobs, Project, SectionState, State};
use chennai::model::{FlowSet, ResultTable};
use chennai::present::{FileIndex, Spot};
use chennai::views::View;
use rune::{TextEdit, Tx};
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

pub use console::Suggestions;
pub use flows::FlowsShown;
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
    /// The file that the chosen row or step is in.
    pub spot: Option<Spot>,
    pub doc: Option<Arc<Doc>>,
    pub(super) reading: Option<String>,
    /// When to scroll to the chosen line.
    pub(super) recenter: Option<f64>,
    /// Counts the changes of filter and order, so that a late answer is told apart.
    pub(super) generation: Arc<AtomicU64>,
    /// The number of the last result that was taken from the core.
    taken: u64,
    /// The files of the project, to find the file that a row names.
    pub files: Option<Arc<FileIndex>>,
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
    fn take(&mut self, project: &mut Project) -> bool {
        let app = &project.driver.app;
        let number = app.result_number();
        if number == self.taken {
            return false;
        }
        let data = if let Some(flows) = &app.flows {
            Data::Flows(FlowsShown::new(flows.clone()))
        } else if let Some(table) = &app.output {
            Data::Table(Box::new(TableShown::new(table.clone(), app.detail_query_kind.clone())))
        } else {
            return false;
        };
        self.taken = number;
        // The core keeps the last view after a command that is not one.
        let view = app.view.filter(|v| app.asked == v.title());
        self.add(number, app.asked.clone(), view, data);
        true
    }

    fn add(&mut self, number: u64, asked: String, view: Option<View>, mut data: Data) {
        if let Data::Table(table) = &mut data {
            table.key_by(number);
        }
        self.results.push(Outcome { number, asked, view, data });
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
        self.add(number, asked.into(), None, Data::Table(Box::new(TableShown::new(table, kind.map(String::from)))));
    }

    /// Keep flows that did not come from the core's screen, and show them.
    pub fn add_flows(&mut self, asked: &str, set: FlowSet) {
        let number = self.next_own();
        self.add(number, asked.into(), None, Data::Flows(FlowsShown::new(set)));
    }

    /// Numbers for those results, apart from the ones of the core.
    fn next_own(&self) -> u64 {
        self.results.iter().map(|r| r.number).fold(1 << 62, |a, b| a.max(b + 1))
    }

    fn forget_place(&mut self) {
        self.spot = None;
        self.doc = None;
        self.reading = None;
        self.recenter = None;
    }

    /// Show the file of `spot` beside the result, read on a thread.
    pub(super) fn show(&mut self, spot: Option<Spot>, project: &Project, jobs: &Jobs) {
        self.spot = spot.map(|mut spot| {
            if let Some(file) = self.files.as_ref().and_then(|f| f.resolve(&spot.file)) {
                spot.file = file.to_string();
            }
            spot
        });
        let Some(spot) = &self.spot else {
            self.doc = None;
            self.reading = None;
            return;
        };
        if self.doc.as_ref().is_some_and(|d| d.file == spot.file) || self.reading.as_deref() == Some(&spot.file) {
            return;
        }
        let (file, root) = (spot.file.clone(), project.root());
        self.reading = Some(file.clone());
        jobs.run(
            move || source::load(root.as_deref(), &file),
            |s, doc, tx| {
                if s.explore.reading.as_deref() == Some(&doc.file) {
                    s.explore.reading = None;
                    s.explore.doc = Some(Arc::new(doc));
                    s.explore.center(tx);
                }
            },
        );
    }

    /// Ask for the chosen line to be scrolled to, when the code has been laid out.
    pub fn center(&mut self, tx: &mut Tx) {
        let at = tx.clock() + 0.03;
        self.recenter = Some(at);
        tx.wake_at(at);
    }
}

impl SectionState for ExploreState {
    fn opened(&mut self, project: &mut Project, jobs: &Jobs) {
        let (Some(root), reports) = (project.root(), project.driver.reports_dir().to_path_buf()) else { return };
        jobs.run(
            move || FileIndex::new(&chennai::scan::own_files(&root, &reports).unwrap_or_default()),
            |s, index, _| s.explore.files = Some(Arc::new(index)),
        );
    }

    fn refresh(&mut self, project: &mut Project, jobs: &Jobs) {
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
        if self.explore.recenter.is_none_or(|at| now < at) {
            return false;
        }
        let Some(spot) = &self.explore.spot else { return false };
        if self.explore.doc.as_ref().is_none_or(|d| d.file != spot.file) {
            return false;
        }
        self.explore.recenter = None;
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

    /// Go to the result before the one that is shown, or after it.
    pub fn explore_go(&mut self, forward: bool, tx: &mut Tx) {
        let at = self.explore.at;
        let next = if forward { at + 1 } else { at.wrapping_sub(1) };
        if next >= self.explore.results.len() {
            return;
        }
        self.explore.at = next;
        self.explore.forget_place();
        if let Some(project) = &mut self.project {
            project.driver.app.failure = None;
            let spot = self.explore.flows().map_or_else(|| self.explore.table().and_then(TableShown::spot), FlowsShown::spot);
            self.explore.show(spot, project, &self.jobs);
            self.explore.center(tx);
        }
    }

    /// Give up the request that the engine works on.
    pub fn cancel_running(&mut self, tx: &mut Tx) {
        self.explore_command(tx, |app| {
            app.cancel_flow();
            app.status = "cancelled".into();
        });
    }
}
