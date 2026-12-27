//! A table of a result: its filter and order, the chosen row with its details, and copying.

use super::super::State;
use super::{Data, ExploreState, Jobs, Open};
use chennai::model::{Cell, NodeDetail, ResultTable};
use chennai::present::{Spot, csv, order_rows, place_of_row};
use rune::{TextEdit, Tx};
use rune_kit::{SortDir, TableState};
use std::sync::Arc;
use std::sync::atomic::Ordering;

/// Tables that are larger than this are filtered and sorted on a thread.
const AT_ONCE: usize = 2000;
/// The widest that a column starts.
const WIDEST: usize = 56;

pub struct TableShown {
    pub table: Arc<ResultTable>,
    /// What the engine calls the rows, when it has details about them.
    pub kind: Option<String>,
    /// The characters of the longest value of each column, as the first rows have it.
    pub lengths: Vec<usize>,
    /// The rows that are shown, in their order.
    pub order: Arc<Vec<usize>>,
    pub filter: TextEdit,
    pub sort: Option<(usize, bool)>,
    /// The chosen row, as an index into the rows of the table.
    pub chosen: Option<usize>,
    pub detail: Option<Arc<NodeDetail>>,
    /// Whether the engine was asked for the details of the chosen row.
    pub waiting: bool,
    /// Whether a thread is ordering the rows.
    pub ordering: bool,
    pub grid: TableState,
}

impl TableShown {
    pub(super) fn new(table: Arc<ResultTable>, kind: Option<String>) -> Self {
        let lengths = (0..table.columns.len())
            .map(|i| {
                let values = table.rows.iter().take(300).filter_map(|r| r.get(i));
                let longest = values.map(|c| c.v.chars().count()).max().unwrap_or(0);
                longest.max(table.columns[i].chars().count() + 2).min(WIDEST)
            })
            .collect();
        TableShown {
            order: Arc::new((0..table.rows.len()).collect()),
            table,
            kind,
            lengths,
            filter: TextEdit::default(),
            sort: None,
            chosen: None,
            detail: None,
            waiting: false,
            ordering: false,
            grid: TableState::new(),
        }
    }

    /// The same table, with its filter and order, for another tab.
    pub(super) fn again(&self) -> Self {
        let mut again = TableShown::new(self.table.clone(), self.kind.clone());
        again.filter = TextEdit::new(self.filter.text.clone());
        again.sort = self.sort;
        again
    }

    /// Give the table its own place to remember where it was scrolled.
    pub(super) fn key_by(&mut self, number: u64) {
        self.grid = TableState::new().key(format!("explore-table-{number}"));
    }

    /// The key of the box that the rows scroll in.
    pub fn viewport(number: u64) -> String {
        format!("explore-table-{number}/viewport")
    }

    /// A table of one column that the core made to say something in words.
    pub fn prose(&self) -> bool {
        matches!(self.table.columns.as_slice(), [one] if one == "Nothing to show" || one == "Answer")
    }

    pub fn chosen_row(&self) -> Option<&Vec<Cell>> {
        self.table.rows.get(self.chosen?)
    }

    /// The place of the project that the chosen row is about.
    pub fn spot(&self) -> Option<Spot> {
        let of_detail = self.detail.as_ref().and_then(|d| {
            let value = |name: &str| d.props.iter().find(|p| p.label == name).map(|p| p.value.clone());
            let line = value("Line").map(|l| l.chars().take_while(char::is_ascii_digit).collect::<String>());
            Some(Spot { file: value("File").filter(|f| !f.is_empty())?, line: line.and_then(|l| l.parse().ok()) })
        });
        of_detail.or_else(|| place_of_row(&self.table.columns, self.chosen_row()?))
    }

    fn rows(&self) -> impl Iterator<Item = &Vec<Cell>> {
        self.order.iter().filter_map(|i| self.table.rows.get(*i))
    }
}

impl ExploreState {
    /// Put the rows of the shown table in the order of its filter and sort.
    pub(super) fn reorder(&mut self, jobs: &Jobs) {
        let generation = self.generation.clone();
        let turn = generation.fetch_add(1, Ordering::SeqCst) + 1;
        let Some(number) = self.shown_result().map(|r| r.number) else { return };
        let Some(shown) = self.table_mut() else { return };
        let (table, filter, sort) = (shown.table.clone(), shown.filter.text.clone(), shown.sort);
        if table.rows.len() <= AT_ONCE {
            shown.order = Arc::new(order_rows(&table, &filter, sort, || false));
            shown.ordering = false;
            return;
        }
        shown.ordering = true;
        jobs.run(
            move || order_rows(&table, &filter, sort, || generation.load(Ordering::SeqCst) != turn),
            move |s, order, _| {
                if s.explore.generation.load(Ordering::SeqCst) != turn {
                    // A table that was left while its rows were ordered is ordered again.
                    return;
                }
                if let Some(Data::Table(shown)) = s.explore.outcome_mut(number).map(|r| &mut r.data) {
                    shown.order = Arc::new(order);
                    shown.ordering = false;
                }
            },
        );
    }

    /// Take the details that the engine was asked for, when they are there.
    pub(super) fn take_detail(&mut self, project: &mut Open, jobs: &Jobs) {
        let app = &project.driver.app;
        if app.pending.is_some() {
            return;
        }
        let detail = app.detail.clone();
        let Some(shown) = self.table_mut().filter(|t| t.waiting) else { return };
        shown.waiting = false;
        shown.detail = detail.map(Arc::new);
        let spot = shown.spot();
        self.show(spot, project, jobs);
    }
}

impl State {
    pub fn filter_table(&mut self, tx: &mut Tx) {
        self.explore.reorder(&self.jobs);
        if let Some(number) = self.explore.shown_result().map(|r| r.number) {
            tx.scroll_to_instant(TableShown::viewport(number), 0.0, 0.0);
        }
    }

    pub fn sort_table(&mut self, column: &str, direction: SortDir) {
        let at = column.strip_prefix('c').and_then(|n| n.parse::<usize>().ok());
        if let Some(shown) = self.explore.table_mut() {
            shown.sort = at.map(|at| (at, direction == SortDir::Ascending));
        }
        self.explore.reorder(&self.jobs);
    }

    /// Choose a row, which shows it in full and the code that it names.
    pub fn choose_row(&mut self, row: usize, tx: &mut Tx) {
        let Some(shown) = self.explore.table_mut() else { return };
        if row >= shown.table.rows.len() || shown.chosen == Some(row) {
            return;
        }
        shown.chosen = Some(row);
        shown.detail = None;
        shown.waiting = false;
        let (kind, cells) = (shown.kind.clone(), shown.table.rows[row].clone());
        // A command that is still running is not given up for the details of a row.
        let free = self.app().is_some_and(|a| a.engine.is_some() && a.pending.is_none());
        let mut asked = false;
        if let Some(kind) = kind.filter(|_| free) {
            self.explore_command(tx, |app| asked = app.open_detail_of(&kind, &cells));
        }
        let Some(project) = self.hub.project(self.shown) else { return };
        let Some(shown) = self.explore.table_mut() else { return };
        shown.waiting = asked;
        let spot = shown.spot();
        self.explore.show(spot, &project, &self.jobs);
        self.explore.doc.center(tx);
    }

    /// Put the value of a column of the chosen row on the clipboard.
    pub fn copy_cell(&mut self, column: usize, tx: &mut Tx) {
        let value = self.explore.table().and_then(|t| t.chosen_row()?.get(column)).map(|c| c.v.clone());
        if let Some(value) = value {
            tx.copy(value);
            self.toast("Copied the value", tx);
        }
    }

    pub fn copy_row(&mut self, tx: &mut Tx) {
        let text = self.explore.table().and_then(|t| Some(csv(&t.table.columns, [t.chosen_row()?])));
        if let Some(text) = text {
            tx.copy(text);
            self.toast("Copied the row as CSV", tx);
        }
    }

    /// Put the rows that are shown on the clipboard. Many rows are put into text on a thread.
    pub fn copy_table(&mut self, tx: &mut Tx) {
        let Some(shown) = self.explore.table() else { return };
        let count = shown.order.len();
        let done = format!("Copied {count} row{} as CSV", if count == 1 { "" } else { "s" });
        if count <= AT_ONCE {
            let text = csv(&shown.table.columns, shown.rows());
            tx.copy(text);
            self.toast(done, tx);
            return;
        }
        let (table, order) = (shown.table.clone(), shown.order.clone());
        self.jobs.run(
            move || csv(&table.columns, order.iter().filter_map(|i| table.rows.get(*i))),
            move |s, text, tx| {
                tx.copy(text);
                s.toast(done, tx);
            },
        );
    }
}
