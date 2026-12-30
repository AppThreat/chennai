//! The tree as an interface shows it: what is unfolded, what is searched for and the chosen row.

use super::rows::Found;
use super::{DependencyTree, Id, Item, Mark, Row};
use std::collections::HashSet;
use std::sync::Arc;

/// The most rows that unfolding everything leads to.
pub const MOST_ROWS: usize = 5_000;

#[derive(Debug, Clone)]
pub struct TreeView {
    pub tree: Arc<DependencyTree>,
    pub rows: Arc<Vec<Row>>,
    /// The chosen row.
    pub at: usize,
    open: Arc<HashSet<Item>>,
    search: Option<Search>,
}

#[derive(Debug, Clone)]
struct Search {
    found: Arc<Found>,
    count: usize,
    /// What was unfolded since the search, which shows all that is below it.
    open: Arc<HashSet<Item>>,
}

impl TreeView {
    /// The tree with the project unfolded.
    pub fn new(tree: Arc<DependencyTree>) -> TreeView {
        let project = tree.tops.iter().filter(|&&id| tree.project[id]);
        let mut open: HashSet<Item> = project.map(|&id| Item::Component(id)).collect();
        if let ([only], true) = (tree.tops.as_slice(), open.is_empty()) {
            open.insert(Item::Component(*only));
        }
        let rows = Arc::new(tree.rows(&open, None));
        TreeView { tree, rows, at: 0, open: Arc::new(open), search: None }
    }

    /// Make the rows again, and stay on the chosen one.
    fn list(&mut self) {
        let chosen = self.rows.get(self.at).copied();
        self.rows = Arc::new(match &self.search {
            None => self.tree.rows(&self.open, None),
            Some(search) => self.tree.rows(&search.open, Some(&search.found)),
        });
        let same = chosen.and_then(|chosen| self.rows.iter().position(|r| r.is(&chosen)));
        self.at = same.unwrap_or(self.at).min(self.rows.len().saturating_sub(1));
    }

    fn opened(&mut self) -> &mut HashSet<Item> {
        Arc::make_mut(match &mut self.search {
            Some(search) => &mut search.open,
            None => &mut self.open,
        })
    }

    pub fn row(&self) -> Option<&Row> {
        self.rows.get(self.at)
    }

    /// The chosen component.
    pub fn chosen(&self) -> Option<Id> {
        match self.row()?.item {
            Item::Component(id) => Some(id),
            Item::Apart => None,
        }
    }

    pub fn choose(&mut self, at: usize) {
        self.at = at.min(self.rows.len().saturating_sub(1));
    }

    pub fn step(&mut self, by: isize) {
        self.choose(self.at.saturating_add_signed(by));
    }

    /// Unfold the chosen row, or go into it when it is unfolded, or to where it is unfolded.
    /// Returns whether there was anything to do.
    pub fn unfold(&mut self) -> bool {
        let Some(row) = self.row().copied() else { return false };
        match (row.mark, row.item) {
            (Mark::Leaf, _) => return false,
            (Mark::Folded, item) => {
                self.opened().insert(item);
                self.list();
            }
            (Mark::Unfolded, _) => self.step(1),
            (_, Item::Component(id)) => self.go_to(id),
            _ => return false,
        }
        true
    }

    /// Fold the chosen row, or go to the row above it in the tree.
    pub fn fold(&mut self) {
        let Some(row) = self.row().copied() else { return };
        if self.opened().remove(&row.item) {
            self.list();
        } else if let Some(at) = self.rows[..self.at].iter().rposition(|r| r.depth < row.depth) {
            self.at = at;
        }
    }

    /// Unfold the chosen row, or fold it, or go to where it is unfolded.
    pub fn toggle(&mut self) {
        match self.row().map(|r| r.mark) {
            Some(Mark::Unfolded) => {
                let item = self.rows[self.at].item;
                self.opened().remove(&item);
                self.list();
            }
            Some(_) => drop(self.unfold()),
            None => {}
        }
    }

    /// Unfold everything, nearest to the top first, as far as [`MOST_ROWS`] allow. Returns what
    /// there is to say about it.
    pub fn unfold_all(&mut self) -> String {
        if self.search.is_some() {
            return "The search shows what it found with the ways to it. Clear it to unfold everything".into();
        }
        let mut rows = self.tree.tops.len();
        let mut open: HashSet<Item> = HashSet::new();
        let mut all = true;
        for &id in &self.tree.order {
            let below = self.tree.below[id].len();
            if rows + below > MOST_ROWS {
                all = false;
                break;
            }
            if below > 0 {
                rows += below;
                open.insert(Item::Component(id));
            }
        }
        if self.open.contains(&Item::Apart) {
            open.insert(Item::Apart);
        }
        self.open = Arc::new(open);
        self.list();
        match all {
            true => "Unfolded all that is recorded".into(),
            false => format!("Unfolded what is nearest to the top. More than {MOST_ROWS} rows are not unfolded at once"),
        }
    }

    pub fn fold_all(&mut self) {
        // The row that stays in sight is the one at the top.
        while let Some(at) = self.row().filter(|r| r.depth > 0).map(|r| r.depth)
            && let Some(above) = self.rows[..self.at].iter().rposition(|r| r.depth < at)
        {
            self.at = above;
        }
        self.opened().clear();
        self.list();
    }

    /// Show what is `found` with the ways to it, or everything again. The first that was found is
    /// chosen, and stays in sight when the search is over.
    pub fn search(&mut self, found: Option<Vec<bool>>) {
        let chosen = self.chosen();
        let Some(found) = found else {
            if self.search.take().is_some() {
                self.list();
                if let Some(id) = chosen {
                    self.go_to(id);
                }
            }
            return;
        };
        let count = found.iter().filter(|f| **f).count();
        let still = chosen.is_some_and(|id| found.get(id) == Some(&true));
        self.search = Some(Search { found: Arc::new(self.tree.ways_to(found)), count, open: Arc::default() });
        self.list();
        if !still || self.chosen() != chosen {
            let same = |r: &Row| r.found && (!still || Some(r.item) == chosen.map(Item::Component));
            self.at = self.rows.iter().position(same).unwrap_or(0);
        }
    }

    /// How many components the search found.
    pub fn found(&self) -> Option<usize> {
        self.search.as_ref().map(|s| s.count)
    }

    /// Choose the row under which `id` is unfolded, and unfold what is above it. This ends a
    /// search that does not show it.
    pub fn go_to(&mut self, id: Id) {
        // It can be from another SBOM.
        if id >= self.tree.under.len() {
            return;
        }
        let place = |rows: &[Row], tree: &DependencyTree| {
            rows.iter().position(|r| r.item == Item::Component(id) && r.parent == tree.under[id])
        };
        if self.search.is_some() {
            if let Some(at) = place(&self.rows, &self.tree) {
                self.at = at;
                return;
            }
            self.search = None;
        }
        let tree = self.tree.clone();
        let mut above: Vec<Item> =
            std::iter::successors(tree.under[id], |&id| tree.under[id]).map(Item::Component).collect();
        if tree.reached[id].is_none() {
            above.push(Item::Apart);
        }
        self.opened().extend(above);
        self.list();
        self.at = place(&self.rows, &tree).unwrap_or(self.at);
    }

    /// The rows as a Markdown list.
    pub fn markdown(&self) -> String {
        let mut out = String::from("# Dependencies\n\n");
        for row in self.rows.iter() {
            let (name, version, note) = self.tree.words(row);
            let note = if note.is_empty() { note } else { format!(" ({note})") };
            let folded = if row.mark == Mark::Folded { ", folded" } else { "" };
            out.push_str(&format!("{}- `{}`{note}{folded}\n", "  ".repeat(row.depth), format!("{name} {version}").trim_end()));
        }
        out
    }
}
