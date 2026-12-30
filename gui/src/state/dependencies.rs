//! The tree in the Components section: what depends on what, and what brings the chosen component
//! into the project.

use super::State;
use chennai::bom::BomStore;
use chennai::bom::rows::Package;
use chennai::bom::tree::{DependencyTree, Id, Item, Row, TreeView, Why};
use rune::{TextEdit, Tx};
use std::sync::Arc;

/// The key of the area in which the tree scrolls.
pub const ROWS: &str = "dependencies";

#[derive(Default)]
pub struct Dependencies {
    /// Whether the tree is shown and not the list.
    pub shown: bool,
    /// The tree, when a BOM was read.
    pub view: Option<TreeView>,
    /// What brings the chosen component in.
    pub why: Option<Why>,
    /// Whether all ways to it are listed and not only the first.
    pub all_ways: bool,
}

/// The key of a row, which is that of a component under the one that depends on it.
pub fn row_key(row: &Row) -> String {
    let parent = row.parent.map_or_else(|| "top".to_string(), |id| id.to_string());
    match row.item {
        Item::Component(id) => format!("dependency-{parent}-{id}"),
        Item::Apart => "dependency-apart".into(),
    }
}

impl Dependencies {
    pub fn read(&mut self, store: Option<&BomStore>, packages: &Arc<Vec<Package>>) {
        self.view = store.map(|store| TreeView::new(Arc::new(DependencyTree::new(store, packages.clone()))));
        self.why = None;
    }

    /// The tree, while it is shown and the BOM records one.
    pub fn tree(&self) -> Option<&TreeView> {
        self.view.as_ref().filter(|v| self.shown && v.tree.is_recorded())
    }

    /// Show the packages of `listed` with the ways to them, or everything without a `query`.
    pub fn search(&mut self, listed: &[usize], query: &str) {
        if let Some(view) = &mut self.view {
            let found = (!query.trim().is_empty()).then(|| view.tree.matching(listed, query));
            view.search(found);
        }
    }

    /// The chosen component of the tree. That of the list is `listed`.
    pub fn chosen(&self, listed: Option<usize>) -> Option<Id> {
        match self.tree() {
            Some(view) => view.chosen(),
            None => listed,
        }
    }

    /// Find out what brings the chosen component in.
    pub fn tell(&mut self, listed: Option<usize>) {
        let chosen = self.chosen(listed);
        self.all_ways = false;
        self.why = self.view.as_ref().zip(chosen).map(|(view, id)| view.tree.why(id));
    }
}

impl State {
    /// Change the tree, then tell about the component that is chosen in it.
    fn in_tree(&mut self, tx: &mut Tx, change: impl FnOnce(&mut TreeView)) {
        let components = &mut self.components;
        let Some(view) = &mut components.tree.view else { return };
        let searched = view.found().is_some();
        let before = view.row().copied();
        change(view);
        let ended = searched && view.found().is_none();
        let row = view.row().copied();
        let listed = view.chosen().and_then(|id| view.tree.listed(id));
        if ended {
            // The list follows the same words.
            components.query = TextEdit::default();
        }
        if listed.is_some() {
            components.chosen = listed;
        }
        if ended {
            components.list();
        } else if row != before {
            components.told();
            tx.scroll_to_instant("component-detail", 0.0, 0.0);
        }
        if let Some(row) = row {
            tx.scroll_into_view_in(ROWS, row_key(&row));
        }
        // A row that was pressed has the focus and would take Enter from the chosen one.
        if row != before {
            tx.blur();
        }
    }

    /// Show the tree, or the list again, at the same component.
    pub fn show_as_tree(&mut self, shown: bool, tx: &mut Tx) {
        if self.components.tree.shown == shown {
            return;
        }
        self.components.tree.shown = shown;
        let chosen = self.components.chosen;
        match (shown, chosen) {
            (true, Some(chosen)) if self.components.tree.tree().is_some() => {
                self.in_tree(tx, |view| view.go_to(chosen));
            }
            (false, Some(chosen)) => tx.scroll_into_view_in("components", format!("line-{chosen}")),
            _ => {}
        }
        self.components.told();
    }

    /// Show the tree with what matches `query`.
    pub fn find_in_tree(&mut self, query: &str, tx: &mut Tx) {
        self.go(super::Section::Components);
        self.components.security.open = false;
        self.components.tree.shown = true;
        self.components.query = TextEdit::new(query);
        self.search_components(tx);
    }

    pub fn step_in_tree(&mut self, by: isize, tx: &mut Tx) {
        self.in_tree(tx, |view| view.step(by));
    }

    /// Choose a row. The chosen one is unfolded or folded.
    pub fn press_row(&mut self, at: usize, tx: &mut Tx) {
        self.in_tree(tx, |view| match view.at == at {
            true => view.toggle(),
            false => view.choose(at),
        });
    }

    /// Unfold or fold a row by its sign.
    pub fn toggle_row(&mut self, at: usize, tx: &mut Tx) {
        self.in_tree(tx, |view| {
            view.choose(at);
            view.toggle();
        });
    }

    pub fn toggle_chosen(&mut self, tx: &mut Tx) {
        self.in_tree(tx, TreeView::toggle);
    }

    /// Unfold the chosen row or go into it, or fold it or go to what is above it.
    pub fn unfold_dependency(&mut self, unfold: bool, tx: &mut Tx) {
        self.in_tree(tx, |view| match unfold {
            true => drop(view.unfold()),
            false => view.fold(),
        });
    }

    pub fn unfold_all_dependencies(&mut self, tx: &mut Tx) {
        let mut said = String::new();
        self.in_tree(tx, |view| said = view.unfold_all());
        self.toast(said, tx);
    }

    pub fn fold_all_dependencies(&mut self, tx: &mut Tx) {
        self.in_tree(tx, TreeView::fold_all);
    }

    /// Show a component where it is unfolded in the tree.
    pub fn show_in_tree(&mut self, id: Id, tx: &mut Tx) {
        self.components.tree.shown = true;
        self.in_tree(tx, |view| view.go_to(id));
        self.components.told();
    }
}
