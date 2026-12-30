//! The state of the Components section: the packages of the BOM, how they are searched and
//! sorted, and where the chosen one is used.

use super::dependencies::{Dependencies, ROWS, row_key};
use super::{Jobs, Open, SectionState, State};
use chennai::bom::rows::{self, Column, Package};
use chennai::bom::uses::Use;
use rune::{TextEdit, Tx};
use std::sync::Arc;

#[derive(Default)]
pub struct ComponentsState {
    pub packages: Arc<Vec<Package>>,
    /// Whether a BOM was read.
    pub loaded: bool,
    /// Which BOM the packages were made of, and how many components, vulnerabilities and dependencies it
    /// had.
    made: Option<(u64, usize, usize, usize)>,
    pub query: TextEdit,
    pub column: Column,
    pub descending: bool,
    /// The packages that are listed, in their order.
    pub listed: Arc<Vec<usize>>,
    pub chosen: Option<usize>,
    /// What depends on what.
    pub tree: Dependencies,
    /// The uses of packages in the code, when an analyzer listed them.
    uses: Option<Arc<Vec<Use>>>,
    /// Whether that list is being read.
    pub reading: bool,
    read: bool,
    /// Where the chosen package is used.
    pub used: Arc<Vec<Use>>,
    /// What dep-scan found.
    pub security: super::depscan::Security,
}

impl ComponentsState {
    fn update(&mut self, project: &Open) {
        let store = project.driver.app.bom_store.as_ref().filter(|b| b.loaded);
        let number = project.driver.app.bom_made;
        let made = store.map(|b| (number, b.total_components, b.total_vulnerabilities, b.total_dependencies));
        let looked = self.security.update(project);
        if made == self.made && !looked {
            return;
        }
        // The same components, of which more is known now.
        let chosen = self.chosen.filter(|_| made == self.made);
        self.made = made;
        self.loaded = store.is_some();
        let mut packages = store.map(rows::packages).unwrap_or_default();
        if let Some(found) = &self.security.found {
            found.add_to(&mut packages);
        }
        self.packages = Arc::new(packages);
        self.tree.read(store, &self.packages);
        if let (Some(chosen), Some(view)) = (chosen, &mut self.tree.view)
            && view.tree.is_recorded()
        {
            view.go_to(chosen);
        }
        self.chosen = chosen;
        self.read = false;
        self.list();
    }

    /// Search and sort again.
    pub fn list(&mut self) {
        self.listed = Arc::new(rows::listed(&self.packages, &self.query.text, self.column, self.descending));
        if self.chosen.is_none_or(|c| !self.listed.contains(&c)) {
            self.chosen = self.listed.first().copied();
        }
        self.tree.search(&self.listed, &self.query.text);
        self.told();
    }

    /// Find out what there is to say about the chosen package.
    pub fn told(&mut self) {
        self.tree.tell(self.chosen);
        self.find_uses();
    }

    fn find_uses(&mut self) {
        let package = self.chosen_package();
        let used = match (package, &self.uses) {
            (Some(package), Some(uses)) => package.used_in(uses).into_iter().cloned().collect(),
            _ => Vec::new(),
        };
        self.used = Arc::new(used);
    }

    pub fn chosen_package(&self) -> Option<&Package> {
        if let Some(view) = self.tree.tree() {
            let id = view.chosen()?;
            // A component of the tree need not be one of the list.
            return Some(self.packages.get(id).unwrap_or_else(|| view.tree.package(id)));
        }
        self.chosen.and_then(|c| self.packages.get(c))
    }

    /// Whether an analyzer listed the uses of packages.
    pub fn uses_listed(&self) -> bool {
        self.uses.is_some()
    }

    fn read_uses(&mut self, project: &Open, jobs: &Jobs) {
        if self.read || self.reading || !self.loaded {
            return;
        }
        (self.read, self.reading) = (true, true);
        let reports = project.driver.reports_dir().to_path_buf();
        jobs.run(
            move || rows::listed_uses(&reports),
            |s, uses, _| {
                s.components.reading = false;
                s.components.uses = uses.map(Arc::new);
                s.components.find_uses();
            },
        );
    }
}

impl SectionState for ComponentsState {
    fn opened(&mut self, project: &mut Open, _jobs: &Jobs) {
        self.update(project);
    }

    fn refresh(&mut self, project: &mut Open, jobs: &Jobs) {
        self.update(project);
        // A BOM that arrives while the section was looked at has its uses read too.
        if self.uses.is_some() {
            self.read_uses(project, jobs);
        }
    }

    fn shown(&mut self, project: &mut Open, jobs: &Jobs) {
        self.update(project);
        self.read_uses(project, jobs);
    }
}

impl State {
    pub fn search_components(&mut self, tx: &mut Tx) {
        self.components.list();
        tx.scroll_to_instant("components", 0.0, 0.0);
        match self.components.tree.tree().and_then(|v| v.row()) {
            Some(row) => tx.scroll_into_view_in(ROWS, row_key(row)),
            None => tx.scroll_to_instant(ROWS, 0.0, 0.0),
        }
    }

    /// Sort by `column`, or turn the order around when it is sorted by it.
    pub fn sort_components(&mut self, column: Column, tx: &mut Tx) {
        let components = &mut self.components;
        components.descending = components.column == column && !components.descending;
        components.column = column;
        self.search_components(tx);
    }

    pub fn choose_component(&mut self, index: usize, tx: &mut Tx) {
        self.components.chosen = Some(index);
        self.components.told();
        tx.scroll_to_instant("component-detail", 0.0, 0.0);
    }

    pub fn move_component(&mut self, by: isize, tx: &mut Tx) {
        let listed = self.components.listed.clone();
        if listed.is_empty() {
            return;
        }
        let at = listed.iter().position(|&i| Some(i) == self.components.chosen);
        let at = at.map_or(0, |at| at.saturating_add_signed(by).min(listed.len() - 1));
        self.choose_component(listed[at], tx);
        tx.scroll_into_view_in("components", format!("line-{}", listed[at]));
    }

    pub fn copy_purl(&mut self, tx: &mut Tx) {
        let purl = self.components.chosen_package().map(|p| p.purl.clone()).unwrap_or_default();
        if purl.is_empty() {
            self.toast("This component has no purl", tx);
            return;
        }
        tx.copy(purl);
        self.toast("Copied the purl", tx);
    }
}
