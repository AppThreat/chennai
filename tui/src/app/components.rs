//! The components of the SBOM as a list and as a tree of what depends on what.

use super::*;
use crate::bom::rows::{self, Column, Package};
use crate::bom::tree::{DependencyTree, Mark, TreeView, Why};
use crate::keys::Action;

/// The rows that a page key moves by.
const PAGE: isize = 10;

/// The components that the Output panel shows, beside the table that lists them.
#[derive(Clone)]
pub struct Components {
    /// The component of each row of the table.
    listed: Arc<Vec<usize>>,
    /// The tree, once it was asked for.
    pub tree: Option<Box<TreePage>>,
    /// Whether the tree is shown and not the list.
    pub as_tree: bool,
    /// The SBOM that they are of.
    pub(super) of: u64,
    /// What the list was asked for.
    pub(super) asked: Option<String>,
}

#[derive(Clone)]
pub struct TreePage {
    pub view: TreeView,
    packages: Arc<Vec<Package>>,
    pub query: String,
    /// Whether the search is typed.
    pub typing: bool,
    /// What brings the chosen component in.
    pub why: Option<Why>,
    /// Where the rows are scrolled to.
    pub list: ListState,
    /// Whether the arrow keys scroll the details.
    pub in_detail: bool,
    /// The first line of the details that is shown. Drawing keeps it within them.
    pub scroll: usize,
    /// Where the rows and the details are drawn, for clicks and the wheel.
    pub rows_area: Option<Rect>,
    pub detail_area: Option<Rect>,
}

impl TreePage {
    fn new(store: &BomStore, looked: Option<&crate::depscan::Assessment>) -> TreePage {
        let mut packages = rows::packages(store);
        if let Some(found) = looked {
            found.add_to(&mut packages);
        }
        let packages = Arc::new(packages);
        let tree = Arc::new(DependencyTree::new(store, packages.clone()));
        let mut page = TreePage {
            view: TreeView::new(tree),
            packages,
            query: String::new(),
            typing: false,
            why: None,
            list: ListState::default(),
            in_detail: false,
            scroll: 0,
            rows_area: None,
            detail_area: None,
        };
        page.follow();
        page
    }

    /// Bring the chosen row into sight and find out what brings it in.
    fn follow(&mut self) {
        self.list.select(self.view.at, self.view.rows.len());
        self.scroll = 0;
        self.why = self.view.chosen().map(|id| self.view.tree.why(id));
    }

    fn search(&mut self) {
        let found = (!self.query.trim().is_empty()).then(|| {
            let listed = rows::listed(&self.packages, &self.query, Column::Name, false);
            self.view.tree.matching(&listed, &self.query)
        });
        self.view.search(found);
    }

    /// Go to where a component is unfolded, which can end the search.
    fn go_to(&mut self, id: usize) {
        self.view.go_to(id);
        if self.view.found().is_none() {
            self.query.clear();
        }
        self.follow();
    }
}

impl Components {
    pub(crate) fn new(listed: Vec<usize>, of: u64) -> Components {
        Components { listed: Arc::new(listed), tree: None, as_tree: false, of, asked: None }
    }
}

impl App {
    /// The tree of the dependencies, while it is shown.
    pub fn tree_page(&self) -> Option<&TreePage> {
        let components = self.components.as_ref().filter(|c| c.as_tree && self.output.is_some())?;
        components.tree.as_deref()
    }

    pub fn tree_page_mut(&mut self) -> Option<&mut TreePage> {
        let shown = self.output.is_some();
        self.components.as_mut().filter(|c| c.as_tree && shown)?.tree.as_deref_mut()
    }

    /// Show the tree of the dependencies with what matches `query`. An interface that has a place
    /// of its own for it is asked to show it there.
    pub fn show_dependency_tree(&mut self, query: &str) {
        let Some(store) = self.bom_store.as_ref().filter(|s| s.loaded) else {
            // Says that there is no SBOM.
            self.show_bom_table(None);
            return;
        };
        if self.chat_apart {
            self.requested = Some(crate::hub::Request::DependencyTree(query.to_string()));
            return;
        }
        let mut page = TreePage::new(store, self.depscan.found.as_deref());
        page.query = query.to_string();
        page.search();
        page.follow();
        self.show_bom_table(None);
        if let Some(components) = &mut self.components {
            components.tree = Some(Box::new(page));
            components.as_tree = true;
        }
        self.say_tree();
    }

    /// Whether the Output panel lists the components of the SBOM.
    pub fn lists_components(&self) -> bool {
        self.components.is_some() && self.output.is_some()
    }

    /// Count in the list what dep-scan knows of each component, once it has looked at them.
    pub(super) fn count_vulnerabilities(&mut self) {
        const COLUMN: &str = "Vulnerabilities";
        let Some(found) = self.depscan.found.clone().filter(|f| f.knows_packages()) else { return };
        let (Some(components), Some(store), Some(table)) = (&self.components, &self.bom_store, &mut self.output) else { return };
        let table = Arc::make_mut(table);
        let again = table.columns.last().is_some_and(|c| c == COLUMN);
        if !again {
            table.columns.push(COLUMN.into());
        }
        for (row, &id) in table.rows.iter_mut().zip(components.listed.iter()) {
            // Nothing found can also mean that the component was not checked.
            let known = store.components.get(id).map_or(0, |c| found.known_of(c.purl_display()));
            let known = if known == 0 { String::new() } else { known.to_string() };
            if again {
                row.pop();
            }
            row.push(crate::model::Cell { v: known, k: "num".into() });
        }
    }

    /// Put an SBOM in the place of the one that is there. A list or tree of its components that is on the
    /// screen is made again, and what dep-scan found is compared with the new one.
    pub fn set_bom(&mut self, store: BomStore) {
        self.put_bom(store);
        self.read_depscan();
    }

    pub(super) fn put_bom(&mut self, store: BomStore) {
        static NUMBER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        self.bom_store = Some(store);
        self.bom_made = NUMBER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let Some(old) = self.components.take().filter(|_| self.output.is_some()) else { return };
        let (filter, focus, status) = (self.table_filter.clone(), self.focus, self.status.clone());
        self.show_bom_table(old.asked.as_deref());
        let (Some(components), Some(store)) = (&mut self.components, &self.bom_store) else { return };
        if let Some(tree) = old.tree.filter(|_| old.as_tree) {
            let mut page = TreePage::new(store, self.depscan.found.as_deref());
            page.query = tree.query;
            page.search();
            page.follow();
            components.tree = Some(Box::new(page));
            components.as_tree = true;
        }
        self.table_filter = filter;
        self.recompute_table_view();
        (self.focus, self.status) = (focus, status);
    }

    /// Show what dep-scan has found in the components on the screen, at the same place.
    pub(super) fn renew_components(&mut self) {
        if !self.lists_components() {
            return;
        }
        self.count_vulnerabilities();
        self.recompute_table_view();
        let looked = self.depscan.found.clone();
        let (Some(components), Some(store)) = (&mut self.components, &self.bom_store) else { return };
        let Some(old) = components.tree.take().filter(|_| components.as_tree) else { return };
        let mut page = TreePage::new(store, looked.as_deref());
        page.query = old.query.clone();
        page.search();
        match old.view.chosen() {
            Some(id) if page.view.tree.is_recorded() => page.go_to(id),
            _ => page.follow(),
        }
        components.tree = Some(Box::new(page));
    }

    /// Show the tree in place of the list of components, or the list again, at the same component.
    pub fn switch_components(&mut self) {
        let Some(store) = self.bom_store.as_ref() else { return };
        let row = self.table_visible.get(self.output_state.selected).copied();
        let filter = self.table_filter.clone();
        let looked = self.depscan.found.clone();
        let Some(components) = &mut self.components else { return };
        components.as_tree = !components.as_tree;
        if components.as_tree {
            let page = components.tree.get_or_insert_with(|| Box::new(TreePage::new(store, looked.as_deref())));
            page.query = filter;
            page.search();
            match row.and_then(|row| components.listed.get(row)) {
                Some(&id) if page.view.tree.is_recorded() => page.go_to(id),
                _ => page.follow(),
            }
            self.detail = None;
            self.detail_focused = false;
            self.say_tree();
            return;
        }
        let Some(page) = &components.tree else { return };
        let chosen = page.view.chosen().and_then(|id| components.listed.iter().position(|&l| l == id));
        self.table_filter = page.query.clone();
        self.recompute_table_view();
        if let Some(at) = chosen.and_then(|row| self.table_visible.iter().position(|&r| r == row)) {
            self.output_state.select(at, self.table_visible.len());
        }
        self.status = "t shows what depends on what".into();
    }

    fn say_tree(&mut self) {
        let Some(page) = self.tree_page() else { return };
        self.status = match (page.view.tree.is_recorded(), page.view.found()) {
            (false, _) => crate::bom::tree::NOT_RECORDED.into(),
            (true, Some(n)) => format!("{n} found, with the ways to them"),
            (true, None) => "t shows the list again".into(),
        };
    }

    /// Whether what is typed goes to the search of the tree.
    pub fn searches_tree(&self) -> bool {
        self.tree_page().is_some_and(|p| p.typing)
    }

    pub fn type_tree_search(&mut self, c: char) {
        if let Some(page) = self.tree_page_mut() {
            page.query.push(c);
            page.search();
            page.follow();
        }
        self.say_tree();
    }

    /// Do what a key stands for while the tree is shown.
    pub fn tree_key(&mut self, action: Action) {
        let mut says = None;
        let Some(page) = self.tree_page_mut() else { return };
        if page.typing {
            match action {
                Action::Enter => page.typing = false,
                Action::Leave => {
                    page.typing = false;
                    page.query.clear();
                    page.search();
                }
                Action::Erase => {
                    page.query.pop();
                    page.search();
                }
                Action::Up => page.view.step(-1),
                Action::Down => page.view.step(1),
                _ => {}
            }
            page.follow();
            self.say_tree();
            return;
        }
        if page.in_detail {
            match action {
                Action::Up => page.scroll = page.scroll.saturating_sub(1),
                Action::Down => page.scroll += 1,
                Action::PageUp => page.scroll = page.scroll.saturating_sub(PAGE as usize),
                Action::PageDown => page.scroll += PAGE as usize,
                Action::Top => page.scroll = 0,
                Action::Bottom => page.scroll = usize::MAX / 2,
                _ => page.in_detail = false,
            }
            return;
        }
        let searched = page.view.found().is_some();
        match action {
            Action::Up => page.view.step(-1),
            Action::Down => page.view.step(1),
            Action::PageUp => page.view.step(-PAGE),
            Action::PageDown => page.view.step(PAGE),
            Action::Top => page.view.choose(0),
            Action::Bottom => page.view.choose(usize::MAX),
            Action::Enter => page.view.toggle(),
            Action::Into if page.view.row().is_some_and(|r| r.mark == Mark::Leaf) => page.in_detail = true,
            Action::Into => drop(page.view.unfold()),
            Action::Back => page.view.fold(),
            Action::Words => page.in_detail = page.view.chosen().is_some(),
            Action::UnfoldAll => says = Some(page.view.unfold_all()),
            Action::FoldAll => page.view.fold_all(),
            Action::Filter => page.typing = page.view.tree.is_recorded(),
            Action::Leave => {
                page.query.clear();
                page.search();
            }
            _ => {}
        }
        if searched && page.view.found().is_none() {
            page.query.clear();
        }
        if !page.in_detail {
            page.follow();
        }
        if let Some(says) = says {
            self.status = says;
        }
    }

    /// Whether Esc removes a search of the tree.
    pub fn tree_is_searched(&self) -> bool {
        self.tree_page().is_some_and(|p| !p.query.is_empty())
    }

    /// Take a click on the tree. A click on the sign of a row unfolds or folds it.
    pub(super) fn click_tree(&mut self, column: u16, line: u16) -> bool {
        let Some(page) = self.tree_page_mut() else { return false };
        if page.detail_area.is_some_and(|a| contains(&a, column, line)) {
            page.in_detail = page.view.chosen().is_some();
            return true;
        }
        let Some(area) = page.rows_area.filter(|a| contains(a, column, line)) else { return false };
        page.in_detail = false;
        let at = page.list.scroll + (line - area.y) as usize;
        let Some(row) = page.view.rows.get(at).copied() else { return true };
        page.view.choose(at);
        let sign = area.x as usize + 1 + crate::ui::indent(row.depth, area.width as usize);
        if row.mark != Mark::Leaf && (sign..sign + 2).contains(&(column as usize)) {
            page.view.toggle();
        }
        page.follow();
        true
    }

    /// Let the wheel move in the tree, or scroll the details.
    pub(super) fn scroll_tree(&mut self, column: u16, line: u16, down: bool) -> bool {
        let Some(page) = self.tree_page_mut() else { return false };
        if page.detail_area.is_some_and(|a| contains(&a, column, line)) {
            page.scroll = if down { page.scroll + 1 } else { page.scroll.saturating_sub(1) };
            return true;
        }
        if !page.rows_area.is_some_and(|a| contains(&a, column, line)) {
            return false;
        }
        page.view.step(if down { 1 } else { -1 });
        page.follow();
        true
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::model::Summary;

    const BOM: &str = r#"{"bomFormat":"CycloneDX",
      "metadata":{"component":{"type":"application","name":"shop","version":"1.0","bom-ref":"shop"}},
      "components":[
        {"type":"library","name":"express","version":"4.0.0","bom-ref":"e","purl":"pkg:npm/express@4.0.0"},
        {"type":"library","name":"debug","version":"2.6.9","bom-ref":"d","purl":"pkg:npm/debug@2.6.9"},
        {"type":"library","name":"ms","version":"2.0.0","bom-ref":"m","purl":"pkg:npm/ms@2.0.0","licenses":[{"license":{"id":"MIT"}}]},
        {"type":"library","name":"lonely","version":"1.0.0","bom-ref":"l","purl":"pkg:npm/lonely@1.0.0"}],
      "dependencies":[{"ref":"shop","dependsOn":["e","d"]},{"ref":"e","dependsOn":["d"]},{"ref":"d","dependsOn":["m"]}]}"#;

    /// An app with the SBOM of a shop, or with one that records no dependencies.
    pub(crate) fn with_bom(recorded: bool) -> App {
        let mut bom: Value = serde_json::from_str(BOM).unwrap();
        if !recorded {
            bom["dependencies"] = Value::Null;
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("bom.json"), bom.to_string()).unwrap();
        let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
        let mut store = BomStore::new();
        store.load_path(dir.path()).unwrap();
        app.set_bom(store);
        app
    }

    fn chosen(app: &App) -> String {
        let page = app.tree_page().unwrap();
        page.view.chosen().map(|id| page.view.tree.name(id)).unwrap_or_default()
    }

    fn names(app: &App) -> Vec<String> {
        let view = &app.tree_page().unwrap().view;
        view.rows.iter().map(|r| view.tree.words(r).0).collect()
    }

    #[test]
    fn the_command_shows_the_tree_and_narrows_it() {
        let mut app = with_bom(true);
        app.execute("bom tree");
        assert_eq!(app.screen(), Screen::Tree);
        assert_eq!(names(&app), ["shop", "debug", "express", "No recorded relation"]);
        app.execute("bom tree ms");
        assert_eq!(names(&app), ["shop", "debug", "ms"]);
        assert_eq!(chosen(&app), "ms 2.0.0");
        let page = app.tree_page().unwrap();
        let why = page.why.as_ref().unwrap();
        assert_eq!(page.view.tree.way_words(&why.ways[0]), "shop 1.0 \u{2192} debug 2.6.9 \u{2192} ms 2.0.0");
        assert_eq!(why.ways.len(), 2);
        app.execute("bom");
        assert_eq!(app.screen(), Screen::Table);
    }

    #[test]
    fn the_list_and_the_tree_stay_at_the_same_component() {
        let mut app = with_bom(true);
        app.execute("bom");
        let ms = app.table_visible.iter().position(|&r| app.output.as_ref().unwrap().rows[r][1].v == "ms").unwrap();
        app.output_state.select(ms, 4);
        app.switch_components();
        assert_eq!((app.screen(), chosen(&app).as_str()), (Screen::Tree, "ms 2.0.0"));
        app.tree_key(Action::Back);
        assert_eq!(chosen(&app), "debug 2.6.9");
        app.switch_components();
        assert_eq!(app.screen(), Screen::Table);
        let row = app.table_visible[app.output_state.selected];
        assert_eq!(app.output.as_ref().unwrap().rows[row][1].v, "debug");
    }

    #[test]
    fn a_tree_is_come_back_to_as_it_was_left() {
        let mut app = with_bom(true);
        app.execute("bom tree");
        app.tree_key(Action::Down);
        app.tree_key(Action::Into);
        app.record_place();
        app.settle(Outcome::Table(ResultTable::default(), None));
        app.record_place();
        assert_eq!(app.screen(), Screen::Table);
        app.go_through_history(true);
        assert_eq!((app.screen(), chosen(&app).as_str()), (Screen::Tree, "debug 2.6.9"));
        assert!(names(&app).contains(&"ms".to_string()), "what was unfolded");
    }

    #[test]
    fn what_the_tree_shows_can_be_saved() {
        let mut app = with_bom(true);
        app.execute("bom tree ms");
        let folder = tempfile::tempdir().unwrap();
        app.save_report(folder.path());
        let file = std::fs::read_dir(folder.path()).unwrap().flatten().next().unwrap().path();
        let text = std::fs::read_to_string(file).unwrap();
        assert!(text.contains("- `shop 1.0`\n  - `debug 2.6.9`\n    - `ms 2.0.0`"), "{text}");
    }

    /// A store with the packages of these names.
    fn store_of(names: &[&str]) -> BomStore {
        let all: Vec<Value> = names
            .iter()
            .map(|n| serde_json::json!({"type": "library", "name": n, "version": "1", "bom-ref": n, "purl": format!("pkg:npm/{n}@1")}))
            .collect();
        let needs = serde_json::json!([{"ref": names[0], "dependsOn": names[1..]}]);
        let dir = tempfile::tempdir().unwrap();
        let bom = serde_json::json!({"bomFormat": "CycloneDX", "components": all, "dependencies": needs});
        std::fs::write(dir.path().join("bom.json"), bom.to_string()).unwrap();
        crate::bom::find_existing_boms(dir.path())
    }

    #[test]
    fn another_sbom_replaces_what_the_screen_shows_of_the_old_one() {
        let mut app = with_bom(true);
        app.execute("bom");
        app.output_state.select(3, 4);
        app.record_place();
        app.set_bom(store_of(&["one", "two"]));
        assert_eq!(app.output.as_ref().unwrap().rows.len(), 2);
        app.output_state.select(1, 2);
        app.switch_components();
        assert_eq!(chosen(&app), "two 1");
        app.set_bom(store_of(&["three", "four"]));
        assert_eq!(names(&app), ["three", "four"]);

        // A list of an SBOM that is gone is come back to as a plain table.
        app.execute("bom");
        app.record_place();
        app.settle(Outcome::Table(ResultTable::default(), None));
        app.record_place();
        app.set_bom(store_of(&["five"]));
        app.go_through_history(true);
        assert!(!app.lists_components() && app.output.as_ref().unwrap().rows.len() == 2);
        app.switch_components();
        assert_eq!(app.screen(), Screen::Table);
    }

    #[test]
    fn a_component_that_the_tree_does_not_have_is_not_gone_to() {
        let mut app = with_bom(true);
        app.execute("bom tree");
        let before = chosen(&app);
        app.tree_page_mut().unwrap().go_to(4000);
        assert_eq!(chosen(&app), before);
    }

    // The results it reads are those of the tests of dep-scan, which start scripts.
    #[cfg(unix)]
    #[test]
    fn a_component_without_known_vulnerabilities_has_no_number() {
        let mut app = with_bom(true);
        app.depscan.found = Some(Arc::new(crate::depscan::assess::assess(&crate::depscan::tests::fixture(), "")));
        app.execute("bom");
        let table = app.output.clone().unwrap();
        assert_eq!(table.columns.last().unwrap(), "Vulnerabilities");
        assert!(table.rows.iter().all(|r| r.last().unwrap().v.is_empty()));
    }
}
