//! The state of the Files section: the tree of the project, which is read beside the window, and
//! the file that is shown with the findings in it.

use super::source::CodePane;
use super::tabs::{Places, Tabs};
use super::{Jobs, Open, SectionState, State, Tabbed};
use chennai::agent::finding::Severity;
use chennai::agent::markdown::visible;
use chennai::findings::per_file::{self, Tally};
use chennai::findings::plain_title;
use chennai::tree::{self, Tree};
use rune::{TextEdit, Tx};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

/// The key of the code of the file, which is scrolled to a line.
pub const CODE: &str = "file-code";

/// A finding whose dangerous call is in the file that is shown.
#[derive(Debug, Clone, PartialEq)]
pub struct Here {
    pub id: String,
    pub line: Option<u32>,
    pub severity: Severity,
    pub title: String,
}

#[derive(Default)]
pub struct FilesState {
    /// The file, relative to the project, and the line that another section asked for.
    pub wanted: Option<(String, Option<u32>)>,
    pub tree: Option<Arc<Tree>>,
    reading_tree: bool,
    /// The files that the tree was read to keep.
    kept: BTreeSet<String>,
    /// The findings of each file and folder.
    pub tallies: Arc<BTreeMap<String, Tally>>,
    /// The folders that are unfolded.
    pub open: BTreeSet<String>,
    pub filter: TextEdit,
    /// Only files with findings are listed.
    pub only: bool,
    /// The nodes of the tree that are listed.
    pub shown: Arc<Vec<usize>>,
    /// The file or folder of the tree that the keys are at.
    pub cursor: Option<String>,
    /// The file that is shown.
    pub file: Option<String>,
    pub doc: CodePane,
    pub here: Arc<Vec<Here>>,
    /// The line that is marked as chosen.
    pub line: Option<u32>,
    /// The chosen line is to be scrolled to even when the file was read before.
    scroll: bool,
    root: Option<PathBuf>,
    pub tabs: Tabs<FileTab>,
    pub places: Places,
}

/// What a tab of a file has of its own. The tree and its filter are shared.
#[derive(Default)]
pub struct FileTab {
    pub file: Option<String>,
    pub doc: CodePane,
    pub line: Option<u32>,
    pub cursor: Option<String>,
    scroll: bool,
    pub places: Places,
}

impl Tabbed for FilesState {
    type Kept = FileTab;

    fn tabs(&self) -> &Tabs<FileTab> {
        &self.tabs
    }

    fn tabs_mut(&mut self) -> &mut Tabs<FileTab> {
        &mut self.tabs
    }

    fn trade(&mut self, kept: &mut FileTab) {
        use std::mem::swap;
        swap(&mut self.file, &mut kept.file);
        swap(&mut self.doc, &mut kept.doc);
        swap(&mut self.line, &mut kept.line);
        swap(&mut self.cursor, &mut kept.cursor);
        swap(&mut self.scroll, &mut kept.scroll);
        swap(&mut self.places, &mut kept.places);
    }
}

impl FilesState {
    /// Show `file` at `line`, for an answer of the agent or a row of a table. The section is
    /// switched to afterwards, which calls [`SectionState::shown`].
    pub fn show(&mut self, file: &str, line: Option<u32>) {
        self.wanted = Some((file.to_string(), line));
    }

    /// Whether the tree is being read.
    pub fn loading(&self) -> bool {
        self.reading_tree
    }

    fn update(&mut self, project: &Open) {
        let findings = &project.driver.app.findings;
        self.root = findings.root().map(Into::into).or_else(|| project.root());
        self.tallies = Arc::new(per_file::by_path(&findings.all, self.root.as_deref()));
        self.in_file(project);
        self.list();
    }

    fn in_file(&mut self, project: &Open) {
        let all = &project.driver.app.findings.all;
        let here = self.file.as_ref().map(|file| {
            per_file::in_file(all, self.root.as_deref(), file)
                .into_iter()
                .map(|f| Here {
                    id: f.id.clone(),
                    line: f.sink.line,
                    severity: f.severity.clone(),
                    title: visible(&plain_title(&f.title)),
                })
                .collect()
        });
        self.here = Arc::new(here.unwrap_or_default());
    }

    /// Make the list of nodes again.
    pub fn list(&mut self) {
        let only = self.only.then_some(self.tallies.as_ref());
        let shown = self.tree.as_ref().map(|t| t.shown(&self.open, &self.filter.text, only)).unwrap_or_default();
        self.shown = Arc::new(shown);
    }

    /// Unfold the folders above `path`, and put the keys on it.
    fn reveal(&mut self, path: &str) {
        for (at, _) in path.match_indices('/') {
            self.open.insert(path[..at].to_string());
        }
        self.cursor = Some(path.to_string());
        self.list();
    }

    /// Read the tree when there is none, or when a file with findings is missing from it.
    fn read_tree(&mut self, project: &Open, jobs: &Jobs) {
        let Some(root) = self.root.clone() else { return };
        let keep: BTreeSet<String> =
            per_file::by_file(&project.driver.app.findings.all, Some(&root)).into_keys().collect();
        if self.reading_tree || (self.tree.is_some() && keep.is_subset(&self.kept)) {
            return;
        }
        self.reading_tree = true;
        self.kept = keep.clone();
        jobs.run(
            move || tree::read(&root, &keep),
            |s, tree, _| {
                s.files.reading_tree = false;
                // A project with one folder at the top starts unfolded.
                if s.files.tree.is_none() {
                    let top: Vec<_> = tree.nodes.iter().filter(|n| n.depth == 0 && n.folder).collect();
                    if let [one] = top[..] {
                        s.files.open.insert(one.path.clone());
                    }
                }
                s.files.tree = Some(Arc::new(tree));
                match s.files.file.clone() {
                    Some(file) => s.files.reveal(&file),
                    None => s.files.list(),
                }
            },
        );
    }

    /// Read `file` to show it, unless it is shown.
    fn read(&mut self, project: &Open, jobs: &Jobs, file: &str) {
        self.file = Some(file.to_string());
        self.in_file(project);
        self.doc.read(file, self.root.clone(), jobs, |s| &mut s.files.doc);
    }

    /// Ask for the chosen line to be scrolled to.
    pub fn center(&mut self, tx: &mut Tx) {
        self.scroll = false;
        self.doc.center(tx);
    }
}

impl SectionState for FilesState {
    fn opened(&mut self, project: &mut Open, _jobs: &Jobs) {
        self.update(project);
    }

    fn refresh(&mut self, project: &mut Open, jobs: &Jobs) {
        self.update(project);
        // The tree is read once the section was looked at.
        if self.tree.is_some() {
            self.read_tree(project, jobs);
        }
    }

    fn shown(&mut self, project: &mut Open, jobs: &Jobs) {
        self.update(project);
        self.read_tree(project, jobs);
        if let Some((file, line)) = self.wanted.take() {
            let file = per_file::relative(self.root.as_deref(), &file);
            self.line = line;
            self.scroll = true;
            self.reveal(&file);
            self.read(project, jobs, &file);
        }
    }
}

impl State {
    /// Scroll to the line that was asked for, and in the tree to the file.
    pub fn centre_file(&mut self, now: f64, tx: &mut Tx) -> bool {
        // A file that another section asked for is scrolled to even when it was read before.
        if self.files.scroll {
            self.files.center(tx);
            return false;
        }
        if !self.files.doc.due(now) || self.files.doc.is_none() {
            return false;
        }
        self.files.doc.scrolled();
        if let Some(cursor) = &self.files.cursor {
            tx.scroll_into_view_in("tree", cursor.clone());
        }
        match self.files.line {
            Some(line) => tx.scroll_center_in_instant(CODE, crate::views::code::line_key(line)),
            None => tx.scroll_to_instant(CODE, 0.0, 0.0),
        }
        true
    }

    /// Show the file of the tree at `path`, or fold and unfold the folder.
    pub fn pick_node(&mut self, path: &str, tx: &mut Tx) {
        let Some(tree) = self.files.tree.clone() else { return };
        let Some(node) = tree.nodes.iter().find(|n| n.path == path) else { return };
        if node.folder {
            self.files.cursor = Some(node.path.clone());
            if !self.files.open.remove(path) {
                self.files.open.insert(node.path.clone());
            }
            self.files.list();
        } else {
            self.show_file(path, None, tx);
        }
    }

    /// Show a file of the tree, at its first finding when no line is named.
    pub fn show_file(&mut self, path: &str, line: Option<u32>, tx: &mut Tx) {
        let Some(project) = self.hub.project(self.shown) else { return };
        let files = &mut self.files;
        files.cursor = Some(path.to_string());
        let changed = files.file.as_deref() != Some(path);
        files.read(&project, &self.jobs, path);
        files.line = line.or_else(|| files.here.first().and_then(|h| h.line));
        if changed || line.is_some() {
            files.center(tx);
        }
    }

    pub(super) fn files_tab_shown(&mut self, tx: &mut Tx) {
        let Some(project) = self.hub.project(self.shown) else { return };
        let files = &mut self.files;
        files.in_file(&project);
        files.doc.resume(files.root.clone(), &self.jobs, |s| &mut s.files.doc);
        files.doc.back(tx);
        if let Some(cursor) = &files.cursor {
            tx.scroll_into_view_in("tree", cursor.clone());
        }
    }

    /// Show a file of the tree in a tab of its own.
    pub fn file_in_new_tab(&mut self, path: &str, tx: &mut Tx) {
        self.go(super::Section::Files);
        if self.files.file.is_some() {
            self.new_tab(tx);
        }
        self.show_file(path, None, tx);
    }

    /// Move the keys `by` rows of the tree, which shows the file that they come to.
    pub fn move_node(&mut self, by: isize, tx: &mut Tx) {
        let Some(tree) = self.files.tree.clone() else { return };
        let shown = &self.files.shown;
        if shown.is_empty() {
            return;
        }
        let at = shown.iter().position(|&i| Some(&tree.nodes[i].path) == self.files.cursor.as_ref());
        let at = at.map_or(0, |at| at.saturating_add_signed(by).min(shown.len() - 1));
        let node = &tree.nodes[shown[at]];
        if node.folder {
            self.files.cursor = Some(node.path.clone());
        } else {
            self.show_file(&node.path, None, tx);
        }
        tx.scroll_into_view_in("tree", node.path.clone());
    }

    /// Unfold the folder that the keys are at, or fold it, or go to the folder above.
    pub fn unfold(&mut self, unfold: bool, tx: &mut Tx) {
        let (Some(tree), Some(cursor)) = (self.files.tree.clone(), self.files.cursor.clone()) else { return };
        let folder = tree.nodes.iter().any(|n| n.path == cursor && n.folder);
        if folder && unfold {
            self.files.open.insert(cursor);
        } else if folder && self.files.open.contains(&cursor) {
            self.files.open.remove(&cursor);
        } else if let (false, Some((above, _))) = (unfold, cursor.rsplit_once('/')) {
            self.files.cursor = Some(above.to_string());
            tx.scroll_into_view_in("tree", above.to_string());
        }
        self.files.list();
    }

    /// Mark the finding after or before the chosen line.
    pub fn next_finding_here(&mut self, forward: bool, tx: &mut Tx) {
        let line = self.files.line;
        let mut lines = self.files.here.iter().filter_map(|h| h.line);
        let next = if forward {
            lines.find(|l| line.is_none_or(|at| *l > at))
        } else {
            lines.rfind(|l| line.is_none_or(|at| *l < at))
        };
        if let Some(next) = next {
            self.files.line = Some(next);
            self.files.center(tx);
        }
    }

    /// Open the finding whose dangerous call is at `line` of the file that is shown.
    pub fn open_finding_at(&mut self, line: u32, tx: &mut Tx) {
        let Some(id) = self.files.here.iter().find(|h| h.line == Some(line)).map(|h| h.id.clone()) else { return };
        self.show_finding(&id, tx);
    }

    /// List only the files with findings, or all of them.
    pub fn only_with_findings(&mut self) {
        self.files.only = !self.files.only;
        self.files.list();
    }

    /// Read the tree again.
    pub fn reload_files(&mut self) {
        let Some(project) = self.hub.project(self.shown) else { return };
        self.files.tree = None;
        self.files.doc = CodePane::default();
        self.files.tabs.waiting_mut().for_each(|tab| tab.doc.stale());
        self.files.read_tree(&project, &self.jobs);
        if let Some(file) = self.files.file.clone() {
            self.files.read(&project, &self.jobs, &file);
        }
    }

    /// Open the file that is shown in the editor of the user, at the chosen line.
    pub fn edit_file(&mut self, tx: &mut Tx) {
        let (Some(file), line, root) = (self.files.file.clone(), self.files.line, self.files.root.clone()) else {
            return;
        };
        self.command(tx, |app| app.open_file_in_editor(root.as_deref(), &file, line));
    }

    pub fn copy_file_path(&mut self, tx: &mut Tx) {
        let Some(file) = &self.files.file else { return };
        let line = self.files.line.map(|l| format!(":{l}")).unwrap_or_default();
        tx.copy(format!("{file}{line}"));
        self.toast("Copied the path", tx);
    }
}
