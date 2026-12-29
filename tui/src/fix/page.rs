//! The page of the fixes as it is shown and moved in. A thread reads the files.

use super::{Loaded, Proposal, load, load_run};
use crate::app::App;
use crate::findings::editor;
use crate::keys::Action;
use crate::views::one_line;
use std::path::{Path, PathBuf};
use std::sync::mpsc;

/// The rows that a page key moves by, and the columns that the code moves by to the side.
const PAGE: usize = 15;
const SIDEWAYS: usize = 8;

pub struct Page {
    /// What the patches are about: a place and a title, or the name of a run.
    pub about: String,
    /// Whether a patch run can be started from here, for the chosen finding.
    pub can_start: bool,
    pub loaded: Option<Loaded>,
    waiting: Option<mpsc::Receiver<Loaded>>,
    /// Which proposal is shown.
    pub chosen: usize,
    /// The first row and the first column of the code that are shown. Drawing keeps them within
    /// what there is.
    pub top: usize,
    pub column: usize,
    /// The columns of the tabs on the screen, each with its proposal, for clicks.
    pub tabs: Vec<(ratatui::layout::Rect, usize)>,
}

impl Page {
    fn new(about: String, can_start: bool, waiting: mpsc::Receiver<Loaded>) -> Page {
        Page {
            about,
            can_start,
            loaded: None,
            waiting: Some(waiting),
            chosen: 0,
            top: 0,
            column: 0,
            tabs: Vec::new(),
        }
    }

    /// A page of what has been read, for a test or a picture.
    #[cfg(test)]
    pub(crate) fn of(about: &str, loaded: Loaded) -> Page {
        let (_, waiting) = mpsc::channel();
        let mut page = Page::new(about.into(), true, waiting);
        (page.loaded, page.waiting) = (Some(loaded), None);
        page
    }

    pub fn proposals(&self) -> &[Proposal] {
        self.loaded.as_ref().map_or(&[], |l| &l.proposals)
    }

    pub fn proposal(&self) -> Option<&Proposal> {
        self.proposals().get(self.chosen)
    }

    pub fn choose(&mut self, at: usize) {
        self.chosen = at.min(self.proposals().len().saturating_sub(1));
        (self.top, self.column) = (0, 0);
    }
}

impl App {
    fn open_page(&mut self, about: String, can_start: bool, read: impl FnOnce() -> Loaded + Send + 'static) {
        let (tx, rx) = mpsc::channel();
        let waker = self.waker.clone();
        std::thread::spawn(move || {
            let _ = tx.send(read());
            waker.wake();
        });
        (self.fix, self.review) = (Some(Box::new(Page::new(about, can_start, rx))), None);
        self.status.clear();
    }

    /// Show the patches that runs below `reports` wrote for the chosen finding.
    pub fn open_fix(&mut self, reports: &Path) {
        let Some(finding) = self.showing_findings().then(|| self.findings.selected()).flatten() else {
            self.status = "choose a finding first".into();
            return;
        };
        let about = format!("{} {}", crate::palette::place_of(finding), finding.title);
        let id = finding.id.clone();
        let root = self.findings.root().map(Path::to_path_buf);
        let reports = reports.to_path_buf();
        self.open_page(one_line(&about).to_string(), true, move || load(&reports, root.as_deref(), &id));
    }

    /// Show the patches of the run in the folder `run`.
    pub fn open_run_fix(&mut self, run: PathBuf, about: &str) {
        let root = self.findings.root().map(Path::to_path_buf);
        self.open_page(one_line(about).to_string(), false, move || load_run(&run, root.as_deref()));
    }

    /// Take what was read for the page. Returns whether something arrived.
    pub fn poll_fix(&mut self) -> bool {
        let Some(page) = &mut self.fix else { return false };
        let Some(loaded) = page.waiting.as_ref().and_then(|rx| rx.try_recv().ok()) else { return false };
        page.loaded = Some(loaded);
        page.waiting = None;
        true
    }

    /// A key of the page that moves in it.
    pub fn fix_move(&mut self, action: Action) {
        let Some(page) = &mut self.fix else { return };
        let last = page.proposals().len().saturating_sub(1);
        match action {
            Action::Up => page.top = page.top.saturating_sub(1),
            Action::Down => page.top = page.top.saturating_add(1),
            Action::PageUp => page.top = page.top.saturating_sub(PAGE),
            Action::PageDown => page.top = page.top.saturating_add(PAGE),
            Action::Top => page.top = 0,
            Action::Bottom => page.top = usize::MAX / 2,
            Action::Into => page.column = page.column.saturating_add(SIDEWAYS),
            Action::Back => page.column = page.column.saturating_sub(SIDEWAYS),
            Action::NextPatch => page.choose(if page.chosen >= last { 0 } else { page.chosen + 1 }),
            Action::PreviousPatch => page.choose(page.chosen.checked_sub(1).unwrap_or(last)),
            _ => {}
        }
    }

    /// Put the command that applies the shown patch on the clipboard.
    pub fn copy_fix(&mut self) {
        let Some(proposal) = self.fix.as_ref().and_then(|p| p.proposal()) else { return };
        match &proposal.command {
            Ok(command) => {
                let careful = match proposal.warnings.len() {
                    0 => String::new(),
                    _ => "; read the warnings first".to_string(),
                };
                self.status = format!("copied the git apply command{careful}");
                self.clipboard_request = Some(command.clone());
            }
            Err(why) => self.status = why.clone(),
        }
    }

    /// Open the patch file of the shown patch in the user's editor.
    pub fn edit_fix(&mut self) {
        let Some(path) = self.fix.as_ref().and_then(|p| p.proposal()).map(|p| p.path.clone()) else { return };
        match editor::window_editor(&path) {
            Some(command) => self.editor_request = Some(command),
            None => {
                let (folder, name) = (path.parent(), path.file_name().and_then(|n| n.to_str()));
                if let (Some(folder), Some(name)) = (folder, name) {
                    self.open_file_in_editor(Some(folder), name, None);
                }
            }
        }
    }

    /// Ask for a patch of the chosen finding.
    pub fn start_fix(&mut self) {
        if !self.fix.as_ref().is_some_and(|p| p.can_start && p.loaded.is_some()) {
            return;
        }
        self.fix = None;
        self.requested = Some(crate::hub::Request::Start(crate::hub::Start::Patch));
    }

    /// Choose the patch whose tab is clicked.
    pub fn click_fix(&mut self, col: u16, row: u16) {
        let Some(page) = &mut self.fix else { return };
        let at = |area: &ratatui::layout::Rect| crate::app::contains(area, col, row);
        if let Some(&(_, tab)) = page.tabs.iter().find(|(area, _)| at(area)) {
            page.choose(tab);
        }
    }

    pub fn close_fix(&mut self) {
        self.fix = None;
    }
}
