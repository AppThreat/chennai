//! The list of all projects as a page that is used with keys: what is typed searches it, and
//! Enter opens. Drawing is in `ui::projects`.
//!
//! The projects are read on a thread, so that a slow disk or a large report never holds the screen.

use super::{Places, Project, sort};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::mpsc;

/// What a key asked for.
#[derive(Debug, PartialEq, Eq)]
pub enum Said {
    Nothing,
    /// Open these, the first of them on screen.
    Open(Vec<PathBuf>),
    /// Leave the page.
    Leave,
}

/// What the reading thread sends: the projects that are known, then each one as it is read.
enum Read {
    List(Vec<Project>),
    One(Box<Project>),
}

#[derive(Default)]
pub struct Page {
    pub projects: Vec<Project>,
    pub search: String,
    /// The place in [`Page::found`].
    pub chosen: usize,
    pub marked: BTreeSet<PathBuf>,
    /// What could not be done, in a sentence.
    pub note: Option<String>,
    /// The folder that the command was started in, where it can be opened.
    pub here: Option<PathBuf>,
    /// The projects that have a session of this interface.
    pub open_here: Vec<PathBuf>,
    /// The first line that was drawn, which the drawing keeps.
    pub top: usize,
    /// Whether the user has moved, so that the chosen project is kept when the order changes.
    moved: bool,
    places: Option<Places>,
    reading: Option<mpsc::Receiver<Read>>,
}

impl Page {
    /// The page of the user's projects, which begins to read them.
    pub fn new(places: Places) -> Page {
        let mut page = Page { places: Some(places), ..Page::default() };
        page.refresh();
        page
    }

    /// A page of `projects` that are read, for a test.
    pub fn of(mut projects: Vec<Project>) -> Page {
        sort(&mut projects);
        Page { projects, ..Page::default() }
    }

    /// Read the list and every project again. Resolving a path can wait on a mount that no longer
    /// answers, so the list is read on the thread too.
    pub fn refresh(&mut self) {
        let Some(places) = &self.places else { return };
        let places = Places { list: places.list.clone() };
        let (send, reading) = mpsc::channel();
        std::thread::spawn(move || {
            let mut wanted = places.known();
            if send.send(Read::List(wanted.clone())).is_err() {
                return;
            }
            for project in &mut wanted {
                project.fill();
                if send.send(Read::One(Box::new(project.clone()))).is_err() {
                    return;
                }
            }
        });
        self.reading = Some(reading);
    }

    /// Take the list of what is known. What was shown stays until it is read again.
    fn list(&mut self, known: Vec<Project>) {
        let old = std::mem::replace(&mut self.projects, known);
        for project in &mut self.projects {
            if let Some(was) = old.iter().find(|p| p.path == project.path && p.read) {
                let running = std::mem::take(&mut project.running);
                *project = Project { running, ..was.clone() };
            }
        }
    }

    /// Whether projects are still being read.
    pub fn is_reading(&self) -> bool {
        self.reading.is_some()
    }

    /// Take what was read. Returns whether the page changed.
    pub fn poll(&mut self) -> bool {
        let Some(reading) = self.reading.take() else { return false };
        let mut changed = false;
        let kept = self.moved.then(|| self.selected().map(|p| p.path.clone())).flatten();
        loop {
            match reading.try_recv() {
                Ok(Read::List(known)) => {
                    self.list(known);
                    changed = true;
                }
                Ok(Read::One(read)) => {
                    if let Some(project) = self.projects.iter_mut().find(|p| p.path == read.path) {
                        *project = *read;
                        changed = true;
                    }
                }
                Err(mpsc::TryRecvError::Empty) => {
                    self.reading = Some(reading);
                    break;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    changed = true;
                    break;
                }
            }
        }
        if changed {
            sort(&mut self.projects);
            if let Some(path) = kept {
                let at = self.found().iter().position(|&i| self.projects[i].path == path);
                self.chosen = at.unwrap_or(self.chosen);
            }
        }
        changed
    }

    /// The places in [`Page::projects`] of those that the search finds.
    pub fn found(&self) -> Vec<usize> {
        let search = self.search.to_lowercase();
        (0..self.projects.len()).filter(|&i| self.projects[i].matches(&search)).collect()
    }

    pub fn selected(&self) -> Option<&Project> {
        self.found().get(self.chosen).map(|&i| &self.projects[i])
    }

    /// Choose the line at `at` of [`Page::found`].
    pub fn choose(&mut self, at: usize) {
        self.chosen = at.min(self.found().len().saturating_sub(1));
        self.moved = true;
    }

    fn step(&mut self, by: isize) {
        self.choose(self.chosen.saturating_add_signed(by));
    }

    fn typed(&mut self) {
        (self.chosen, self.top, self.note) = (0, 0, None);
        self.moved = false;
    }

    fn open(&mut self) -> Said {
        let mut paths: Vec<PathBuf> = match self.marked.is_empty() {
            true => self.selected().map(|p| p.path.clone()).into_iter().collect(),
            false => self.projects.iter().filter(|p| self.marked.contains(&p.path)).map(|p| p.path.clone()).collect(),
        };
        let gone = paths.iter().find(|p| !p.exists()).cloned();
        if let Some(gone) = gone {
            paths.retain(|p| p.exists());
            let shown = crate::views::one_line(&gone.display().to_string()).to_string();
            self.note = Some(format!("{shown} is gone; chennai projects forget takes it off the list"));
        }
        match paths.is_empty() {
            true => Said::Nothing,
            false => Said::Open(paths),
        }
    }

    pub fn key(&mut self, key: KeyEvent) -> Said {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Char('c') if ctrl => return Said::Leave,
            KeyCode::Esc if self.search.is_empty() && self.marked.is_empty() => return Said::Leave,
            KeyCode::Esc => {
                self.marked.clear();
                self.search.clear();
                self.typed();
            }
            KeyCode::Enter => return self.open(),
            KeyCode::Up => self.step(-1),
            KeyCode::Down => self.step(1),
            KeyCode::PageUp => self.step(-10),
            KeyCode::PageDown => self.step(10),
            KeyCode::Home => self.choose(0),
            KeyCode::End => self.choose(usize::MAX),
            KeyCode::Tab => {
                if let Some(path) = self.selected().filter(|p| !p.gone).map(|p| p.path.clone()) {
                    if !self.marked.remove(&path) {
                        self.marked.insert(path);
                    }
                    self.step(1);
                }
            }
            KeyCode::Char('a') if ctrl => {
                let last = self.projects.iter().filter(|p| p.last_open && !p.gone).map(|p| p.path.clone());
                self.marked = last.collect();
            }
            KeyCode::Char('r') if ctrl => self.refresh(),
            KeyCode::Char('o') if ctrl => {
                if let Some(here) = &self.here {
                    return Said::Open(vec![here.clone()]);
                }
            }
            KeyCode::Char('u') if ctrl => {
                self.search.clear();
                self.typed();
            }
            KeyCode::Char(c) if !ctrl => {
                self.search.push(c);
                self.typed();
            }
            KeyCode::Backspace => {
                self.search.pop();
                self.typed();
            }
            _ => {}
        }
        Said::Nothing
    }
}
