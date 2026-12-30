//! All projects that chennai knows, as the start page lists them. They are read on a thread.

use super::State;
use chennai::projects::{Places, Project};
use chennai::shared::programs::RealPath;
use rune::TextEdit;
use std::path::PathBuf;

#[derive(Default)]
pub struct Known {
    /// Sorted, the ones that need attention first. Empty until they are read.
    pub list: Vec<Project>,
    pub read: bool,
    pub search: TextEdit,
    /// The place among the projects that the search finds.
    pub chosen: usize,
    /// The folder that the program was started in, when it is a project.
    pub here: Option<PathBuf>,
    /// Which reading the list waits for, so that an earlier one that answers late is dropped.
    asked: u64,
}

impl State {
    /// Read the projects again, for the start page.
    pub fn read_projects(&mut self) {
        self.known.asked += 1;
        let asked = self.known.asked;
        // Without a list that is shared, only what the window remembers itself. With one, that list
        // decides, so that a project that was forgotten does not come back.
        let (places, own) = match &self.shared {
            Some(file) => (Places { list: file.clone() }, Vec::new()),
            None => (Places { list: Default::default() }, self.settings.recent.clone()),
        };
        self.jobs.run_for_window(move || places.all_with(&own), move |s: &mut State, list, tx| {
            if s.known.asked == asked {
                // The order can change under the chosen row, so it is the project that is kept.
                let kept = (s.known.chosen > 0).then(|| s.listed_projects().get(s.known.chosen).map(|p| p.path.clone()));
                (s.known.list, s.known.read) = (list, true);
                if let Some(path) = kept.flatten() {
                    // The list has the paths without links, and the window may remember another one.
                    let path = path.real_path().unwrap_or(path);
                    let at = s.listed_projects().iter().position(|p| p.path == path);
                    s.known.chosen = at.unwrap_or(s.known.chosen);
                }
                // What is typed searches, where there is a list to search.
                if s.shown.is_none() && !s.known.list.is_empty() {
                    tx.focus("project-search", false);
                }
            }
        });
    }

    /// Look whether the program was started in a project, to offer it on the start page.
    pub fn look_here(&mut self) {
        let here = || std::env::current_dir().ok().filter(|folder| chennai::projects::is_project(folder));
        self.jobs.run_for_window(here, |s: &mut State, here, _| s.known.here = here);
    }

    /// The projects that the start page shows: those that were read, or until then the ones that
    /// the window remembers, without anything about them.
    pub fn listed_projects(&self) -> Vec<Project> {
        let all = match self.known.read {
            true => self.known.list.clone(),
            false => self.settings.recent.iter().cloned().map(Project::unread).collect(),
        };
        let search = self.known.search.text.to_lowercase();
        all.into_iter().filter(|p| p.matches(&search)).collect()
    }
}
