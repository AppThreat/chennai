//! The page of fuzz targets and runs in the terminal interface: which row is chosen, and the question
//! before code of the project runs. What is listed and said comes from [`crate::fuzz::page`].

use super::App;
use crate::fuzz::page::{self, Act, Data, Following, Job, Question, Row, Todo};
use crate::hub::{Request, Start};
use crate::keys::Action;
use ratatui::layout::Rect;
use std::path::{Path, PathBuf};

/// The lines that a page key moves the details by.
const PAGE: usize = 10;

pub struct FuzzPage {
    project: PathBuf,
    following: Option<Following>,
    /// Nothing while it is read for the first time.
    pub data: Option<Result<Data, String>>,
    /// The chosen line of [`Data::rows`], and the first one shown.
    pub at: usize,
    pub top: usize,
    /// Everything about the chosen line, and the first line of it that is shown.
    pub detail: String,
    pub detail_top: usize,
    /// A run was started here, and is to be chosen when it is listed.
    started: bool,
    /// What is asked before code of the project runs.
    pub asking: Option<(Job, Question)>,
    /// Where the lines and the actions are on the screen, for clicks.
    pub rows: Vec<(Rect, usize)>,
    pub acts: Vec<(Rect, Act)>,
}

impl FuzzPage {
    fn new(project: &Path, following: Option<Following>) -> FuzzPage {
        FuzzPage {
            project: project.to_path_buf(),
            following,
            data: None,
            at: 0,
            top: 0,
            detail: String::new(),
            detail_top: 0,
            started: false,
            asking: None,
            rows: Vec::new(),
            acts: Vec::new(),
        }
    }

    /// A page of what has been read, for a test.
    #[cfg(test)]
    pub(crate) fn of(data: Data) -> FuzzPage {
        let mut page = FuzzPage::new(&data.project.clone(), None);
        page.take(Ok(data));
        page
    }

    pub fn known(&self) -> Option<&Data> {
        self.data.as_ref()?.as_ref().ok()
    }

    pub fn chosen(&self) -> Option<Row> {
        self.known()?.rows().get(self.at).copied().filter(|row| Data::can_choose(*row))
    }

    /// What can be done with the chosen row.
    pub fn can_do(&self) -> Vec<Act> {
        self.known().zip(self.chosen()).map(|(data, row)| data.acts(row)).unwrap_or_default()
    }

    /// Take what was read, and stay at the same target, run or result.
    fn take(&mut self, data: Result<Data, String>) {
        // What is known is worth more than a reading that failed later.
        if data.is_err() && self.known().is_some() {
            return;
        }
        let new = data.as_ref().ok().zip(self.known()).filter(|_| self.started).and_then(|(data, before)| data.key(data.new_run(before)?));
        self.started &= new.is_none();
        let before = new.or_else(|| self.known().zip(self.chosen()).and_then(|(data, row)| data.key(row)));
        self.data = Some(data);
        let Some(data) = self.known() else { return };
        let rows = data.rows();
        let same = before.as_ref().and_then(|key| rows.iter().position(|row| data.key(*row).as_ref() == Some(key)));
        let first = rows.iter().position(|row| Data::can_choose(*row));
        let top = self.detail_top;
        self.choose(same.or(first).unwrap_or(0));
        if same.is_some() {
            self.detail_top = top;
        }
    }

    fn choose(&mut self, at: usize) {
        (self.at, self.detail_top) = (at, 0);
        self.detail = self.known().zip(self.chosen()).map(|(data, row)| data.detail(row)).unwrap_or_default();
    }

    fn step(&mut self, action: Action) {
        let Some(data) = self.known() else { return };
        let rows = data.rows();
        let can = |at: &usize| Data::can_choose(rows[*at]);
        let next = match action {
            Action::Up => (0..self.at).rev().find(can),
            Action::Down => (self.at + 1..rows.len()).find(can),
            Action::Top => (0..rows.len()).find(can),
            _ => (0..rows.len()).rev().find(can),
        };
        match next {
            Some(next) => self.choose(next),
            // The heading above the first line comes back into view.
            None if action == Action::Up => self.top = 0,
            None => {}
        }
    }
}

impl App {
    /// Show the targets and runs of `project`.
    pub fn open_fuzz(&mut self, project: &Path) {
        (self.fix, self.compare, self.review) = (None, None, None);
        self.fuzz = Some(Box::new(FuzzPage::new(project, Some(page::follow(project, &self.waker)))));
        self.status.clear();
    }

    /// Take what was read for the page. Returns whether something arrived.
    pub fn poll_fuzz(&mut self) -> bool {
        let Some(open) = &mut self.fuzz else { return false };
        let Some(data) = open.following.as_ref().and_then(Following::take) else { return false };
        open.take(data);
        true
    }

    /// A key of the page.
    pub fn fuzz_key(&mut self, action: Action) {
        let Some(open) = &mut self.fuzz else { return };
        if open.asking.is_some() {
            match action {
                Action::Enter => self.agree_to_fuzz(),
                Action::Editor => self.edit_harness(),
                Action::Leave => open.asking = None,
                _ => {}
            }
            return;
        }
        match action {
            Action::Up | Action::Down | Action::Top | Action::Bottom => open.step(action),
            Action::PageUp => open.detail_top = open.detail_top.saturating_sub(PAGE),
            // The drawing keeps it within the text.
            Action::PageDown => open.detail_top += PAGE,
            Action::Enter => {
                if let Some(act) = open.can_do().first().copied() {
                    self.do_fuzz(act);
                }
            }
            Action::Fuzz(act) => self.do_fuzz(act),
            Action::Editor => {
                let place = open.known().zip(open.chosen()).and_then(|(data, row)| data.place(row));
                let project = open.project.clone();
                match place {
                    Some((file, line)) => self.open_file_in_editor(Some(&project), &file, line),
                    None => self.status = "its place in the code is not known".into(),
                }
            }
            Action::Leave => self.fuzz = None,
            _ => {}
        }
    }

    fn do_fuzz(&mut self, act: Act) {
        let Some(open) = &mut self.fuzz else { return };
        let Some(todo) = open.known().zip(open.chosen()).and_then(|(data, row)| data.todo(row, act)) else {
            self.status = format!("\"{}\" does not apply to this line", act.words());
            return;
        };
        self.status.clear();
        match todo {
            Todo::Ask(run, what) => {
                self.status = page::ask(&open.project, &run, what).unwrap_or_else(|why| crate::views::one_line(&why).to_string());
            }
            Todo::Job(job) if job.runs_code() => match page::question(&open.project, &job) {
                Ok(question) => open.asking = Some((job, question)),
                Err(why) => self.status = crate::views::one_line(&why).to_string(),
            },
            Todo::Job(job) => self.requested = Some(Request::Start(Start::Fuzz { job, allowed: false })),
        }
    }

    /// The person said yes to the question.
    fn agree_to_fuzz(&mut self) {
        let Some(open) = &mut self.fuzz else { return };
        let Some((job, question)) = open.asking.take() else { return };
        match page::agree(&open.project, &job, &question) {
            Ok(()) => {
                open.started = matches!(job, Job::Run { .. });
                self.requested = Some(Request::Start(Start::Fuzz { job, allowed: true }));
            }
            Err(why) => self.status = crate::views::one_line(&why).to_string(),
        }
    }

    /// Open the first file that nobody has let run yet.
    fn edit_harness(&mut self) {
        let Some((_, question)) = self.fuzz.as_ref().and_then(|open| open.asking.as_ref()) else { return };
        let file = question.unseen.iter().find(|f| !f.ends_with(crate::fuzz::spec::FILE)).or(question.unseen.first());
        let Some((folder, name)) = file.and_then(|f| Some((f.parent()?.to_path_buf(), f.file_name()?.to_str()?.to_string()))) else {
            self.status = "there is nothing new to read".into();
            return;
        };
        self.open_file_in_editor(Some(&folder), &name, None);
    }

    /// A click on a line or an action.
    pub fn click_fuzz(&mut self, col: u16, row: u16) {
        let Some(open) = &mut self.fuzz else { return };
        if open.asking.is_some() {
            return;
        }
        let at = |area: &Rect| super::contains(area, col, row);
        if let Some(&(_, act)) = open.acts.iter().find(|(area, _)| at(area)) {
            return self.do_fuzz(act);
        }
        if let Some(&(_, line)) = open.rows.iter().find(|(area, _)| at(area))
            && open.known().is_some_and(|data| data.rows().get(line).is_some_and(|row| Data::can_choose(*row)))
        {
            open.choose(line);
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
