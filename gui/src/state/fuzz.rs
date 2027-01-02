//! The fuzz targets and runs of the project, which take the place of the list of workflows while
//! they are looked at. What is listed and said comes from [`chennai::fuzz::page`].

use super::{Section, State};
use chennai::fuzz::page::{self, Act, Data, Following, Job, Question, Row, Todo};
use chennai::hub::Start;
use rune::Tx;
use std::path::PathBuf;

pub const LIST: &str = "fuzz-list";

pub struct Fuzzing {
    project: PathBuf,
    following: Following,
    /// Nothing while it is read for the first time.
    pub data: Option<Result<Data, String>>,
    /// What the chosen line stands for.
    chosen: Option<String>,
    /// Everything about the chosen line.
    pub detail: String,
    /// A run was started here, and is to be chosen when it is listed.
    started: bool,
    /// What is asked before code of the project runs.
    pub asking: Option<(Job, Question)>,
}

impl Fuzzing {
    pub fn known(&self) -> Option<&Data> {
        self.data.as_ref()?.as_ref().ok()
    }

    /// The chosen line, or else the first that can be chosen.
    pub fn row(&self) -> Option<Row> {
        let data = self.known()?;
        let rows = data.rows();
        let same = rows.iter().find(|row| self.chosen.is_some() && data.key(**row) == self.chosen);
        same.or_else(|| rows.iter().find(|row| Data::can_choose(**row))).copied()
    }

    pub fn can_do(&self) -> Vec<Act> {
        self.known().zip(self.row()).map(|(data, row)| data.acts(row)).unwrap_or_default()
    }

    fn take(&mut self, data: Result<Data, String>) {
        // What is known is worth more than a reading that failed later.
        if data.is_err() && self.known().is_some() {
            return;
        }
        let new = data.as_ref().ok().zip(self.known()).filter(|_| self.started).and_then(|(data, before)| data.key(data.new_run(before)?));
        if new.is_some() {
            (self.chosen, self.started) = (new, false);
        }
        self.data = Some(data);
        self.describe();
    }

    fn describe(&mut self) {
        let row = self.row();
        self.chosen = self.known().zip(row).and_then(|(data, row)| data.key(row));
        self.detail = self.known().zip(row).map(|(data, row)| data.detail(row)).unwrap_or_default();
    }
}

impl State {
    /// Show the fuzz targets and runs of the project on screen.
    pub fn open_fuzz(&mut self, tx: &mut Tx) {
        let Some(session) = self.session() else { return };
        let root = self.driver().and_then(|d| d.source_root()).map_or_else(|| session.path.clone(), PathBuf::from);
        // Words that are typed in a review are not lost for it.
        if !self.words_are_saved(tx) {
            return;
        }
        (self.workflows.compare, self.workflows.review) = (None, None);
        self.workflows.fuzz = Some(Fuzzing {
            following: page::follow(&root, &self.waker),
            project: root,
            data: None,
            chosen: None,
            detail: String::new(),
            started: false,
            asking: None,
        });
    }

    pub fn close_fuzz(&mut self) {
        self.workflows.fuzz = None;
    }

    /// Take what was read for the page.
    pub(super) fn follow_fuzz(&mut self) {
        let Some(open) = &mut self.workflows.fuzz else { return };
        if let Some(data) = open.following.take() {
            open.take(data);
        }
    }

    pub fn choose_fuzz(&mut self, row: Row) {
        let Some(open) = &mut self.workflows.fuzz else { return };
        open.chosen = open.known().and_then(|data| data.key(row));
        open.describe();
    }

    pub fn move_fuzz(&mut self, down: bool, tx: &mut Tx) {
        let Some(open) = &self.workflows.fuzz else { return };
        let Some((data, row)) = open.known().zip(open.row()) else { return };
        let rows: Vec<Row> = data.rows().into_iter().filter(|row| Data::can_choose(*row)).collect();
        let Some(at) = rows.iter().position(|r| *r == row) else { return };
        let to = rows[if down { (at + 1).min(rows.len() - 1) } else { at.saturating_sub(1) }];
        let key = crate::views::fuzz::row_key(data, to);
        self.choose_fuzz(to);
        tx.scroll_into_view_in(LIST, key);
    }

    /// Do something with the chosen line. What runs code of the project is asked about first.
    pub fn do_fuzz(&mut self, act: Act, tx: &mut Tx) {
        let Some(open) = &mut self.workflows.fuzz else { return };
        let Some(todo) = open.known().zip(open.row()).and_then(|(data, row)| data.todo(row, act)) else {
            self.toast(format!("\"{}\" does not apply to this line", act.words()), tx);
            return;
        };
        match todo {
            Todo::Ask(run, what) => {
                let said = page::ask(&open.project, &run, what).unwrap_or_else(|why| why);
                self.toast(said, tx);
            }
            Todo::Job(job) if job.runs_code() => match page::question(&open.project, &job) {
                Ok(question) => open.asking = Some((job, question)),
                Err(why) => self.toast(why, tx),
            },
            Todo::Job(job) => self.start_fuzz(job, false, tx),
        }
    }

    fn start_fuzz(&mut self, job: Job, allowed: bool, tx: &mut Tx) {
        let about = job.about();
        if self.start_workflow(Start::Fuzz { job, allowed }, tx) {
            self.toast(format!("Started: {about}"), tx);
        }
    }

    /// The person said yes to the question.
    pub fn agree_to_fuzz(&mut self, tx: &mut Tx) {
        let Some(open) = &mut self.workflows.fuzz else { return };
        let Some((job, question)) = open.asking.take() else { return };
        match page::agree(&open.project, &job, &question) {
            Ok(()) => {
                open.started = matches!(job, Job::Run { .. });
                self.start_fuzz(job, true, tx);
            }
            Err(why) => self.toast(why, tx),
        }
    }

    pub fn refuse_fuzz(&mut self) {
        if let Some(open) = &mut self.workflows.fuzz {
            open.asking = None;
        }
    }

    /// Show the folder of the files that nobody has let run yet.
    pub fn show_harness(&mut self, tx: &mut Tx) {
        let asked = self.workflows.fuzz.as_ref().and_then(|open| open.asking.as_ref());
        let Some(folder) = asked.and_then(|(_, q)| q.unseen.first()).and_then(|f| f.parent()).map(PathBuf::from) else { return };
        if let Err(why) = (self.opener)(&folder) {
            self.toast(why, tx);
        }
    }

    /// Show the code of the chosen line.
    pub fn show_fuzz_code(&mut self, tx: &mut Tx) {
        let place = self.workflows.fuzz.as_ref().and_then(|open| open.known().zip(open.row())).and_then(|(data, row)| data.place(row));
        match place {
            Some((file, line)) => {
                tx.blur();
                self.open_code(&file, line);
            }
            None => self.toast("Its place in the code is not known", tx),
        }
    }

    /// Show the page from anywhere.
    pub fn visit_fuzz(&mut self, tx: &mut Tx) {
        self.visit(Section::Workflows, tx);
        self.open_fuzz(tx);
    }
}
