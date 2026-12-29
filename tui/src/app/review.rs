//! The page of a review in the terminal interface: which row is chosen, what is typed, and the
//! posting of the chosen remarks. The page itself is [`Page`], which the window draws too.

use super::App;
use crate::agent::markdown::visible;
use crate::highlight::Marks;
use crate::keys::Action;
use crate::repl::Repl;
use crate::reviews::patch::{Place, Side};
use crate::reviews::{self, By, Page, Posted, Review, Row};
use crate::views::one_line;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};

/// The rows that a page key moves by.
const PAGE: usize = 10;

/// Posts the chosen remarks of a review. A test has one of its own, so that it needs no network.
type Poster = Arc<dyn Fn(&Review) -> Result<Posted, String> + Send + Sync>;

/// What the words that are typed are for.
#[derive(Debug, Clone, PartialEq)]
pub enum About {
    /// The remark at this place in [`Review::remarks`], and the words that the line began with.
    Remark(usize, String),
    /// A new remark on this line.
    Line(Place),
}

/// What is asked at the foot of the page. It takes the keys.
pub enum Asking {
    Words { about: About, line: Repl },
    /// Whether the chosen remarks are to be posted.
    Post,
}

pub struct ReviewPage {
    pub page: Page,
    pub asking: Option<Asking>,
    /// The first line that is shown, and how many lines of a chosen row that is higher than the
    /// page are above it and below the last one. Drawing keeps them right.
    pub top: usize,
    pub above: usize,
    pub below: usize,
    /// Where the rows are on the screen, for clicks.
    pub rows: Vec<(u16, usize)>,
    /// The marks of the code of each piece that was drawn, by its file and its place in it.
    pub marks: HashMap<(usize, usize), Marks>,
    poster: Poster,
}

/// Remarks that are being posted. It outlives the page, so that what was posted is written down
/// after the page is closed too.
pub struct Posting {
    pub folder: PathBuf,
    waiting: mpsc::Receiver<Result<Posted, String>>,
}

/// `text` as it can stand in one line that is typed: line ends are blanks, and what cannot be seen
/// is left out.
pub fn typed(text: &str) -> impl Iterator<Item = char> {
    let text = text.replace("\r\n", "\n");
    let chars = text.chars().filter_map(|c| match c {
        '\r' | '\n' | '\t' => Some(' '),
        // These join the parts of one character, such as those of a family or of Persian words.
        '\u{200c}' | '\u{200d}' => Some(c),
        c => visible(c.encode_utf8(&mut [0; 4])).chars().eq([c]).then_some(c),
    });
    chars.collect::<Vec<_>>().into_iter()
}

/// `count` of `what`, in words.
pub fn counted(count: usize, what: &str) -> String {
    if count == 1 { format!("1 {what}") } else { format!("{count} {what}s") }
}

/// Write down in `folder` what was posted, when no page shows the review.
fn keep(folder: &Path, posted: &Posted) -> Result<(), String> {
    Page::load(folder)?.was_posted(posted);
    Ok(())
}

impl ReviewPage {
    pub fn new(page: Page) -> ReviewPage {
        ReviewPage {
            page,
            asking: None,
            top: 0,
            above: 0,
            below: 0,
            rows: Vec::new(),
            marks: HashMap::new(),
            poster: Arc::new(reviews::post),
        }
    }

    /// The same page, whose remarks are posted by `poster`.
    #[cfg(test)]
    pub(crate) fn posted_by(mut self, poster: impl Fn(&Review) -> Result<Posted, String> + Send + Sync + 'static) -> Self {
        self.poster = Arc::new(poster);
        self
    }

    fn step(&mut self, down: bool, times: usize) {
        // The rest of a long remark comes before the next row.
        match down {
            true if times == 1 && self.below > 0 => (self.above, self.below) = (self.above + 1, self.below - 1),
            false if times == 1 && self.above > 0 => (self.above, self.below) = (self.above - 1, self.below + 1),
            _ => {
                self.page.step(down, times);
                self.moved();
            }
        }
    }

    fn moved(&mut self) {
        (self.above, self.below) = (0, 0);
    }

    /// The file of the chosen row.
    fn file(&self) -> Option<usize> {
        match *self.page.rows().get(self.page.at())? {
            Row::File(file) | Row::Hunk { file, .. } | Row::Code { file, .. } => Some(file),
            Row::Remark(at) => {
                let name = &self.page.review().remarks.get(at)?.place.file;
                self.page.files().iter().position(|f| f.name == *name)
            }
        }
    }

    /// The file of the chosen row and its line, where the new file has it.
    fn place(&self) -> Option<(String, Option<u32>)> {
        let name = self.page.files().get(self.file()?)?.name.clone();
        let line = match *self.page.rows().get(self.page.at())? {
            Row::File(_) => None,
            Row::Hunk { file, hunk } => self.page.files()[file].hunks[hunk].lines.iter().find_map(|l| l.new),
            Row::Code { file, hunk, line } => self.page.files()[file].hunks[hunk].lines[line].new,
            Row::Remark(at) => {
                let place = &self.page.review().remarks[at].place;
                (place.side == Side::New).then_some(place.line)
            }
        };
        Some((name, line))
    }

    /// What is asked before the chosen remarks are posted: how many, and where.
    pub fn question(&self) -> String {
        let review = self.page.review();
        let subject = &review.subject;
        let remarks = counted(review.chosen().count(), "remark");
        let repo = subject.repo.as_ref().map(|r| r.words()).unwrap_or_default();
        match subject.number {
            Some(number) => format!("Post {remarks} as one review of pull request {number} of {repo}?"),
            None => {
                let commit: String = subject.head.chars().take(10).collect();
                format!("Post {remarks} as one comment on commit {commit} of {repo}?")
            }
        }
    }
}

impl App {
    /// Open the review that a run left in `folder`.
    pub fn open_review(&mut self, folder: &Path) -> Result<(), String> {
        let page = Page::load(folder)?;
        (self.fix, self.compare) = (None, None);
        self.review = Some(Box::new(ReviewPage::new(page)));
        self.status.clear();
        Ok(())
    }

    /// Whether the remarks of the open page are being posted.
    pub fn review_is_posting(&self) -> bool {
        let open = self.review.as_ref().map(|r| &r.page.folder);
        self.posting.as_ref().is_some_and(|p| Some(&p.folder) == open)
    }

    /// Take what became of the remarks that were posted. Returns whether something arrived.
    pub fn poll_review(&mut self) -> bool {
        let done = match self.posting.as_ref().map(|p| p.waiting.try_recv()) {
            Some(Ok(done)) => done,
            Some(Err(mpsc::TryRecvError::Disconnected)) => {
                Err("it stopped unexpectedly; look at GitHub before you post them again".into())
            }
            _ => return false,
        };
        let Some(Posting { folder, .. }) = self.posting.take() else { return false };
        self.status = match done {
            Ok(posted) => {
                let noted = match self.review.as_mut().filter(|r| r.page.folder == folder) {
                    Some(open) => {
                        open.page.was_posted(&posted);
                        Ok(())
                    }
                    None => keep(&folder, &posted),
                };
                match noted {
                    Ok(()) => posted.words(),
                    Err(why) => format!("{}, but this could not be noted: {}", posted.words(), one_line(&why)),
                }
            }
            Err(why) => format!("the remarks were not posted: {}", one_line(&why)),
        };
        true
    }

    /// A key of the review.
    pub fn review_key(&mut self, action: Action) {
        let posting = self.review_is_posting();
        let Some(open) = &mut self.review else { return };
        match open.asking.take() {
            Some(Asking::Words { about, line }) => return self.review_words_key(action, about, line),
            Some(Asking::Post) => {
                match action {
                    Action::Enter => self.post_review(),
                    Action::Leave => {}
                    _ => open.asking = Some(Asking::Post),
                }
                return;
            }
            None => {}
        }
        let changes = matches!(action, Action::Choose | Action::Words | Action::Add | Action::Post);
        if changes {
            self.status.clear();
            if posting {
                // What was posted is found again by the names of the remarks, so they stay.
                self.status = "the remarks can be changed when they are posted".into();
                return;
            }
        }
        match action {
            Action::Up => open.step(false, 1),
            Action::Down => open.step(true, 1),
            Action::PageUp => open.step(false, PAGE),
            Action::PageDown => open.step(true, PAGE),
            Action::Top => open.step(false, usize::MAX),
            Action::Bottom => open.step(true, usize::MAX),
            Action::NextStep | Action::PreviousStep => {
                let next = action == Action::NextStep;
                match open.page.next_remark(next) {
                    true => open.moved(),
                    false => self.status = format!("there is no remark {} this", if next { "after" } else { "before" }),
                }
            }
            Action::Enter => {
                if let Some(file) = open.file() {
                    open.page.toggle_file(file);
                    open.moved();
                }
            }
            Action::Choose => {
                self.status = match (open.page.review().cannot_post(), open.page.remark()) {
                    (Some(why), _) => format!("nothing can be posted: {why}"),
                    (None, None) => "go to a remark first; n goes to the next one".into(),
                    (None, Some(at)) => open.page.toggle(at).err().unwrap_or_default(),
                };
            }
            Action::Words => match open.page.remark() {
                None => self.status = "go to a remark first; n goes to the next one".into(),
                Some(at) if open.page.review().remarks[at].posted => self.status = "it is posted already".into(),
                Some(at) => {
                    let mut line = Repl::default();
                    line.set_text(&typed(&open.page.review().remarks[at].words).collect::<String>());
                    open.asking = Some(Asking::Words { about: About::Remark(at, line.text()), line });
                }
            },
            Action::Add => match open.page.place() {
                None => self.status = "go to a line of the diff first".into(),
                Some(place) => open.asking = Some(Asking::Words { about: About::Line(place), line: Repl::default() }),
            },
            Action::Post => {
                let review = open.page.review();
                match (review.cannot_post(), review.chosen().count()) {
                    (Some(why), _) => self.status = format!("nothing can be posted: {why}"),
                    (None, 0) => self.status = "no remark is chosen; Space chooses one".into(),
                    (None, _) if self.posting.is_some() => self.status = "another review is being posted".into(),
                    (None, _) => open.asking = Some(Asking::Post),
                }
            }
            Action::Editor => self.edit_reviewed(),
            Action::Leave => self.review = None,
            _ => {}
        }
    }

    /// A key while the words of a remark are typed.
    fn review_words_key(&mut self, action: Action, about: About, mut line: Repl) {
        match action {
            Action::Leave => return,
            Action::Enter => {
                self.status.clear();
                match self.keep_words(&about, &line.text()) {
                    Ok(()) => return,
                    Err(why) => self.status = one_line(&why),
                }
            }
            Action::Erase => line.backspace(),
            Action::EraseNext => line.delete(),
            Action::CursorLeft => line.left(),
            Action::CursorRight => line.right(),
            Action::LineStart => line.home(),
            Action::LineEnd => line.end(),
            _ => {}
        }
        if let Some(open) = &mut self.review {
            open.asking = Some(Asking::Words { about, line });
        }
    }

    /// Give the words to their remark. With an error they are still to be typed.
    fn keep_words(&mut self, about: &About, words: &str) -> Result<(), String> {
        let Some(open) = &mut self.review else { return Ok(()) };
        let done = match about {
            // The line has no line ends, so what was not touched would lose those that it had.
            About::Remark(_, before) if before == words => Ok(()),
            About::Remark(at, _) => {
                let removes = words.trim().is_empty() && open.page.review().remarks[*at].by == By::You;
                let done = open.page.reword(*at, words);
                // Another remark has its place now, so the words cannot be tried again.
                if removes {
                    self.status = done.err().unwrap_or_default();
                    Ok(())
                } else {
                    done
                }
            }
            About::Line(place) => {
                let before = open.page.review().remarks.len();
                match open.page.add(place.clone(), None, words) {
                    // It is on the page, and only the file could not be written.
                    Err(why) if open.page.review().remarks.len() > before => {
                        self.status = one_line(&why);
                        Ok(())
                    }
                    done => done,
                }
            }
        };
        open.moved();
        done
    }

    /// Put `text` where the words of a remark are typed. Returns whether a review is open, which
    /// takes no text that is pasted for keys, because one of them posts.
    pub(crate) fn type_in_review(&mut self, text: &str) -> bool {
        let Some(open) = &mut self.review else { return false };
        if let Some(Asking::Words { line, .. }) = &mut open.asking
            && self.help.is_none()
            && self.palette.is_none()
        {
            typed(text).for_each(|c| line.insert(c));
        }
        true
    }

    /// Post the chosen remarks on a thread.
    fn post_review(&mut self) {
        let Some(open) = self.review.as_ref().filter(|_| self.posting.is_none()) else { return };
        let (review, poster, folder) = (open.page.review().clone(), open.poster.clone(), open.page.folder.clone());
        let (tx, waiting) = mpsc::channel();
        let waker = self.waker.clone();
        self.posting = Some(Posting { folder: folder.clone(), waiting });
        self.context.spawn(move || {
            let _wake = waker.on_drop();
            let tx = tx;
            // Without the session nobody else writes down what was posted.
            if let Err(mpsc::SendError(Ok(posted))) = tx.send(poster(&review)) {
                let _ = keep(&folder, &posted);
            }
        });
    }

    fn edit_reviewed(&mut self) {
        let Some(open) = &self.review else { return };
        let Some((file, line)) = open.place() else { return };
        let root = self.findings.root().map(Path::to_path_buf).or_else(|| self.source_root.as_ref().map(PathBuf::from));
        // git names the files from the top of the repository, which the project can be a part of.
        let root = match open.page.review().subject.kind {
            reviews::source::Kind::Project => root,
            _ => root.map(|root| reviews::source::toplevel(&root).unwrap_or(root)),
        };
        self.open_file_in_editor(root.as_deref(), &file, line);
    }

    /// A click chooses a row, and folds a file.
    pub fn click_review(&mut self, row: u16) {
        let Some(open) = self.review.as_mut().filter(|r| r.asking.is_none()) else { return };
        let Some(&(_, at)) = open.rows.iter().find(|(y, _)| *y == row) else { return };
        if open.page.at() != at {
            open.page.choose(at);
            open.moved();
        }
        if let Row::File(file) = open.page.rows()[at] {
            open.page.toggle_file(file);
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
