//! Reviews of a change: what is asked before one starts, the page of one that has ended, and the
//! posting of its remarks. The page itself is the core's ([`chennai::reviews::Page`]); this drives
//! it from keys and buttons, and keeps what takes time off the window.

use super::State;
use super::jobs::panic_words;
use super::source::colour;
use super::workflows::Item;
use chennai::diff::Colours;
use chennai::hub::{Kind, Start};
use chennai::reviews::github::{self, Open};
use chennai::reviews::patch::Place;
use chennai::reviews::{Page, Posted, Review, Row, Target, source};
use chennai::views::one_line;
use rune::{TextEdit, Tx};
use rune_kit::syntax::Paint;
use std::ops::Range;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The key of the lines of the page, which scroll.
pub const LINES: &str = "review-lines";
/// The key of the field with the words of a remark.
pub const WORDS: &str = "review-words";
/// The most characters of a line that are drawn. Generated code can have a megabyte in one.
const LONG: usize = 1000;

type Post = dyn Fn(&Review) -> Result<Posted, String> + Send + Sync;
type Pulls = dyn Fn(&Path) -> Result<Vec<Open>, String> + Send + Sync;

/// What is asked of GitHub, on a thread. Tests put something else in its place.
#[derive(Clone)]
pub struct GitHub {
    pub post: Arc<Post>,
    /// The open pull requests of the repository that a folder is in.
    pub pulls: Arc<Pulls>,
}

impl Default for GitHub {
    fn default() -> Self {
        let pulls = |root: &Path| {
            let repo = source::repo_of(root).ok_or("This folder has no remote on GitHub.")?;
            github::open_pulls(&repo)
        };
        GitHub { post: Arc::new(chennai::reviews::post), pulls: Arc::new(pulls) }
    }
}

/// What is asked before a review.
#[derive(Default)]
pub struct Ask {
    pub text: TextEdit,
    /// Why what was typed cannot be reviewed.
    pub why: Option<String>,
    /// The open pull requests. Nothing while they are looked for.
    pub pulls: Option<Result<Vec<Open>, String>>,
    /// Tells a late answer apart.
    asked: u64,
}

/// The words of a remark while they are typed.
pub struct Edit {
    /// Where the field stands: a remark, or the line that a new one is about.
    pub row: Row,
    place: Option<Place>,
    pub text: TextEdit,
    /// The words before they were changed.
    before: String,
    /// Why they were not taken.
    pub why: Option<String>,
}

/// The review that is read in the place of the workflows page.
pub struct Reading {
    folder: PathBuf,
    /// Nothing while it is read.
    pub page: Option<Page>,
    /// The colours of the lines by file and piece. Empty until they are worked out.
    colours: Vec<Vec<Colours<Paint>>>,
    /// The characters of the longest line.
    pub widest: usize,
    pub edit: Option<Edit>,
    /// Whether it is asked if the chosen remarks are to be posted.
    pub confirming: bool,
    /// What became of the posting.
    pub said: Option<Result<String, String>>,
    /// Counts how often the rows changed, so that their keys are only read again then.
    pub laid_out: u64,
    asked: u64,
}

/// The key of a row, which stays the same while others come and go.
pub fn row_key(page: &Page, row: Row) -> String {
    match row {
        Row::File(file) => format!("review-file-{file}"),
        Row::Hunk { file, hunk } => format!("review-{file}-{hunk}"),
        Row::Code { file, hunk, line } => format!("review-{file}-{hunk}-{line}"),
        Row::Remark(at) => format!("review-remark-{}", page.review().remarks[at].id),
    }
}

/// The text of a line as it fits in one row, and the bytes of it that remarks mark.
pub fn line_text(page: &Page, file: usize, hunk: usize, line: usize) -> (String, Vec<Range<usize>>) {
    let (text, marks) = page.drawn(file, hunk, line);
    let mut text = text.replace('\n', " ");
    let end = |text: &str, column: usize| text.char_indices().nth(column).map_or(text.len(), |(at, _)| at);
    let most = end(&text, LONG);
    if most < text.len() {
        text.truncate(most);
        text.push('\u{2026}');
    }
    let marks = marks.into_iter().map(|(from, to)| end(&text, from)..end(&text, to)).collect();
    (text, marks)
}

/// The name of each file with the text of its pieces.
type Texts = Vec<(String, Vec<Vec<String>>)>;

fn texts(page: &Page) -> Texts {
    let hunk = |f: usize, h: usize, lines: usize| (0..lines).map(|l| line_text(page, f, h, l).0).collect();
    let file = |(f, file): (usize, &chennai::reviews::patch::File)| {
        (file.name.clone(), file.hunks.iter().enumerate().map(|(h, of)| hunk(f, h, of.lines.len())).collect())
    };
    page.files().iter().enumerate().map(file).collect()
}

/// Post `review`, and note in its folder what was posted. That is done here and not by the page,
/// which can be closed by the time that GitHub has answered.
fn post(post: &Post, folder: &Path, review: &Review) -> Result<Posted, String> {
    let posted = std::panic::catch_unwind(AssertUnwindSafe(|| post(review)));
    let posted = posted.unwrap_or_else(|panic| Err(format!("it stopped unexpectedly: {}", panic_words(&*panic))))?;
    let mut noted = review.clone();
    noted.was_posted(&posted);
    // What cannot be noted is found on GitHub by the next posting, and passed over.
    let _ = noted.save(folder);
    Ok(posted)
}

impl Reading {
    /// The colours of a line, when they are known.
    pub fn colours(&self, file: usize, hunk: usize, line: usize) -> &[(Range<usize>, Paint)] {
        self.colours.get(file).and_then(|f| f.get(hunk)?.get(line)).map_or(&[], Vec::as_slice)
    }

    /// How many remarks would be posted.
    pub fn count(&self) -> usize {
        self.page.as_ref().map_or(0, |p| p.review().chosen().count())
    }

    /// Whether the chosen row is a line that a remark can be added to.
    pub fn on_line(&self) -> bool {
        self.page.as_ref().is_some_and(|p| p.place().is_some())
    }

    fn scroll(&self, center: bool, tx: &mut Tx) {
        let Some(page) = &self.page else { return };
        let Some(row) = page.rows().get(page.at()) else { return };
        match center {
            true => tx.scroll_center_unless_visible_in(LINES, row_key(page, *row)),
            false => tx.scroll_into_view_in(LINES, row_key(page, *row)),
        }
    }
}

impl State {
    /// Ask what to review, and look for the open pull requests to choose from.
    pub fn ask_review(&mut self, tx: &mut Tx) {
        let Some(session) = self.session() else { return };
        let root = self.driver().and_then(|d| d.source_root()).map_or_else(|| session.path.clone(), PathBuf::from);
        self.workflows.reviews_asked += 1;
        let asked = self.workflows.reviews_asked;
        let mut ask = Ask { asked, ..Ask::default() };
        ask.text.focused = true;
        self.workflows.ask_review = Some(ask);
        tx.focus("review-target", false);
        let pulls = self.github.pulls.clone();
        self.jobs.run(
            move || pulls(&root),
            move |s, found, _| {
                if let Some(ask) = s.workflows.ask_review.as_mut().filter(|a| a.asked == asked) {
                    ask.pulls = Some(found);
                }
            },
        );
    }

    /// Start a review of what was typed.
    pub fn start_asked_review(&mut self, tx: &mut Tx) {
        let Some(ask) = &mut self.workflows.ask_review else { return };
        let words = ask.text.text.trim().to_string();
        match Target::parse(&words) {
            Ok(_) => self.start_review(words, tx),
            Err(why) => ask.why = Some(why),
        }
    }

    /// Start a review of what `words` name.
    pub fn start_review(&mut self, words: String, tx: &mut Tx) {
        // What was typed stays when it cannot start.
        if self.start_workflow(Start::Review(words), tx) {
            self.workflows.ask_review = None;
        }
    }

    pub fn is_review(&self, item: &Item) -> bool {
        match item {
            Item::Now(number) => self.workflow(*number).is_some_and(|w| matches!(w.kind, Kind::Review(_))),
            Item::Past(folder) => self.workflows.past.iter().any(|p| p.folder == *folder && p.kind() == "review"),
        }
    }

    /// Open the review that the run of `item` left.
    pub fn open_review(&mut self, item: &Item) {
        if let Some(folder) = self.folder_of(item) {
            self.workflows.compare = None;
            self.read_review(folder);
        }
    }

    fn read_review(&mut self, folder: PathBuf) {
        self.workflows.reviews_asked += 1;
        let asked = self.workflows.reviews_asked;
        self.workflows.review = Some(Reading {
            folder: folder.clone(),
            page: None,
            colours: Vec::new(),
            widest: 0,
            edit: None,
            confirming: false,
            said: None,
            laid_out: 0,
            asked,
        });
        let read = move || {
            let page = Page::load(&folder)?;
            let texts = texts(&page);
            let lines = texts.iter().flat_map(|(_, pieces)| pieces.iter().flatten());
            let widest = lines.map(|l| l.chars().count()).max().unwrap_or(0);
            Ok((page, texts, widest))
        };
        self.jobs.run(read, move |s, read: Result<_, String>, tx| {
            let Some(reading) = s.workflows.review.as_mut().filter(|r| r.asked == asked) else { return };
            let (page, texts, widest) = match read {
                Ok(read) => read,
                Err(why) => {
                    s.workflows.review = None;
                    s.toast(format!("The review cannot be shown: {why}"), tx);
                    return;
                }
            };
            (reading.page, reading.widest) = (Some(page), widest);
            tx.scroll_to_instant(LINES, 0.0, 0.0);
            reading.scroll(true, tx);
            s.colour_review(texts, asked);
        });
    }

    /// Work out the colours, which takes longer than the rest for a large change, so that the page
    /// is shown without them until then.
    fn colour_review(&mut self, texts: Texts, asked: u64) {
        let coloured = move || {
            let piece = |name: &str, lines| colour(name, lines).into_iter().map(|l| l.paints).collect();
            let file = |(name, pieces): (String, Vec<_>)| pieces.into_iter().map(|p| piece(&name, p)).collect();
            texts.into_iter().map(file).collect()
        };
        self.jobs.run(coloured, move |s, colours, _| {
            if let Some(reading) = s.workflows.review.as_mut().filter(|r| r.asked == asked) {
                reading.colours = colours;
            }
        });
    }

    pub fn close_review(&mut self, tx: &mut Tx) {
        if self.words_are_saved(tx) {
            self.workflows.review = None;
        }
    }

    /// Whether no words are being typed that would be lost. A field that was only opened is closed.
    pub(super) fn words_are_saved(&mut self, tx: &mut Tx) -> bool {
        let Some(reading) = &mut self.workflows.review else { return true };
        if reading.edit.as_ref().is_some_and(|e| e.text.text != e.before) {
            self.toast("Save the words that you type, or leave them with Esc", tx);
            return false;
        }
        reading.edit = None;
        true
    }

    /// Whether the remarks of the open review are being posted.
    pub fn is_posting(&self) -> bool {
        self.workflows.review.as_ref().is_some_and(|r| self.posting.contains(&r.folder))
    }

    /// Whether the remarks can be changed. While they are posted they stay as they were sent.
    fn can_change(&mut self, tx: &mut Tx) -> bool {
        if self.is_posting() {
            self.toast("The comments are being posted; wait until that is done", tx);
            return false;
        }
        true
    }

    /// Change the page with `change` and bring the chosen row into view.
    fn turn(&mut self, center: bool, tx: &mut Tx, change: impl FnOnce(&mut Page)) {
        let Some(reading) = &mut self.workflows.review else { return };
        let Some(page) = &mut reading.page else { return };
        change(page);
        reading.scroll(center, tx);
    }

    pub fn move_in_review(&mut self, down: bool, times: usize, tx: &mut Tx) {
        // Enter and Space are for the chosen row then, and not for one that was pressed before.
        tx.blur();
        self.turn(false, tx, |page| page.step(down, times));
    }

    pub fn next_remark(&mut self, down: bool, tx: &mut Tx) {
        tx.blur();
        self.turn(true, tx, |page| {
            page.next_remark(down);
        });
    }

    /// Choose the row that shows `row`, as pressing it does.
    pub fn choose_review_row(&mut self, row: Row) {
        let Some(page) = self.workflows.review.as_mut().and_then(|r| r.page.as_mut()) else { return };
        if let Some(at) = page.rows().iter().position(|r| *r == row) {
            page.choose(at);
        }
    }

    /// Fold or unfold a file, or the one of the chosen row.
    pub fn fold_review_file(&mut self, file: Option<usize>, tx: &mut Tx) {
        if !self.words_are_saved(tx) {
            return;
        }
        self.turn(false, tx, |page| {
            let chosen = page.rows().get(page.at()).map(|row| match *row {
                Row::File(file) | Row::Hunk { file, .. } | Row::Code { file, .. } => file,
                Row::Remark(at) => {
                    let name = &page.review().remarks[at].place.file;
                    page.files().iter().position(|f| f.name == *name).unwrap_or(0)
                }
            });
            if let Some(file) = file.or(chosen) {
                page.toggle_file(file);
            }
        });
        if let Some(reading) = &mut self.workflows.review {
            reading.laid_out += 1;
        }
    }

    /// The remark of the chosen row, or a word about there being none.
    fn chosen_remark(&mut self, tx: &mut Tx) -> Option<usize> {
        let chosen = self.workflows.review.as_ref()?.page.as_ref()?.remark();
        if chosen.is_none() {
            self.toast("Choose a remark first, with n or p", tx);
        }
        chosen
    }

    /// Choose a remark for posting or leave it out: `remark`, or that of the chosen row.
    pub fn toggle_remark(&mut self, remark: Option<usize>, tx: &mut Tx) {
        let Some(at) = remark.or_else(|| self.chosen_remark(tx)) else { return };
        if !self.can_change(tx) {
            return;
        }
        let Some(page) = self.workflows.review.as_mut().and_then(|r| r.page.as_mut()) else { return };
        if let Err(why) = page.toggle(at) {
            self.toast(why, tx);
        }
    }

    /// Open the field with the words of the chosen remark.
    pub fn reword_remark(&mut self, tx: &mut Tx) {
        let Some(at) = self.chosen_remark(tx) else { return };
        let Some(remark) = self.workflows.review.as_ref().and_then(|r| r.page.as_ref()?.review().remarks.get(at)) else { return };
        let (posted, words) = (remark.posted, remark.words.clone());
        if posted {
            self.toast("It is posted already", tx);
            return;
        }
        self.edit_words(Row::Remark(at), None, words, tx);
    }

    /// Open a field for a remark on the chosen line.
    pub fn add_remark(&mut self, tx: &mut Tx) {
        let Some(page) = self.workflows.review.as_ref().and_then(|r| r.page.as_ref()) else { return };
        match (page.place(), page.rows().get(page.at())) {
            (Some(place), Some(row)) => self.edit_words(*row, Some(place), String::new(), tx),
            _ => self.toast("Choose a line of the change first", tx),
        }
    }

    fn edit_words(&mut self, row: Row, place: Option<Place>, words: String, tx: &mut Tx) {
        if !self.can_change(tx) || !self.words_are_saved(tx) {
            return;
        }
        let Some(reading) = &mut self.workflows.review else { return };
        let mut text = TextEdit::new(words.clone());
        text.focused = true;
        reading.edit = Some(Edit { row, place, text, before: words, why: None });
        reading.scroll(false, tx);
        tx.focus(WORDS, false);
    }

    /// Take the words that were typed. They stay in the field when they are not taken.
    pub fn save_words(&mut self, tx: &mut Tx) {
        if !self.can_change(tx) {
            return;
        }
        let Some(reading) = &mut self.workflows.review else { return };
        let (Some(page), Some(edit)) = (&mut reading.page, &mut reading.edit) else { return };
        let count = page.review().remarks.len();
        let taken = match (edit.row, edit.place.clone()) {
            (Row::Remark(at), _) => page.reword(at, &edit.text.text),
            (_, Some(place)) => page.add(place, None, &edit.text.text),
            _ => Ok(()),
        };
        // A remark that came or went did so even when the file could not be written.
        let failed = match taken {
            Err(why) if page.review().remarks.len() == count => {
                edit.why = Some(why);
                return;
            }
            other => other.err(),
        };
        reading.edit = None;
        reading.laid_out += 1;
        reading.scroll(false, tx);
        tx.blur();
        if let Some(why) = failed {
            self.toast(why, tx);
        }
    }

    pub fn leave_words(&mut self, tx: &mut Tx) {
        if let Some(reading) = &mut self.workflows.review {
            reading.edit = None;
            tx.blur();
        }
    }

    /// Ask whether the chosen remarks are to be posted, or say why they cannot be.
    pub fn ask_post(&mut self, tx: &mut Tx) {
        let Some(reading) = &self.workflows.review else { return };
        let Some(page) = &reading.page else { return };
        let why = match page.review().cannot_post() {
            Some(why) => Some(format!("Nothing can be posted: {why}")),
            None if reading.count() == 0 => Some("No remark is chosen".into()),
            None => None,
        };
        if let Some(why) = why {
            self.toast(why, tx);
            return;
        }
        if self.can_change(tx)
            && self.words_are_saved(tx)
            && let Some(reading) = &mut self.workflows.review
        {
            reading.confirming = true;
        }
    }

    /// Post the chosen remarks.
    pub fn post_review(&mut self, tx: &mut Tx) {
        let Some(session) = self.shown else { return };
        let Some(reading) = &mut self.workflows.review else { return };
        reading.confirming = false;
        let Some(page) = &reading.page else { return };
        let (folder, review) = (reading.folder.clone(), page.review().clone());
        if !self.can_change(tx) {
            return;
        }
        if let Some(reading) = &mut self.workflows.review {
            reading.said = None;
        }
        self.posting.insert(folder.clone());
        let (github, about, there) = (self.github.post.clone(), one_line(&review.subject.words), folder.clone());
        // It is of the window, so that its end is heard of also when the project was closed.
        self.jobs.run_for_window(
            move || post(&*github, &there, &review),
            move |s, posted, tx| {
                s.posting.remove(&folder);
                let said = match &posted {
                    Ok(posted) => format!("{about}: {}", posted.words()),
                    Err(why) => format!("{about}: nothing was posted: {why}"),
                };
                let told = s.at_desk(session, |s| s.has_posted(&folder, posted)).unwrap_or(false);
                if !told || s.shown != Some(session) || s.section != super::Section::Workflows {
                    s.toast(said, tx);
                }
            },
        );
    }

    /// Show what became of the posting on the page of the review in `folder`. Returns whether it is
    /// open.
    fn has_posted(&mut self, folder: &Path, posted: Result<Posted, String>) -> bool {
        let Some(reading) = self.workflows.review.as_mut().filter(|r| r.folder == folder) else { return false };
        let Some(page) = &mut reading.page else {
            // It is being read, maybe from before this was noted in it.
            self.read_review(folder.to_path_buf());
            return false;
        };
        if let Ok(posted) = &posted {
            page.was_posted(posted);
        }
        reading.said = Some(posted.map(|p| p.words()));
        true
    }
}
