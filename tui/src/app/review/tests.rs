use super::*;
use crate::app::Panel;
use crate::keys::{handle_key, handle_mouse, handle_paste};
use crate::model::Summary;
use crate::reviews::tests::{remark, review};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A review with a remark on some columns of a line. Nothing of it can be posted by accident.
pub(crate) fn page(folder: &Path) -> ReviewPage {
    let mut one = remark("app.py", 4, "    os.system(v)");
    one.place.columns = Some((5, 14));
    one.words = "The shell runs what a visitor sends.".into();
    let mut two = remark("other.py", 1, "y");
    two.words = "Second.".into();
    ReviewPage::new(Page::new(folder, review(vec![one, two]))).posted_by(|_| Err("a test posts nothing".into()))
}

/// A review in which every text is `odd`.
pub(crate) fn odd(odd: &str) -> ReviewPage {
    let mut one = remark("app.py", 1, odd);
    one.place.file = odd.into();
    one.words = odd.into();
    one.suggestion = Some(odd.into());
    one.also = vec![one.place.clone()];
    let mut all = review(vec![one]);
    all.patch = format!("diff --git a/{odd} b/{odd}\n--- a/{odd}\n+++ b/{odd}\n@@ -1 +1 @@ {odd}\n-{odd}\n+{odd}x\n");
    all.subject.title = odd.into();
    all.notes = vec![odd.into()];
    ReviewPage::new(Page::new(Path::new("/nonexistent"), all))
}

pub(crate) fn app(page: ReviewPage) -> App {
    let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
    app.focus = Panel::Output;
    app.review = Some(Box::new(page));
    app
}

fn press(app: &mut App, code: KeyCode) {
    handle_key(app, KeyEvent::new(code, KeyModifiers::NONE), Path::new("/nonexistent"));
}

fn type_in(app: &mut App, text: &str) {
    text.chars().for_each(|c| press(app, KeyCode::Char(c)));
}

fn open(app: &App) -> &ReviewPage {
    app.review.as_ref().unwrap()
}

fn remarks(app: &App) -> &[reviews::Remark] {
    &open(app).page.review().remarks
}

fn waited(app: &mut App) {
    let start = Instant::now();
    while app.posting.is_some() {
        app.poll_review();
        assert!(start.elapsed() < Duration::from_secs(5), "nothing came of the posting");
        std::thread::yield_now();
    }
}

fn all_posted(review: &Review) -> Result<Posted, String> {
    let ids: Vec<String> = review.chosen().map(|r| r.id.clone()).collect();
    Ok(Posted { new: ids.len(), ids, url: Some("https://github.com/o/r/pull/1#x".into()) })
}

/// A poster that waits until the returned sender sends or is dropped.
fn slow() -> (mpsc::Sender<()>, impl Fn(&Review) -> Result<Posted, String> + Send + Sync + 'static) {
    let (go, wait) = mpsc::channel();
    let wait = Mutex::new(wait);
    (go, move |review: &Review| {
        let _ = wait.lock().unwrap().recv();
        all_posted(review)
    })
}

#[test]
fn the_keys_go_through_the_remarks_fold_files_and_choose() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = app(page(dir.path()));
    assert_eq!(open(&app).page.remark(), Some(0));
    press(&mut app, KeyCode::Char('n'));
    assert_eq!(open(&app).page.remark(), Some(1));
    press(&mut app, KeyCode::Char('n'));
    assert_eq!(app.status, "there is no remark after this");
    press(&mut app, KeyCode::Char(' '));
    assert!(app.status.is_empty() && !remarks(&app)[1].chosen);
    assert!(!Review::load(dir.path()).unwrap().remarks[1].chosen, "it is kept at once");
    press(&mut app, KeyCode::Char('p'));
    press(&mut app, KeyCode::Up);
    press(&mut app, KeyCode::Char(' '));
    assert!(app.status.contains("go to a remark first"));
    // Enter folds the file of the row, whichever row that is.
    press(&mut app, KeyCode::Enter);
    assert!(!open(&app).page.is_open(0) && open(&app).page.at() == 0);
    press(&mut app, KeyCode::End);
    assert_eq!(open(&app).page.remark(), Some(1));
    press(&mut app, KeyCode::Char('?'));
    assert!(app.help.is_some());
    press(&mut app, KeyCode::Esc);
    press(&mut app, KeyCode::Esc);
    assert!(app.review.is_none() && !app.should_quit);
}

#[test]
fn words_are_typed_pasted_and_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = app(page(dir.path()));
    press(&mut app, KeyCode::Char('e'));
    type_in(&mut app, " q");
    press(&mut app, KeyCode::Esc);
    assert_eq!(remarks(&app)[0].words, "The shell runs what a visitor sends.");
    // Without a change they stay those of the model.
    press(&mut app, KeyCode::Char('e'));
    press(&mut app, KeyCode::Enter);
    assert!(!remarks(&app)[0].own_words);

    press(&mut app, KeyCode::Char('e'));
    press(&mut app, KeyCode::Home);
    // Neither the line ends nor the letters of what is pasted are keys.
    assert!(handle_paste(&mut app, "P\r\ny \u{6f22}\u{1b}\u{202e}\u{1f468}\u{200d}\u{1f4bb}\t"));
    press(&mut app, KeyCode::End);
    press(&mut app, KeyCode::Backspace);
    press(&mut app, KeyCode::Enter);
    let words = "P y \u{6f22}\u{1f468}\u{200d}\u{1f4bb} The shell runs what a visitor sends";
    assert_eq!(remarks(&app)[0].words, words);
    assert!(remarks(&app)[0].own_words && open(&app).asking.is_none());
    assert_eq!(Review::load(dir.path()).unwrap().remarks[0].words, words);

    // What cannot be kept is still there to be typed.
    press(&mut app, KeyCode::Char('e'));
    (0..100).for_each(|_| press(&mut app, KeyCode::Backspace));
    press(&mut app, KeyCode::Enter);
    assert!(app.status.contains("a remark needs words") && open(&app).asking.is_some());
    press(&mut app, KeyCode::Esc);

    // Outside of a line a pasted text does nothing.
    assert!(handle_paste(&mut app, "Py"));
    assert!(open(&app).asking.is_none() && app.posting.is_none());
}

#[test]
fn a_remark_is_added_on_a_line_and_taken_away_again() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = app(page(dir.path()));
    press(&mut app, KeyCode::Char('c'));
    assert!(app.status.contains("go to a line of the diff"));
    (0..2).for_each(|_| press(&mut app, KeyCode::Char('k')));
    press(&mut app, KeyCode::Char('c'));
    type_in(&mut app, "Why?");
    press(&mut app, KeyCode::Enter);
    let at = open(&app).page.remark().unwrap();
    let mine = &remarks(&app)[at];
    assert_eq!((mine.words.as_str(), mine.by, mine.place.side), ("Why?", By::You, Side::Old));
    assert_eq!(remarks(&app).len(), 3);
    press(&mut app, KeyCode::Char('e'));
    (0..4).for_each(|_| press(&mut app, KeyCode::Backspace));
    press(&mut app, KeyCode::Enter);
    assert_eq!((remarks(&app).len(), open(&app).asking.is_none()), (2, true));
}

#[test]
fn the_chosen_remarks_are_posted_once_after_a_question() {
    let dir = tempfile::tempdir().unwrap();
    let (go, poster) = slow();
    let mut app = app(page(dir.path()).posted_by(poster));
    press(&mut app, KeyCode::Char('P'));
    assert_eq!(open(&app).question(), "Post 2 remarks as one review of pull request 1 of o/r?");
    // Neither Enter nor another key posts.
    press(&mut app, KeyCode::Enter);
    press(&mut app, KeyCode::Char('P'));
    assert!(matches!(open(&app).asking, Some(Asking::Post)) && app.posting.is_none());
    press(&mut app, KeyCode::Char('n'));
    assert!(open(&app).asking.is_none() && app.posting.is_none());

    press(&mut app, KeyCode::Char('P'));
    press(&mut app, KeyCode::Char('y'));
    assert!(app.review_is_posting());
    for c in ['P', ' ', 'e'] {
        press(&mut app, KeyCode::Char(c));
        assert!(app.status.contains("when they are posted") && open(&app).asking.is_none());
    }
    go.send(()).unwrap();
    waited(&mut app);
    assert!(remarks(&app).iter().all(|r| r.posted));
    assert_eq!(app.status, "2 comment(s) posted: https://github.com/o/r/pull/1#x");
    assert!(Review::load(dir.path()).unwrap().remarks.iter().all(|r| r.posted));
    press(&mut app, KeyCode::Char('P'));
    assert!(app.status.contains("no remark is chosen"));
    press(&mut app, KeyCode::Char('e'));
    assert!(app.status.contains("posted already"));
}

#[test]
fn what_was_posted_is_noted_after_the_page_or_the_session_was_closed() {
    let dir = tempfile::tempdir().unwrap();
    let start = |go_with: ReviewPage| {
        go_with.page.review().save(dir.path()).unwrap();
        let mut app = app(go_with);
        press(&mut app, KeyCode::Char('P'));
        press(&mut app, KeyCode::Char('y'));
        press(&mut app, KeyCode::Esc);
        assert!(app.review.is_none() && app.posting.is_some());
        app
    };
    let posted = || Review::load(dir.path()).unwrap().remarks.iter().filter(|r| r.posted).count();

    let (go, poster) = slow();
    let mut app = start(page(dir.path()).posted_by(poster));
    // The page can be opened again meanwhile, and still says so.
    app.open_review(dir.path()).unwrap();
    assert!(app.review_is_posting());
    app.review = None;
    drop(go);
    waited(&mut app);
    assert_eq!(posted(), 2);

    let (go, poster) = slow();
    drop(start(page(dir.path()).posted_by(poster)));
    assert_eq!(posted(), 0);
    drop(go);
    let end = Instant::now() + Duration::from_secs(5);
    while posted() != 2 {
        assert!(Instant::now() < end);
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn an_error_of_the_posting_is_said_and_loses_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = app(page(dir.path()).posted_by(|_| Err("gh\nsays no".into())));
    for c in ['P', 'y'] {
        press(&mut app, KeyCode::Char(c));
    }
    waited(&mut app);
    assert_eq!(app.status, "the remarks were not posted: gh says no");
    assert_eq!(open(&app).page.review().chosen().count(), 2);
    press(&mut app, KeyCode::Char('P'));
    assert!(matches!(open(&app).asking, Some(Asking::Post)), "it can be tried again");
}

#[test]
fn a_review_of_changes_says_why_it_cannot_be_posted() {
    let dir = tempfile::tempdir().unwrap();
    let mut all = page(dir.path()).page.review().clone();
    all.subject.kind = reviews::source::Kind::Changes;
    let mut app = app(ReviewPage::new(Page::new(dir.path(), all)));
    for c in ['P', ' '] {
        app.status.clear();
        press(&mut app, KeyCode::Char(c));
        assert!(app.status.contains("only a pull request or a commit"), "{}", app.status);
        assert!(open(&app).asking.is_none() && remarks(&app)[0].chosen);
    }
}

#[test]
fn a_click_chooses_a_row_and_folds_a_file_and_a_missing_file_is_not_opened() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = app(page(dir.path()));
    crate::ui::testing::drawn(&mut app, &crate::ui::theme::Theme::dark(), 100, 40);
    let y = |app: &App, wanted| open(app).rows.iter().find(|(_, at)| *at == wanted).unwrap().0;
    let click = |app: &mut App, row| {
        let kind = MouseEventKind::Down(MouseButton::Left);
        handle_mouse(app, MouseEvent { kind, column: 9, row, modifiers: KeyModifiers::NONE });
    };
    let row = y(&app, 2);
    click(&mut app, row);
    assert_eq!(open(&app).page.at(), 2);
    let row = y(&app, 0);
    click(&mut app, row);
    assert!(!open(&app).page.is_open(0));
    app.findings.set_root(dir.path().to_path_buf());
    press(&mut app, KeyCode::Char('o'));
    assert!(app.status.contains("not in the project folder") && app.editor_request.is_none());
}
