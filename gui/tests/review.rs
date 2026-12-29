//! Reviews: asking for one, reading it, and posting its remarks through something that stands in
//! for GitHub.

#![cfg(unix)]

#[path = "support/made_review.rs"]
mod made;
mod support;

use chennai::hub::{Kind, Status};
use chennai::reviews::github::Open;
use chennai::reviews::{Page, Posted, Review, Row};
use chennai_gui::state::workflows::Item;
use chennai_gui::state::{Section, State};
use rune::{Key, Mods, Runtime};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use support::*;

fn update(rt: &mut Runtime<State>, change: impl FnOnce(&mut State, &mut rune::Tx) + Send + 'static) {
    rt.state.jobs.handle().unwrap().update(change);
    settle(rt);
}

fn letter(rt: &mut Runtime<State>, c: &str) {
    press(rt, Key::Text(c.into()), Mods::default());
}

fn key(rt: &mut Runtime<State>, key: Key) {
    press(rt, key, Mods::default());
}

/// A window on the Workflows of a project, that never asks GitHub.
fn window(dir: &Path) -> Runtime<State> {
    let program = dir.join("run.sh");
    support::program::write(&program, made::SCRIPT);
    let root = dir.join("shop");
    std::fs::create_dir(&root).unwrap();
    let mut state = State::default();
    state.github.pulls = Arc::new(|_| Ok(Vec::new()));
    state.github.post = Arc::new(|_| panic!("nothing is posted here"));
    let mut rt = start(state);
    open(&mut rt, scanned(&root));
    update(&mut rt, move |s, _| {
        s.hub.set_program(program);
        s.go(Section::Workflows);
    });
    rt
}

/// A window that reads `review`, and the folder of it.
fn reading(dir: &Path, review: &Review) -> (Runtime<State>, PathBuf) {
    let mut rt = window(dir);
    update(&mut rt, |s, tx| s.start_review("#26".into(), tx));
    wait(&mut rt, |rt| rt.state.workflow(1).is_some_and(|w| w.status == Status::Done));
    let folder = rt.state.workflow(1).unwrap().folder.clone();
    review.save(&folder).unwrap();
    key(&mut rt, Key::Enter);
    wait(&mut rt, |rt| page(rt).is_some() && has(rt, "review-remark-aaaaaaaaaaaa"));
    (rt, folder)
}

fn page(rt: &Runtime<State>) -> Option<&Page> {
    rt.state.workflows.review.as_ref()?.page.as_ref()
}

fn row(rt: &Runtime<State>) -> Row {
    let page = page(rt).unwrap();
    page.rows()[page.at()]
}

fn toasted(rt: &Runtime<State>, words: &str) -> bool {
    rt.state.toasts.iter().any(|t| t.text.contains(words))
}

/// Have the posting wait for an answer that the test gives.
fn answered(rt: &mut Runtime<State>) -> (Sender<Result<Posted, String>>, Receiver<Vec<String>>) {
    let (give, take) = channel();
    let (tell, asked) = channel();
    let (take, tell) = (Mutex::new(take), Mutex::new(tell));
    rt.state.github.post = Arc::new(move |review: &Review| {
        tell.lock().unwrap().send(review.chosen().map(|r| r.words.clone()).collect()).unwrap();
        take.lock().unwrap().recv().unwrap()
    });
    (give, asked)
}

fn done(ids: &[&str]) -> Result<Posted, String> {
    let ids: Vec<String> = ids.iter().map(|id| id.to_string()).collect();
    Ok(Posted { new: ids.len(), ids, url: Some("https://github.com/o/hosts/pull/26#review".into()) })
}

#[test]
fn a_review_is_asked_for_by_words_or_by_an_open_pull_request() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = window(dir.path());
    let root = dir.path().join("shop");
    rt.state.github.pulls = Arc::new(move |asked| {
        assert_eq!(asked, root);
        let title = "Let a request say how often\u{202e}".into();
        Ok(vec![Open { number: 26, title, author: "someone".into(), draft: true }])
    });
    click(&mut rt, "start-review");
    wait(&mut rt, |rt| has(rt, "review-pull-26"));
    let said = tree(&rt);
    assert!(said.contains("Let a request say how oftenU+202E, by someone, a draft"), "{said}");

    // What cannot be reviewed is told below the field, and nothing starts.
    text(&mut rt, "a b");
    key(&mut rt, Key::Enter);
    assert!(has(&rt, "review-target-why") && rt.state.workflows_here().count() == 0);
    key(&mut rt, Key::Backspace);
    assert!(rt.state.workflows.ask_review.as_ref().unwrap().why.is_none());

    click(&mut rt, "review-pull-26");
    assert!(!rt.state.modal());
    letter(&mut rt, "e");
    text(&mut rt, "main...x");
    key(&mut rt, Key::Enter);
    let asked: Vec<String> = rt.state.workflows_here().map(|w| w.kind.about()).collect();
    assert_eq!(asked, ["#26", "main...x"]);
    assert!(rt.state.workflows_here().all(|w| matches!(w.kind, Kind::Review(_))));
}

#[test]
fn pull_requests_that_cannot_be_listed_say_why_and_the_words_still_work() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = window(dir.path());
    rt.state.github.pulls = Arc::new(|_| Err("This folder has no remote on GitHub.".into()));
    letter(&mut rt, "e");
    wait(&mut rt, |rt| tree(rt).contains("no remote on GitHub"));
    // Without words it is about the changes since the default branch.
    click(&mut rt, "ask-review-start");
    assert_eq!(rt.state.workflow(1).unwrap().kind.about(), "your changes");
}

#[test]
fn a_run_without_a_review_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let mut rt = window(dir.path());
    update(&mut rt, |s, tx| s.start_review(String::new(), tx));
    wait(&mut rt, |rt| rt.state.workflow(1).is_some_and(|w| w.status == Status::Done));
    key(&mut rt, Key::Enter);
    wait(&mut rt, |rt| toasted(rt, "there is no saved review"));
    assert!(rt.state.workflows.review.is_none() && has(&rt, "workflow-list"));
}

#[test]
fn the_page_shows_the_change_with_its_remarks_and_files_fold() {
    let dir = tempfile::tempdir().unwrap();
    let (mut rt, _) = reading(dir.path(), &made::review());
    let said = tree(&rt);
    for part in [
        "Pull request 26 of o/hosts",
        "2 remarks in 3 changed files. 1 more was left out.",
        "The rules did not see all of the code",
        "Line 13, added:     return subprocess.run(command, shell=True)",
        "Line 11, removed:     return subprocess.run",
        "Suggested instead",
        "Also at web/users.py:40",
        "the placeholder that was here.U+202E",
        "README.md, folded, +1  -0",
    ] {
        assert!(said.contains(part), "no {part:?} in {said}");
    }
    // It begins at the first remark, and the keys of the runs do nothing behind it.
    assert_eq!(row(&rt), Row::Remark(0));
    letter(&mut rt, "s");
    assert_eq!(rt.state.workflows_here().count(), 1);
    letter(&mut rt, "n");
    assert_eq!(row(&rt), Row::Remark(1));
    letter(&mut rt, "p");
    letter(&mut rt, "k");
    assert_eq!(row(&rt), Row::Code { file: 0, hunk: 0, line: 7 });
    key(&mut rt, Key::Down);
    assert_eq!(row(&rt), Row::Remark(0));

    // Enter folds the file of the chosen row, which is chosen then.
    key(&mut rt, Key::Enter);
    assert_eq!(row(&rt), Row::File(0));
    wait(&mut rt, |rt| !has(rt, "review-remark-aaaaaaaaaaaa"));
    click(&mut rt, "review-file-2");
    wait(&mut rt, |rt| has(rt, "review-2-0-1"));
    assert_eq!(row(&rt), Row::File(2));
    // The row that was pressed does not keep Enter for itself.
    letter(&mut rt, "k");
    assert_eq!(row(&rt), Row::Code { file: 1, hunk: 0, line: 4 });
    key(&mut rt, Key::Enter);
    assert!(!page(&rt).unwrap().is_open(1) && page(&rt).unwrap().is_open(2));
    key(&mut rt, Key::Escape);
    assert!(rt.state.workflows.review.is_none() && has(&rt, "workflow-list"));
}

#[test]
fn the_marked_columns_are_where_the_text_is_drawn() {
    let page = Page::new(Path::new("."), made::review());
    let marked = |hunk, line, file| {
        let (text, marks) = chennai_gui::state::review::line_text(&page, file, hunk, line);
        marks.into_iter().map(|range| text[range].to_string()).collect::<Vec<_>>()
    };
    assert_eq!(marked(0, 7, 0), ["subprocess.run(command, shell=True)"]);
    // A tab is one column of the file and several of the page.
    assert_eq!(marked(0, 2, 1), ["name"]);
}

#[test]
fn remarks_are_chosen_reworded_and_added_and_an_earlier_run_shows_them() {
    let dir = tempfile::tempdir().unwrap();
    let (mut rt, folder) = reading(dir.path(), &made::review());
    letter(&mut rt, " ");
    assert!(!Review::load(&folder).unwrap().remarks[0].chosen);
    assert!(tree(&rt).contains("Post 1 comment"));
    // Going to the second remark brings it into view, however high the lines of the font are.
    letter(&mut rt, "n");
    key(&mut rt, Key::Up);
    assert!(matches!(row(&rt), Row::Code { .. }));
    click(&mut rt, "review-post-bbbbbbbbbbbb");
    assert_eq!(row(&rt), Row::Remark(1));
    letter(&mut rt, "P");
    assert!(toasted(&rt, "No remark is chosen") && !rt.state.modal());
    letter(&mut rt, " ");
    assert!(Review::load(&folder).unwrap().remarks[1].chosen);

    // Words that are being typed are not lost by closing the page.
    letter(&mut rt, "p");
    letter(&mut rt, "e");
    wait(&mut rt, |rt| has(rt, "review-words"));
    text(&mut rt, "Mine. ");
    click(&mut rt, "review-close");
    assert!(toasted(&rt, "Save the words") && page(&rt).is_some());
    click(&mut rt, "review-words-save");
    let saved = Review::load(&folder).unwrap();
    assert!(saved.remarks[0].own_words && saved.remarks[0].words.contains("Mine."), "{}", saved.remarks[0].words);

    // A remark of one's own goes below the chosen line, and Esc leaves the field.
    letter(&mut rt, "c");
    assert!(toasted(&rt, "Choose a line of the change first"));
    (0..4).for_each(|_| key(&mut rt, Key::Up));
    assert_eq!(row(&rt), Row::Code { file: 0, hunk: 0, line: 4 });
    letter(&mut rt, "c");
    wait(&mut rt, |rt| has(rt, "review-words"));
    key(&mut rt, Key::Enter);
    assert!(has(&rt, "review-words-why"), "a remark needs words");
    text(&mut rt, "Is this a number?");
    key(&mut rt, Key::Enter);
    let saved = Review::load(&folder).unwrap();
    let own = saved.remarks.iter().find(|r| r.words == "Is this a number?").unwrap();
    assert_eq!((own.place.line, own.place.file.as_str()), (10, "web/ping.py"));
    assert!(matches!(row(&rt), Row::Remark(_)) && tree(&rt).contains("yours"));
    letter(&mut rt, "e");
    text(&mut rt, "x");
    key(&mut rt, Key::Escape);
    assert!(page(&rt).is_some() && rt.state.workflows.review.as_ref().unwrap().edit.is_none());
    assert_eq!(Review::load(&folder).unwrap(), saved);

    // The same review is there as an earlier run.
    key(&mut rt, Key::Escape);
    update(&mut rt, |s, tx| s.remove_workflow(1, tx));
    wait(&mut rt, |rt| matches!(rt.state.chosen_workflow(), Some(Item::Past(_))));
    key(&mut rt, Key::Enter);
    wait(&mut rt, |rt| tree(rt).contains("Is this a number?"));
}

#[test]
fn posting_is_asked_about_done_once_and_noted() {
    let dir = tempfile::tempdir().unwrap();
    let (mut rt, folder) = reading(dir.path(), &made::review());
    let (give, asked) = answered(&mut rt);
    letter(&mut rt, "P");
    assert!(has(&rt, "review-where"));
    let said = tree(&rt);
    assert!(said.contains("Post 2 comments?") && said.contains("As one review of pull request 26 of o/hosts"), "{said}");
    click(&mut rt, "review-confirm-cancel");
    assert!(!rt.state.is_posting());
    click(&mut rt, "review-post");
    click(&mut rt, "review-confirm-post");
    wait(&mut rt, |rt| tree(rt).contains("Posting 2 comments"));

    // Neither a second posting nor a change while the first one goes on.
    letter(&mut rt, "P");
    assert!(!rt.state.modal() && toasted(&rt, "being posted"));
    letter(&mut rt, " ");
    letter(&mut rt, "e");
    assert!(rt.state.workflows.review.as_ref().unwrap().edit.is_none());
    assert_eq!(page(&rt).unwrap().review().chosen().count(), 2);

    // What went wrong is shown, and all stays as it was.
    give.send(Err("GitHub: Not Found".into())).unwrap();
    wait(&mut rt, |rt| tree(rt).contains("Nothing was posted: GitHub: Not Found"));
    assert_eq!(Review::load(&folder).unwrap().chosen().count(), 2);
    click(&mut rt, "review-post");
    click(&mut rt, "review-confirm-post");
    give.send(done(&["aaaaaaaaaaaa", "bbbbbbbbbbbb"])).unwrap();
    wait(&mut rt, |rt| tree(rt).contains("2 comment(s) posted: https://github.com/o/hosts/pull/26#review"));
    assert_eq!(asked.try_iter().map(|words| words.len()).collect::<Vec<_>>(), [2, 2]);
    assert!(Review::load(&folder).unwrap().remarks.iter().all(|r| r.posted));
    letter(&mut rt, "P");
    assert!(!rt.state.modal(), "all of it is posted");
}

#[test]
fn what_was_posted_is_noted_when_the_page_was_closed_or_another_project_is_shown() {
    let dir = tempfile::tempdir().unwrap();
    let (mut rt, folder) = reading(dir.path(), &made::review());
    let (give, _asked) = answered(&mut rt);
    let first = rt.state.shown.unwrap();
    letter(&mut rt, " ");
    letter(&mut rt, "P");
    click(&mut rt, "review-confirm-post");
    key(&mut rt, Key::Escape);
    assert!(rt.state.workflows.review.is_none());
    // A page that is opened again knows that the posting goes on.
    key(&mut rt, Key::Enter);
    wait(&mut rt, |rt| page(rt).is_some());
    assert!(rt.state.is_posting());

    let other = dir.path().join("other");
    std::fs::create_dir(&other).unwrap();
    open(&mut rt, scanned(&other));
    update(&mut rt, |s, _| s.go(Section::Workflows));
    give.send(done(&["bbbbbbbbbbbb"])).unwrap();
    wait(&mut rt, |rt| toasted(rt, "Pull request 26 of o/hosts: 1 comment(s) posted"));
    assert!(rt.state.workflows.review.is_none() && rt.state.shown != Some(first));
    let saved = Review::load(&folder).unwrap();
    assert_eq!(saved.remarks.iter().map(|r| r.posted).collect::<Vec<_>>(), [false, true]);
    update(&mut rt, |s, tx| s.switch_project(0, tx));
    assert!(page(&rt).unwrap().review().remarks[1].posted && !rt.state.is_posting());

    // The same with the project closed.
    letter(&mut rt, " ");
    letter(&mut rt, "P");
    click(&mut rt, "review-confirm-post");
    update(&mut rt, move |s, _| s.end_project(first));
    give.send(done(&["aaaaaaaaaaaa"])).unwrap();
    wait(&mut rt, |rt| rt.state.posting.is_empty());
    assert!(Review::load(&folder).unwrap().remarks.iter().all(|r| r.posted));
}

#[test]
fn a_review_of_changes_cannot_be_posted_and_says_why() {
    let dir = tempfile::tempdir().unwrap();
    let mut review = made::review();
    review.subject.kind = chennai::reviews::Kind::Changes;
    let (mut rt, _) = reading(dir.path(), &review);
    assert!(tree(&rt).contains("Nothing can be posted: only a pull request or a commit"));
    click(&mut rt, "review-post");
    assert!(!rt.state.modal());
    letter(&mut rt, "P");
    assert!(!rt.state.modal() && toasted(&rt, "only a pull request"));
}

/// 300 files with 40,000 lines, all of them open.
#[test]
fn only_the_rows_on_screen_of_a_large_change_are_built() {
    let dir = tempfile::tempdir().unwrap();
    let mut review = made::review();
    for file in 0..300 {
        review.patch.push_str(&format!("diff --git a/f{file}.py b/f{file}.py\n--- a/f{file}.py\n+++ b/f{file}.py\n@@ -0,0 +1,134 @@\n"));
        (0..134).for_each(|line| review.patch.push_str(&format!("+    value_{line} = call(\"{file}\", {line})  # one\n")));
    }
    let (mut rt, _) = reading(dir.path(), &review);
    update(&mut rt, |s, tx| (3..303).for_each(|file| s.fold_review_file(Some(file), tx)));
    assert!(page(&rt).unwrap().rows().len() > 40_000);
    for _ in 0..10 {
        update(&mut rt, |s, tx| s.move_in_review(true, 3000, tx));
    }
    let built = rt.elements().iter().filter(|e| e.key.as_deref().is_some_and(|k| k.starts_with("review-"))).count();
    assert!(built < 400, "{built} rows are built");
}

#[test]
fn a_review_without_a_diff_shows_the_code_of_its_remarks_and_offers_no_posting() {
    let dir = tempfile::tempdir().unwrap();
    let mut review = made::review();
    review.subject.kind = chennai::reviews::Kind::Project;
    review.patch.clear();
    let (mut rt, folder) = reading(dir.path(), &review);
    let said = tree(&rt);
    assert!(has(&rt, "review-code") && said.contains(review.remarks[0].code.trim()), "{said}");
    assert!(!has(&rt, &format!("review-post-{}", review.remarks[0].id)));
    letter(&mut rt, " ");
    assert!(toasted(&rt, "Nothing can be posted"));
    assert_eq!(Review::load(&folder).unwrap().chosen().count(), review.chosen().count());
}
