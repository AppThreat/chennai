use super::*;
use crate::reviews::github::Repo;

pub const PATCH: &str = "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n\
    @@ -2,4 +2,4 @@ def a(v):\n \n def a(v):\n-    check(v)\n+    os.system(v)\n     return\n\
    diff --git a/other.py b/other.py\n--- a/other.py\n+++ b/other.py\n@@ -1 +1 @@\n-x\n+y\n";

pub fn subject() -> Subject {
    Subject {
        kind: Kind::Pull,
        words: "Pull request 1 of o/r".into(),
        repo: Repo::new("github.com", "o", "r"),
        number: Some(1),
        base: "base".into(),
        head: "head".into(),
        ..Subject::default()
    }
}

pub fn remark(file: &str, line: u32, code: &str) -> Remark {
    let place = Place { file: file.into(), side: Side::New, line, end_line: line, columns: None };
    let mut remarks = [Remark::new(place, code.into(), Severity::Medium, "Words.".into(), By::Model)];
    name(&mut remarks, &[]);
    let [remark] = remarks;
    remark
}

pub fn review(remarks: Vec<Remark>) -> Review {
    Review { schema: SCHEMA.into(), subject: subject(), remarks, left_out: Vec::new(), notes: Vec::new(), files: 2, patch: PATCH.into() }
}

#[test]
fn a_remark_keeps_its_name_when_its_line_moves() {
    let first = remark("app.py", 4, "    os.system(v)");
    assert_eq!(first.id, remark("app.py", 90, "  os.system(v)").id);
    assert_ne!(first.id, remark("other.py", 4, "    os.system(v)").id);
    let mut twice = [first.clone(), first.clone()];
    name(&mut twice, &[]);
    assert_ne!(twice[0].id, twice[1].id);
}

#[test]
fn a_comment_has_the_lines_and_the_side_of_its_remark() {
    let mut remark = remark("app.py", 3, "def a(v):\n    os.system(v)");
    remark.place.end_line = 4;
    let comment = as_comment(&subject(), &remark);
    assert_eq!((&comment["start_line"], &comment["line"], &comment["side"]), (&json!(3), &json!(4), &json!("RIGHT")));
    remark.place = Place { side: Side::Old, line: 4, ..remark.place };
    let comment = as_comment(&subject(), &remark);
    assert!(comment["side"] == "LEFT" && comment.get("start_line").is_none());
}

#[test]
fn what_was_posted_is_not_chosen_again() {
    let mut review = review(vec![remark("app.py", 4, "a"), remark("app.py", 5, "b")]);
    review.was_posted(&Posted { ids: vec![review.remarks[0].id.clone()], new: 1, url: None });
    assert_eq!(review.chosen().map(|r| r.place.line).collect::<Vec<_>>(), [5]);
    review.subject.kind = Kind::Changes;
    assert!(post(&review).unwrap_err().contains("only a pull request"));
}

#[test]
fn a_page_shows_a_remark_below_its_line_and_takes_one_of_the_reader() {
    let folder = tempfile::tempdir().unwrap();
    let mut page = Page::new(folder.path(), review(vec![remark("app.py", 4, "    os.system(v)")]));
    // The file with a remark is open, and the page begins at the remark.
    assert!(page.is_open(0) && !page.is_open(1));
    assert_eq!(page.remark(), Some(0));
    assert_eq!(page.rows()[page.at() - 1], Row::Code { file: 0, hunk: 0, line: 3 });
    page.step(false, 2);
    let place = page.place().unwrap();
    assert_eq!((place.side, place.line), (Side::Old, 4));
    page.add(place, "Why is `check` gone?").unwrap();
    let own = &page.review().remarks[page.remark().unwrap()];
    assert!(own.own_words && own.by == By::You);
    assert_eq!(own.place.columns, Some((5, 10)));
    assert_eq!(page.drawn(0, 0, 2), ("    check(v)".into(), vec![(4, 9)]));

    page.reword(page.remark().unwrap(), "").unwrap();
    assert_eq!(page.review().remarks.len(), 1);
    assert!(page.reword(0, " ").is_err());
    page.toggle(0).unwrap();
    assert_eq!(page.review().chosen().count(), 0);
    page.toggle_file(0);
    assert_eq!(page.rows(), [Row::File(0), Row::File(1)]);
}

#[test]
fn a_review_of_all_of_the_code_lists_its_remarks_by_file() {
    let mut review = review(vec![remark("x.py", 4, "code")]);
    review.patch.clear();
    let page = Page::new(Path::new("."), review);
    assert_eq!(page.rows(), [Row::File(0), Row::Remark(0)]);
    // There is no diff above the remark, so it brings its code.
    assert_eq!(page.code(0), [("code".to_string(), None)]);
}

#[test]
fn a_posted_remark_keeps_its_name_when_another_is_put_before_it() {
    let mut remarks = [remark("app.py", 4, "same"), remark("app.py", 9, "same")];
    remarks[1].posted = true;
    let posted = remarks[1].id.clone();
    name(&mut remarks, &[]);
    assert_eq!(remarks[1].id, posted);
    assert_ne!(remarks[0].id, posted);
}

#[test]
fn text_marks_the_columns_and_a_workflow_gets_them() {
    let mut one = remark("a,b.py", 4, "\tos.system(v)");
    one.place.columns = Some((2, 11));
    one.words = "100% wrong.".into();
    let review = review(vec![one]);
    let text = printed(&review);
    assert!(text.contains("  1. a,b.py:4:2  medium\n     os.system(v)\n     ^^^^^^^^^\n     100% wrong.\n"), "{text}");
    assert_eq!(annotations(&review), "::notice file=a%2Cb.py,line=4,endLine=4,col=2,endColumn=11,title=chennai::100%25 wrong.\n");
}

mod changes {
    use super::*;
    use crate::reviews::source::toplevel;

    fn git(root: &Path, args: &[&str]) {
        let identity = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"];
        let done = std::process::Command::new("git").current_dir(root).args(identity).args(args).output().unwrap();
        assert!(done.status.success(), "{args:?}: {}", String::from_utf8_lossy(&done.stderr));
    }

    /// Two commits, a remote, and a change that is not committed.
    fn repository() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, text: &str| std::fs::write(dir.path().join(name), text).unwrap();
        write("app.py", "one\ntwo\n");
        git(dir.path(), &["init", "-q", "-b", "main"]);
        git(dir.path(), &["remote", "add", "origin", "git@github.com:o/r.git"]);
        git(dir.path(), &["add", "."]);
        git(dir.path(), &["commit", "-qm", "First"]);
        write("app.py", "one\n2\n");
        git(dir.path(), &["commit", "-qam", "Second\n\nWhy it was done."]);
        write("app.py", "one\n2\nthree\n");
        write("new.py", "a\nb\n");
        dir
    }

    #[test]
    fn a_commit_is_read_as_it_was_and_the_checkout_is_left_alone() {
        let dir = repository();
        // Neither a hook nor a setting of the repository runs or changes the diff.
        let hook = dir.path().join(".git/hooks/post-checkout");
        std::fs::create_dir_all(hook.parent().unwrap()).unwrap();
        std::fs::write(&hook, "#!/bin/sh\ntouch ran\n").unwrap();
        git(dir.path(), &["config", "diff.noprefix", "true"]);
        git(dir.path(), &["config", "diff.context", "0"]);
        let opened = Target::Commit("HEAD".into()).open(dir.path()).unwrap();
        assert_eq!((opened.subject.title.as_str(), opened.description.as_str()), ("Second", "Why it was done."));
        assert_eq!(opened.subject.repo, Repo::new("github.com", "o", "r"));
        assert_eq!(std::fs::read_to_string(opened.root.join("app.py")).unwrap(), "one\n2\n");
        let files = patch::parse(&opened.patch);
        assert_eq!((files[0].name.as_str(), files[0].line(Side::New, 1).unwrap().text.as_str()), ("app.py", "one"));
        assert!(!dir.path().join("ran").exists() && !opened.root.join("ran").exists());
        assert_eq!(std::fs::read_to_string(dir.path().join("app.py")).unwrap(), "one\n2\nthree\n");

        let first = Target::Commit("HEAD~1".into()).open(dir.path()).unwrap();
        assert_eq!(patch::parse(&first.patch)[0].count(patch::Kind::Added), 2);
        assert!(Target::Commit("nope".into()).open(dir.path()).err().unwrap().contains("no revision nope"));
    }

    #[test]
    fn changes_hold_what_is_not_committed() {
        let dir = repository();
        let opened = Target::Changes { base: Some("HEAD~1".into()) }.open(dir.path()).unwrap();
        let files = patch::parse(&opened.patch);
        assert_eq!(files.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["app.py", "new.py"]);
        assert_eq!(files[1].line(Side::New, 2).unwrap().text, "b");
        assert!(opened.in_place && opened.subject.head.is_empty());
        assert_eq!(opened.root.canonicalize().unwrap(), toplevel(dir.path()).unwrap().canonicalize().unwrap());
        let range = Target::parse("main~1..main").unwrap().open(dir.path()).unwrap();
        assert_eq!(patch::parse(&range.patch).len(), 1);
    }

    #[test]
    fn a_review_that_nobody_can_make_says_so_and_no_change_is_no_error() {
        let dir = repository();
        let run = |target: &str| run(Options { path: dir.path(), target: Target::parse(target).unwrap(), program: None, model: None, most: MOST });
        assert!(run("HEAD").unwrap_err().contains("neither"));
        assert!(run("repo").unwrap_err().contains("only the rules"));
        assert_eq!(run("HEAD..HEAD").unwrap().notes, ["There is no change to look at."]);
    }
}

#[test]
fn a_review_that_missed_something_does_not_say_that_all_is_well() {
    let mut review = review(Vec::new());
    assert_eq!(review.count(), "Nothing to remark on in 2 changed files");
    review.notes.push("The model did not finish.".into());
    assert_eq!(review.count(), "No remarks in 2 changed files");
}

#[test]
fn a_remark_is_named_by_its_line_and_that_of_a_person_also_by_its_words() {
    let patch = "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -0,0 +1,3 @@\n+return\n+x\n+return\n";
    let files = patch::parse(patch);
    let (first, second) = (remark("a.py", 1, "return"), remark("a.py", 3, "return"));
    let id = |remark: &Remark| {
        let mut one = [remark.clone()];
        name(&mut one, &files);
        one[0].id.clone()
    };
    let mut both = [first.clone(), second.clone()];
    name(&mut both, &files);
    // Alone or together, each has the same name.
    assert_eq!([id(&first), id(&second)], [both[0].id.clone(), both[1].id.clone()]);
    assert_ne!(both[0].id, both[1].id);
    let own = Remark { by: By::You, ..first.clone() };
    let other = Remark { words: "Another.".into(), ..own.clone() };
    assert!(id(&own) != id(&first) && id(&own) != id(&other));
}

#[test]
fn annotations_say_what_was_not_looked_at() {
    let mut review = review(Vec::new());
    review.notes.push("The rules were not applied: no engine.".into());
    assert_eq!(annotations(&review), "::notice title=chennai::The rules were not applied: no engine.\n");
}
