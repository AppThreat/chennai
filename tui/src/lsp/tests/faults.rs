//! What the server must not get wrong: decisions about other code, stale places and the cost of a
//! report that no longer fits.

use super::*;

fn said(words: &'static str) -> impl Fn(&Value) -> bool {
    move |m| m["params"]["message"].as_str().is_some_and(|t| t.contains(words))
}

fn decision(root: &Path, found: &Finding) -> Option<TriageState> {
    let mut all = vec![found.clone()];
    Decisions::load(root).unwrap().show_in(&mut all);
    all.remove(0).triage.map(|t| t.state)
}

/// The finding of [`project`] after its call changed and the project was scanned again.
fn scanned_again(root: &Path) -> Finding {
    let changed = APP.replace("\"ping \" + host", "\"ping -c 1 \" + host");
    let steps = [("app.py", 4, "host = name"), ("app.py", 5, "os.system")];
    scanned(root, &[("app.py", &changed)], &steps)
}

#[test]
fn an_action_does_not_decide_about_code_that_was_scanned_since_it_was_offered() {
    let (dir, found) = project(Severity::High);
    let (mut client, _) = Client::start(dir.path(), none(), json!({}));
    client.diagnostics();
    let actions = client.actions(4);
    let new = scanned_again(dir.path());
    // The same finding by its fingerprint, about other code.
    let mut new_report = new.clone();
    new_report.fingerprint = found.fingerprint.clone();
    new_report.id = found.id.clone();
    write_report(dir.path(), std::slice::from_ref(&new_report));
    for title in ["chennai: Dismiss... false positive", "chennai: Accept"] {
        client.run(titled(&actions, title));
        assert_eq!(decision(dir.path(), &new_report), None, "{title}");
    }
    client.wait(said("has changed since"));

    // Nor over a decision that came since.
    let actions = client.actions(4);
    let mut other = Decisions::load(dir.path()).unwrap();
    other.decide(&new_report, Triage { state: TriageState::Dismissed, reason: Some("theirs".into()), until: None }).unwrap();
    other.save(dir.path()).unwrap();
    client.run(titled(&actions, "chennai: Accept"));
    assert_eq!(decision(dir.path(), &new_report), Some(TriageState::Dismissed));
}

fn take_back_last(client: &mut Client) {
    let actions = client.actions(4);
    client.run(titled(&actions, "chennai: Take back the last decision"));
}

#[test]
fn the_last_decision_is_not_taken_back_over_newer_code_or_another_decision() {
    let (dir, found) = project(Severity::High);
    let (mut client, _) = Client::start(dir.path(), none(), json!({}));
    client.diagnostics();
    for title in ["chennai: Accept", "chennai: Dismiss... false positive"] {
        let actions = client.actions(4);
        client.run(titled(&actions, title));
    }
    let mut new = scanned_again(dir.path());
    (new.fingerprint, new.id) = (found.fingerprint.clone(), found.id.clone());
    write_report(dir.path(), std::slice::from_ref(&new));
    take_back_last(&mut client);
    assert_eq!(decision(dir.path(), &new), None, "nothing is decided about the new code");

    let (dir, found) = project(Severity::High);
    let (mut client, _) = Client::start(dir.path(), none(), json!({}));
    client.diagnostics();
    let actions = client.actions(4);
    client.run(titled(&actions, "chennai: Accept"));
    let mut other = Decisions::load(dir.path()).unwrap();
    other.decide(&found, Triage { state: TriageState::Dismissed, reason: Some("theirs".into()), until: None }).unwrap();
    other.save(dir.path()).unwrap();
    take_back_last(&mut client);
    assert_eq!(decision(dir.path(), &found), Some(TriageState::Dismissed));
    client.wait(said("changed since"));
}

#[cfg(unix)]
#[test]
fn a_decision_that_could_not_be_taken_back_can_be_taken_back_later() {
    let (dir, found) = project(Severity::High);
    let (mut client, _) = Client::start(dir.path(), none(), json!({}));
    client.diagnostics();
    let actions = client.actions(4);
    client.run(titled(&actions, "chennai: Accept"));
    // A link where the decisions are is neither read nor written through.
    let (file, aside) = (Decisions::path(dir.path()), dir.path().join("aside"));
    std::fs::rename(&file, &aside).unwrap();
    std::os::unix::fs::symlink(&aside, &file).unwrap();
    take_back_last(&mut client);
    client.wait(said("not undone"));
    std::fs::remove_file(&file).unwrap();
    std::fs::rename(&aside, &file).unwrap();
    take_back_last(&mut client);
    assert_eq!(decision(dir.path(), &found), None);
}

#[test]
fn a_decision_can_be_taken_back_once_the_report_can_be_read_again() {
    let (dir, found) = project(Severity::High);
    let (mut client, _) = Client::start(dir.path(), none(), json!({}));
    client.diagnostics();
    let actions = client.actions(4);
    client.run(titled(&actions, "chennai: Accept"));
    let report = crate::startup::default_reports_dir(dir.path()).join("report.json");
    let whole = std::fs::read(&report).unwrap();
    std::fs::write(&report, &whole[..whole.len() / 2]).unwrap();
    take_back_last(&mut client);
    client.wait(said("not undone"));
    assert_eq!(decision(dir.path(), &found), Some(TriageState::Accepted));
    std::fs::write(&report, &whole).unwrap();
    take_back_last(&mut client);
    assert_eq!(decision(dir.path(), &found), None);
}

#[test]
fn a_decision_in_one_folder_leaves_what_can_be_taken_back_in_another() {
    let (one, found) = project(Severity::High);
    let (two, other) = project(Severity::High);
    let (mut client, _) = Client::start(one.path(), none(), json!({}));
    client.diagnostics();
    let added = uri(two.path());
    client.notify("workspace/didChangeWorkspaceFolders", json!({"event": {"added": [{"uri": added}], "removed": []}}));
    let theirs = format!("{added}/app.py");
    client.wait(|m| m["params"]["uri"] == *theirs);
    let actions = client.actions(4);
    client.run(titled(&actions, "chennai: Accept"));
    for title in ["chennai: Accept", "chennai: Take back the decision"] {
        let actions = client.actions_of(&theirs, 4);
        client.run(titled(&actions, title));
    }
    assert_eq!(decision(two.path(), &other), None);
    take_back_last(&mut client);
    assert_eq!(decision(one.path(), &found), None);
}

#[test]
fn a_long_statement_that_is_edited_and_not_saved_hides_the_finding() {
    let dir = tempfile::tempdir().unwrap();
    let text = format!("def run(host):\n    os.system(\n{}        host)\n", "        \"a\",\n".repeat(40));
    scanned(dir.path(), &[("app.py", &text)], &[("app.py", 2, "os.system")]);
    let long = format!("def run(host):\n    os.system({}host)\n", "x + ".repeat(600));
    let other = tempfile::tempdir().unwrap();
    scanned(other.path(), &[("app.py", &long)], &[("app.py", 2, "os.system")]);
    for (dir, text) in [(dir, text), (other, long)] {
        let (mut client, _) = Client::start(dir.path(), none(), json!({}));
        assert_eq!(client.diagnostics().len(), 1);
        // The same text, as the editor holds it, changes nothing.
        client.open(&text);
        assert_eq!(client.diagnostics().len(), 1);
        // The end of the statement, beyond what is read of it.
        client.change(&text.replace("host)", "quote(host))"), 2);
        assert_eq!(client.diagnostics(), Vec::<Value>::new());
        client.change(&text, 3);
        assert_eq!(client.diagnostics().len(), 1);
    }
}

fn later() -> Instant {
    Instant::now() + Duration::from_secs(60)
}

fn placed(dir: &Path) -> (crate::lsp::project::Project, usize) {
    let mut project = crate::lsp::project::Project::new("file:///p", dir).unwrap();
    project.load();
    project.place(&|_| None, wire::Encoding::Utf16, later());
    let searches = crate::lsp::place::SEARCHES.get();
    (project, searches)
}

#[test]
fn a_finding_whose_code_is_gone_is_searched_once_and_not_at_every_key() {
    let (dir, _) = project(Severity::High);
    std::fs::write(dir.path().join("app.py"), "nothing()\n".repeat(600)).unwrap();
    let (mut project, searches) = placed(dir.path());
    for typed in ["a\n", "ab\n", "abc\n"] {
        let text = format!("{typed}{}", "nothing()\n".repeat(600));
        let open = |file: &str| (file == "app.py").then_some(text.as_str());
        project.place(&open, wire::Encoding::Utf16, later());
    }
    assert_eq!(crate::lsp::place::SEARCHES.get(), searches);
    assert_eq!(project.hidden(), 1);
}

#[test]
fn a_change_of_another_file_of_a_path_is_noticed() {
    let dir = tempfile::tempdir().unwrap();
    let files = [("in.py", "host = request.args\n"), ("app.py", "os.system(host)\n")];
    scanned(dir.path(), &files, &[("in.py", 1, "host = request.args"), ("app.py", 1, "os.system(host)")]);
    let (mut client, _) = Client::start(dir.path(), none(), json!({}));
    assert_eq!(client.diagnostics().len(), 1);
    std::fs::write(dir.path().join("in.py"), "host = \"localhost\"\n").unwrap();
    assert_eq!(client.diagnostics(), Vec::<Value>::new());
}

#[test]
fn a_document_beyond_those_that_are_kept_is_not_placed_by_the_disk() {
    let (dir, _) = project(Severity::High);
    let (mut client, _) = Client::start(dir.path(), none(), json!({}));
    client.diagnostics();
    for n in 0..500 {
        let uri = client.file(&format!("other{n}.py"));
        client.notify("textDocument/didOpen", json!({"textDocument": {"uri": uri, "version": 1, "text": ""}}));
    }
    client.open(&format!("# one\n# two\n{APP}"));
    assert_eq!(client.diagnostics(), Vec::<Value>::new());
}

#[cfg(unix)]
#[test]
fn a_backslash_in_a_name_is_no_folder() {
    let (dir, _) = project_of(Severity::High, "src/app.py");
    let odd = dir.path().join("src\\app.py");
    std::fs::write(&odd, APP).unwrap();
    let (mut client, _) = Client::start(dir.path(), none(), json!({}));
    let real = client.file("src/app.py");
    client.wait(|m| m["params"]["uri"] == *real);
    let odd = client.file("src%5Capp.py");
    client.notify("textDocument/didOpen", json!({"textDocument": {"uri": odd, "version": 1, "text": "gone()\n"}}));
    client.actions_of(&real, 4);
    assert!(!client.seen.iter().any(|m| m["method"] == "textDocument/publishDiagnostics"), "{:#?}", client.seen);
    assert_eq!(client.actions_of(&odd, 4).len(), 1, "no finding is in the other file");
}

#[test]
fn a_file_whose_lines_an_editor_counts_differently_shows_no_finding() {
    let dir = tempfile::tempdir().unwrap();
    for head in ["# a\r# b\r# c\n".to_string(), format!("#{}\r# b\n", " ".repeat(2100))] {
        let text = format!("{head}os.system(host)\n");
        scanned(dir.path(), &[("app.py", &text)], &[("app.py", 2, "os.system(host)")]);
        let (mut project, _) = placed(dir.path());
        assert_eq!(project.hidden(), 1, "{head:?}");
        project.place(&|_| Some("\nos.system(host)\n"), wire::Encoding::Utf16, later());
        assert_eq!(project.hidden(), 0, "the text of the editor has no such end");
    }
}

#[test]
fn a_report_written_while_it_is_read_is_noticed() {
    let (dir, found) = project(Severity::High);
    let mut project = crate::lsp::project::Project::new("file:///p", dir.path()).unwrap();
    project.load_then(|| write_report(dir.path(), &[found.clone(), found.clone()]));
    assert!(project.changed());
}

#[test]
fn a_refused_token_gets_no_progress() {
    let dir = tempfile::tempdir().unwrap();
    let (mut client, _) = Client::start(dir.path(), none(), json!({"window": {"workDoneProgress": true}}));
    let actions = client.actions(0);
    client.run(titled(&actions, "chennai: Scan again"));
    let created = client.wait(|m| m["method"] == "window/workDoneProgress/create");
    client.send(json!({"jsonrpc": "2.0", "id": created["id"], "error": {"code": -32601, "message": "no"}}));
    client.wait(|m| m["method"] == "window/showMessage");
    client.actions(0);
    assert!(!client.seen.iter().any(|m| m["method"] == "$/progress"), "{:#?}", client.seen);
}

#[test]
fn a_refresh_places_what_it_has_time_for_and_the_rest_later() {
    let dir = tempfile::tempdir().unwrap();
    let text: String = (1..=40).map(|n| format!("call_{n}(host)\n")).collect();
    std::fs::write(dir.path().join("app.py"), &text).unwrap();
    let findings = (1..=5).map(|n| {
        let mut found = finding("Input", ("app.py", n), Severity::High, &[("app.py", n, "call")]);
        found.id = format!("F-{}", &found.fingerprint[3..19]);
        found
    });
    let mut set = FindingSet { findings: findings.collect(), ..Default::default() };
    triage::apply(&mut set, &[], dir.path().to_str());
    write_report(dir.path(), &set.findings);
    let mut project = crate::lsp::project::Project::new("file:///p", dir.path()).unwrap();
    project.load();
    let mut rounds = 1;
    while project.place(&|_| None, wire::Encoding::Utf16, Instant::now()) {
        assert!(project.held.iter().any(|h| h.pending && h.shown.is_none()));
        assert_eq!(project.hidden(), 0, "what waits is not counted as changed");
        rounds += 1;
    }
    assert_eq!(rounds, 5);
    assert!(project.held.iter().all(|h| h.shown.is_some()));
}

#[test]
fn a_file_with_the_mark_of_windows_is_the_same_in_the_editor() {
    let dir = tempfile::tempdir().unwrap();
    let text = format!("def run(host):\n    os.system(\n{}        host)\n", "        \"a\",\n".repeat(40));
    let marked = format!("\u{feff}{text}");
    scanned(dir.path(), &[("app.py", &marked)], &[("app.py", 2, "os.system")]);
    let (mut project, _) = placed(dir.path());
    project.place(&|_| Some(text.as_str()), wire::Encoding::Utf16, later());
    assert_eq!(project.hidden(), 0);
}

#[test]
fn a_late_answer_does_not_replace_a_decision_that_came_since_the_question() {
    let (dir, found) = project(Severity::High);
    let (mut client, _) = Client::start(dir.path(), none(), asking());
    client.diagnostics();
    let question = client.dismiss();
    let mut other = Decisions::load(dir.path()).unwrap();
    other.decide(&found, Triage { state: TriageState::Accepted, reason: None, until: None }).unwrap();
    other.save(dir.path()).unwrap();
    client.reply(&question, json!({"result": {"title": show::REASONS[0]}}));
    assert_eq!(decision(dir.path(), &found), Some(TriageState::Accepted));
    client.wait(said("decided meanwhile"));
}
