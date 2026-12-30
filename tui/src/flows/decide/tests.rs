use super::*;
use crate::agent::finding::{Location, Severity};
use crate::app::App;
use crate::findings::Choice;
use crate::findings::tests::finding;
use crate::model::Summary;

const CODE: &str = "a = input()\nb = a\nrun(b)\nc = arg()\nsave(c)\n";

fn step(line: i64, code: &str) -> FlowStep {
    FlowStep { file: "a.py".into(), line, code: code.into(), method: "handler".into(), ..Default::default() }
}

fn flow(id: i64, steps: &[(i64, &str)]) -> Flow {
    Flow { id, source: "in".into(), sink: "out".into(), steps: steps.iter().map(|(l, c)| step(*l, c)).collect(), ..Default::default() }
}

/// Two flows of the finding `One`, two that only differ in their lines, and one by itself.
fn set() -> FlowSet {
    let flows = vec![
        flow(1, &[(1, "input()"), (3, "run(b)")]),
        flow(2, &[(1, "input()"), (2, "b = a"), (3, "run(b)")]),
        flow(3, &[(4, "arg()"), (5, "save(c)")]),
        flow(4, &[(2, "b = a"), (5, "save(c)")]),
    ];
    FlowSet { total: flows.len() as i64, flows, ..Default::default() }
}

/// An analysis of the folder with one finding, of the first two flows.
fn opened(root: &Path) -> App {
    std::fs::write(root.join("a.py"), CODE).unwrap();
    let mut found = crate::agent::finding::FindingSet::default();
    found.add(finding("One", ("a.py", 3), Severity::High, &[("a.py", 1, "input()"), ("a.py", 3, "run(b)")]));
    crate::agent::triage::apply(&mut found, &[&Decisions::load(root).unwrap()], root.to_str());
    let mut app = App::new(None, "x".into(), Summary::default(), Some(root.to_string_lossy().into_owned()));
    app.open_findings(root, found.findings);
    app
}

fn work(app: &App, set: &FlowSet) -> Work {
    let mut work = Work::default();
    app.refresh_flows(set, &mut work);
    work
}

fn aside(work: &Work) -> Vec<usize> {
    (0..work.marks.len()).filter(|i| work.aside(*i).is_some()).collect()
}

fn dismiss(app: &mut App, set: &FlowSet, chosen: Vec<usize>) -> Asked {
    let work = work(app, set);
    let asked = app.ask_about_flows(set, &work, &[0, 1, 2, 3], chosen).unwrap();
    assert!(app.dismiss_flows(set, &asked.plan, " only for tests "), "{}", app.status);
    asked
}

#[test]
fn a_flow_of_a_finding_follows_the_decision_about_it_and_undo_takes_all_back() {
    let dir = tempfile::tempdir().unwrap();
    let (mut app, set) = (opened(dir.path()), set());
    let before = work(&app, &set);
    assert_eq!(before.marks.iter().map(|m| m.findings.len()).collect::<Vec<_>>(), [1, 1, 0, 0]);

    let asked = dismiss(&mut app, &set, vec![0, 2]);
    assert_eq!(asked.title(), "Dismiss 2 flows");
    let words = asked.plan.words(&app.findings.all).join(" ");
    assert!(words.contains("This dismisses 1 finding too: a.py:3 One.") && words.contains("1 more flow that you did not choose is"), "{words}");
    assert_eq!(app.status, "dismissed: 2 flows and 1 finding; u undoes");
    assert_eq!(app.findings.all[0].triage.as_ref().unwrap().words(), "dismissed: only for tests");
    let now = work(&app, &set);
    assert_eq!(aside(&now), [0, 1, 2]);
    assert!(app.ask_about_flows(&set, &now, &[], vec![0, 2]).is_err(), "they are set aside already");

    assert!(app.undo_flows());
    assert_eq!(aside(&work(&app, &set)), [] as [usize; 0]);
    assert!(app.findings.all[0].triage.is_none() && app.findings.undo_steps() == 0);
    assert!(!app.undo_flows());
}

#[test]
fn a_decision_stays_after_opening_again_until_the_code_of_a_step_changes() {
    let dir = tempfile::tempdir().unwrap();
    let set = set();
    dismiss(&mut opened(dir.path()), &set, vec![2]);
    let again = opened(dir.path());
    let now = work(&again, &set);
    assert_eq!(aside(&now), [2]);
    assert_eq!(now.aside(2).unwrap().words(), "dismissed: only for tests");

    // Lines that only moved change nothing.
    std::fs::write(dir.path().join("a.py"), format!("import os\n{CODE}")).unwrap();
    let mut moved = set.clone();
    moved.flows.iter_mut().flat_map(|f| &mut f.steps).for_each(|s| s.line += 1);
    let app = App::new(None, "x".into(), Summary::default(), Some(dir.path().to_string_lossy().into_owned()));
    assert_eq!(aside(&work(&app, &moved)), [2]);
    std::fs::write(dir.path().join("a.py"), format!("import os\n{}", CODE.replace("save(c)", "save(c, raw=True)"))).unwrap();
    assert_eq!(aside(&work(&app, &moved)), [] as [usize; 0]);
}

#[test]
fn flows_are_opened_again_without_the_decision_of_this_session() {
    let dir = tempfile::tempdir().unwrap();
    let set = set();
    dismiss(&mut opened(dir.path()), &set, vec![0, 2]);
    let mut app = opened(dir.path());
    app.findings.all[0].triage.as_ref().expect("the finding keeps its decision");
    let now = work(&app, &set);
    assert_eq!(aside(&now), [0, 1, 2]);
    assert!(app.restore_flows(&set, &now, &[0, 2, 3]), "{}", app.status);
    assert_eq!(app.status, "open again: 2 flows and 1 finding; u undoes");
    assert_eq!(aside(&work(&app, &set)), [] as [usize; 0]);
    assert!(app.undo_flows());
    assert_eq!(aside(&work(&app, &set)), [0, 1, 2]);
}

#[test]
fn a_later_decision_about_a_finding_is_not_overwritten() {
    let dir = tempfile::tempdir().unwrap();
    let (mut app, set) = (opened(dir.path()), set());
    dismiss(&mut app, &set, vec![0]);
    let id = app.findings.all[0].id.clone();
    app.decide_findings(&[id], Choice::Accept);
    assert_eq!(aside(&work(&app, &set)), [] as [usize; 0], "an accepted finding is open");
    assert!(!app.undo_flows());
    assert_eq!(app.findings.all[0].triage.as_ref().unwrap().words(), "accepted");
}

#[test]
fn one_open_finding_keeps_a_flow_listed_and_other_inputs_are_named() {
    let set = set();
    let mut one = finding("One", ("a.py", 3), Severity::High, &[("a.py", 1, "input()"), ("a.py", 3, "run(b)")]);
    one.id = "F-1".into();
    one.other_sources = vec![Location { file: "a.py".into(), line: Some(2), tag: None }];
    let mut two = one.clone();
    two.id = "F-2".into();
    two.set_triage(Some(Triage { state: crate::agent::triage::TriageState::Dismissed, reason: Some("no".into()), until: None }));
    let findings = [one, two];
    let marks = marks_of(&set, &findings, None);
    assert!(marks[0].aside.is_none() && marks[0].findings == ["F-1", "F-2"]);
    let plan = Plan::new(&set, &marks, &findings, &[0]);
    assert_eq!(plan.findings, ["F-1"]);
    let words = plan.words(&findings).join(" ");
    assert!(words.contains("(with input from 2 places)"), "{words}");
}

#[test]
fn ticks_count_what_is_hidden_and_all_of_them_go_on_and_off() {
    let mut work = Work::default();
    work.tick_all(&[0, 1]);
    work.tick(5);
    assert_eq!(work.ticked_words(&[0, 1]).unwrap(), "3 ticked, 1 of them hidden");
    assert_eq!(work.subjects(Some(9)), [0, 1, 5]);
    work.tick_all(&[0, 1]);
    assert!(work.ticked.is_empty() && work.ticked_words(&[0]).is_none());
    assert_eq!(work.subjects(Some(9)), [9]);
}

fn dismissed(finding: &mut Finding) {
    finding.set_triage(Some(Triage { state: crate::agent::triage::TriageState::Dismissed, reason: Some("no".into()), until: None }));
}

#[test]
fn a_dismissed_finding_leaves_other_calls_of_its_line_and_other_files_in_the_list() {
    let mut found = finding("One", ("a.py", 3), Severity::High, &[("a.py", 1, "input()"), ("a.py", 3, "run(b)")]);
    dismissed(&mut found);
    let own = flow(1, &[(1, "input()"), (3, "run(b)")]);
    let outer = flow(2, &[(1, "input()"), (3, "run(b)"), (3, "log.info(run(b))")]);
    let other_input = flow(3, &[(1, "arg()"), (3, "run(b)")]);
    let mut elsewhere = own.clone();
    elsewhere.steps.iter_mut().for_each(|s| s.file = "examples/a.py".into());
    let set = FlowSet { flows: vec![own, outer, other_input, elsewhere], ..Default::default() };
    let hidden = |found: &Finding, root: Option<&Path>| -> Vec<bool> {
        marks_of(&set, std::slice::from_ref(found), root).iter().map(|m| m.aside.is_some()).collect()
    };
    assert_eq!(hidden(&found, None), [true, false, false, false]);

    // Without a proof the tags tell the calls apart, and without tags nothing does.
    found.proof.witness = None;
    assert_eq!(hidden(&found, None), [false; 4]);
    (found.source.tag, found.sink.tag) = (Some("cli framework-input".into()), Some("exec".into()));
    let mut set = set.clone();
    for (flow, sink) in set.flows.iter_mut().zip(["exec", "log", "exec", "exec"]) {
        (flow.source_tags, flow.sink_tags) = (vec!["framework-input".into()], vec![sink.into()]);
    }
    let marks = marks_of(&set, &[found], None);
    assert_eq!(marks.iter().map(|m| m.aside.is_some()).collect::<Vec<_>>(), [true, false, true, false]);
}

#[test]
fn a_file_is_the_same_by_its_whole_and_its_relative_path() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().real_path().unwrap();
    std::fs::write(root.join("a.py"), CODE).unwrap();
    let mut found = finding("One", ("a.py", 3), Severity::High, &[("a.py", 1, "input()"), ("a.py", 3, "run(b)")]);
    dismissed(&mut found);
    let mut whole = flow(1, &[(1, "input()"), (3, "run(b)")]);
    whole.steps.iter_mut().for_each(|s| s.file = root.join("a.py").to_string_lossy().into_owned());
    let set = FlowSet { flows: vec![whole], ..Default::default() };
    assert!(marks_of(&set, &[found], Some(&root))[0].aside.is_some());
}

/// Two methods of the same name in two classes, where the second one runs the same call twice.
const CLASSES: &str = "\
class A:
    def handler(x):
        a = run(x)

class B:
    def handler(x):
        a = run(x)
        b = run(x)
        a = run(x)
";

#[test]
fn flows_with_the_same_code_in_other_statements_and_classes_have_decisions_of_their_own() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = opened(dir.path());
    std::fs::write(dir.path().join("a.py"), CLASSES).unwrap();
    let to = |line| flow(line, &[(if line == 3 { 2 } else { 6 }, "handler(x)"), (line, "run(x)")]);
    let set = FlowSet { flows: [3, 7, 8, 9].map(to).to_vec(), ..Default::default() };
    for (chosen, all) in [(1, vec![1]), (2, vec![1, 2]), (0, vec![0, 1, 2])] {
        let asked = dismiss(&mut app, &set, vec![chosen]);
        assert_eq!(asked.plan.also, 0);
        assert_eq!(aside(&work(&app, &set)), all);
    }
    // Another class before them changes no decision.
    std::fs::write(dir.path().join("a.py"), format!("class C:\n    pass\n\n{CLASSES}")).unwrap();
    let mut moved = set.clone();
    moved.flows.iter_mut().flat_map(|f| &mut f.steps).for_each(|s| s.line += 3);
    let app = App::new(None, "x".into(), Summary::default(), Some(dir.path().to_string_lossy().into_owned()));
    assert_eq!(aside(&work(&app, &moved)), [0, 1, 2]);
    // The class of the first one is another one now.
    std::fs::write(dir.path().join("a.py"), CLASSES.replace("class A", "class Z")).unwrap();
    assert_eq!(aside(&work(&app, &set)), [1, 2]);
}

/// The text of the decisions of the project.
fn kept(root: &Path) -> String {
    std::fs::read_to_string(Decisions::path(&root.real_path().unwrap())).unwrap()
}

#[test]
fn a_baseline_that_was_opened_again_comes_back_as_it_was() {
    let dir = tempfile::tempdir().unwrap();
    let mut decisions = Decisions::default();
    let found = opened(dir.path()).findings.all[0].clone();
    let baseline = Triage { state: crate::agent::triage::TriageState::Baseline, reason: None, until: None };
    decisions.decide(&found, baseline).unwrap();
    let root = dir.path().real_path().unwrap();
    decisions.save(&root).unwrap();
    let before = kept(&root);

    let (mut app, set) = (opened(&root), set());
    let now = work(&app, &set);
    assert_eq!(aside(&now), [0, 1]);
    assert!(app.restore_flows(&set, &now, &[0]), "{}", app.status);
    assert!(!kept(&root).contains("baseline\""), "{}", kept(&root));
    assert_eq!(aside(&work(&app, &set)), [] as [usize; 0]);
    assert!(app.undo_flows(), "{}", app.status);
    assert_eq!(kept(&root), before);
    assert_eq!(aside(&work(&app, &set)), [0, 1]);
    assert_eq!(aside(&work(&opened(&root), &set)), [0, 1], "the next analysis has it too");
}

#[test]
fn what_cannot_be_opened_again_is_said_and_the_rest_is_opened() {
    let dir = tempfile::tempdir().unwrap();
    let (mut app, set) = (opened(dir.path()), set());
    dismiss(&mut app, &set, vec![2]);
    let reason = Some(crate::agent::triage::FROM_FILE.to_string());
    let listed = Triage { state: crate::agent::triage::TriageState::Baseline, reason, until: None };
    app.findings.all[0].set_triage(Some(listed));
    app.findings.touch();
    let now = work(&app, &set);
    assert_eq!(aside(&now), [0, 1, 2]);
    assert!(app.restore_flows(&set, &now, &[0, 2]));
    assert!(app.status.contains("not all is open again: 1 finding is in the file of --baseline"), "{}", app.status);
    assert_eq!(aside(&work(&app, &set)), [0, 1]);
}

#[test]
fn undo_leaves_what_another_process_decided_since_and_takes_back_the_rest() {
    let dir = tempfile::tempdir().unwrap();
    let (mut app, set) = (opened(dir.path()), set());
    dismiss(&mut app, &set, vec![0, 2, 3]);
    // Another window opens one flow again and dismisses it for another reason.
    let mut other = opened(dir.path());
    let now = work(&other, &set);
    assert!(other.restore_flows(&set, &now, &[0, 2]));
    let asked = other.ask_about_flows(&set, &work(&other, &set), &[], vec![0, 2]).unwrap();
    assert!(other.dismiss_flows(&set, &asked.plan, "not reachable"));

    assert!(app.undo_flows());
    assert_eq!(app.status, "undone, but 1 flow was and 1 finding was decided about since then");
    let now = work(&opened(dir.path()), &set);
    assert_eq!(aside(&now), [0, 1, 2]);
    assert_eq!(now.aside(2).unwrap().words(), "dismissed: not reachable");
    assert_eq!(now.aside(0).unwrap().words(), "dismissed: not reachable");
    assert!(!app.undo_flows(), "it was one step");
}

#[test]
fn the_report_of_the_terminal_has_the_flows_that_are_set_aside_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let (mut app, set) = (opened(dir.path()), set());
    dismiss(&mut app, &set, vec![2]);
    app.settle(crate::app::Outcome::Flows(set));
    app.save_report(dir.path());
    let told = std::fs::read_to_string(app.chat.report_path.as_ref().unwrap()).unwrap();
    assert!(told.contains("1 flow here is set aside by a decision.") && told.contains("Set aside, dismissed: only for tests"), "{told}");
}

#[test]
fn the_question_about_one_flow_names_its_ends() {
    let dir = tempfile::tempdir().unwrap();
    let (app, set) = (opened(dir.path()), set());
    let ask = |chosen: Vec<usize>, listed: &[usize]| app.ask_about_flows(&set, &work(&app, &set), listed, chosen).unwrap();
    assert_eq!(ask(vec![2], &[2]).title(), "Dismiss the flow in \u{2192} out");
    assert_eq!(ask(vec![2], &[]).title(), "Dismiss the flow in \u{2192} out, 1 not in the list");
    assert_eq!(ask(vec![2], &[2]).short_title(), "Dismiss the flow");
}
