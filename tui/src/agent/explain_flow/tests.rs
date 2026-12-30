use super::*;
use crate::agent::finding::Severity;
use crate::findings::tests::finding;
use crate::graph::{Edge, Node};

fn step(kind: &str, line: i64, code: &str) -> FlowStep {
    FlowStep { kind: kind.into(), file: "src/app.go".into(), line, code: code.into(), method: "handler".into(), ..Default::default() }
}

fn flow() -> Flow {
    Flow {
        id: 3,
        source: "host".into(),
        sink: "db.Query".into(),
        source_tags: vec!["framework-input".into()],
        steps: vec![step("source", 4, "host := query()"), step("", 9, "a := host"), step("", 9, "f(a)"), step("sink", 20, "db.Query(q)")],
        ..Default::default()
    }
}

fn said(flow: Flow, findings: &[Finding]) -> String {
    let told = Subject::Flow(Box::new(flow)).told(findings);
    told.iter().map(|t| format!("{}: {}\n", t.heading, t.text)).collect()
}

#[test]
fn the_templates_say_what_is_known_and_what_is_not() {
    let text = said(flow(), &[]);
    assert!(text.contains("host enters at src/app.go:4. It is sent by whoever calls the program"), "{text}");
    assert!(text.contains("db.Query is at src/app.go:20. The analysis does not say what could go wrong there."), "{text}");
    assert!(text.contains("shows no check between the two. It may not know every check."), "{text}");

    let text = said(Flow { sink_tags: vec!["sql".into()], ..flow() }, &[]);
    assert!(text.contains("marks it as sql") && text.contains("CWE-89") && text.contains("read as SQL"), "{text}");

    let known = finding("Input reaches a redirect", ("src/app.go", 20), Severity::High, &[]);
    let id = known.id.clone();
    let text = said(flow(), &[known]);
    assert!(text.contains(&format!("The finding {id} (Input reaches a redirect) is about this line.")), "{text}");

    let mut checked = flow();
    checked.steps[1].kind = "check".into();
    let text = said(Flow { source_tags: Vec::new(), ..checked }, &[]);
    assert!(text.contains("a check or a change at src/app.go:9. Whether it is enough has to be read"), "{text}");
    assert!(text.contains("Where the value comes from before this place is not known."), "{text}");
    assert!(said(Flow::default(), &[]).is_empty());
}

#[test]
fn a_flow_is_drawn_place_by_place_and_a_long_one_is_cut_in_the_middle() {
    let subject = Subject::Flow(Box::new(flow()));
    assert!(subject.is_straight());
    let drawn = subject.diagram();
    let expected = "[\u{25cf} source] app.go:4  in handler\n   host := query()\n   |\n   v\n[step] app.go:9\n   f(a)\n   |\n   v\n[\u{25c6} sink] app.go:20\n   db.Query(q)";
    assert_eq!(drawn, expected);
    let steps = (1..=50).map(|i| step("", i, "x")).collect();
    let drawn = Subject::Flow(Box::new(Flow { steps, ..flow() })).diagram();
    assert!(drawn.contains(":  38 more places") && drawn.ends_with("app.go:50\n   x"), "{drawn}");
    // A place that is come back to is not a straight line.
    let mut back = flow();
    back.steps.push(step("", 4, "again"));
    assert!(!Subject::Flow(Box::new(back)).is_straight());
}

#[test]
fn a_method_has_its_callers_and_calls_once_each() {
    let node = |id: &str| Node { id: id.into(), label: format!("{id}()"), file: "a.go".into(), line: 5, ..Default::default() };
    let edge = |from: &str, to: &str| Edge { from: from.into(), to: to.into(), kind: "call".into() };
    let graph = Graph {
        nodes: ["main", "run", "one", "two"].map(node).to_vec(),
        edges: vec![edge("main", "run"), edge("run", "one"), edge("run", "two"), edge("run", "one")],
        ..Default::default()
    };
    let method = Method::of_graph(&graph, "run").unwrap();
    assert_eq!((method.counts, method.before[0].name.as_str(), method.after.len()), ((1, 2), "main()", 2));
    let subject = Subject::Method(Box::new(method));
    assert!(!subject.is_straight());
    let drawn = subject.diagram();
    assert_eq!(drawn, "  main()  a.go:5\n   |\n   v\n[ run() ]\n   |\n   +--> one()  a.go:5\n   |\n   +--> two()  a.go:5");
    assert_eq!(subject.told(&[])[0].text, "run(): It is at a.go:5. This graph has 1 caller of it, and it calls 2 methods.");
    assert!(Method::of_graph(&graph, "none").is_none());
}

#[test]
fn the_question_is_bounded_and_reads_only_the_project() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("project");
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(dir.path().join("secret.txt"), "outside of it\n").unwrap();
    std::fs::write(root.join("src/app.go"), "x := 1 // long ".to_string().repeat(100).as_str().to_owned() + "\n" + &"y := \"abcdefgh\"\n".repeat(20_000)).unwrap();
    let mut steps: Vec<FlowStep> = (1..2_000).map(|i| step("", i * 9, &"z".repeat(5_000))).collect();
    steps.push(FlowStep { file: "../secret.txt".into(), line: 1, ..Default::default() });
    let question = Subject::Flow(Box::new(Flow { steps, ..flow() })).question(Some(&root));
    assert!(question.len() < 40 * 500 + MAX_CODE + 4_000, "{}", question.len());
    assert!(question.contains("steps are left out here") && !question.contains("outside of it"));
    let unknown = Subject::Flow(Box::new(flow())).question(None);
    assert!(unknown.contains("the source code is not available"));
}

#[test]
fn a_chart_is_left_out_where_it_cannot_be_drawn() {
    let answer = "Words.\n\n```text\na -> b\n```\n\n```mermaid\nflowchart TD\n```\nMore.";
    assert_eq!(without_charts(answer, "own"), "Words.\n\n```text\na -> b\n```\n\nMore.");
    let only = without_charts("Words.\n```mermaid\nflowchart TD\n```", "own");
    assert_eq!(only, "Words.\n\n```text\nown\n```");
    // A block that is still being written.
    assert_eq!(without_charts("Words.\n```mermaid\nflow", ""), "Words.");
}
