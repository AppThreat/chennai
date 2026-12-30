use super::*;
use crate::agent::finding::Severity;
use crate::findings::tests::finding;
use crate::model::{CallTreeNode, Flow, FlowStep};

fn meta(query: &str) -> Meta {
    Meta { project: "demo".into(), query: query.into(), time: Local::now(), filtered: None, aside: Default::default() }
}

fn table(columns: &[&str], rows: &[&[&str]]) -> ResultTable {
    table_of("Result", columns, rows.iter().map(|r| r.iter().map(|v| v.to_string()).collect()).collect())
}

fn of_table(table: ResultTable) -> Content {
    let graph = Graph::of_table(&table);
    Content::Table { table, result: None, graph }
}

fn flows() -> FlowSet {
    let step = |kind: &str, line, code: &str| FlowStep {
        kind: kind.into(),
        line,
        code: code.into(),
        method: "handler".into(),
        file: "a.js".into(),
        ..Default::default()
    };
    let flow = |steps| Flow { source: "req".into(), sink: "exec".into(), steps, ..Default::default() };
    FlowSet {
        title: "Data flows".into(),
        total: 2,
        flows: vec![
            flow(vec![step("source", 1, "req.q"), step("propagation", 2, "x"), step("sink", 3, "exec(x)")]),
            flow(vec![step("propagation", 1, "req.q"), step("sanitizer", 4, "clean(x)"), step("sink", 3, "exec(x)")]),
        ],
        ..Default::default()
    }
}

#[test]
fn equal_places_of_flows_are_one_node_with_the_most_telling_kind() {
    let graph = Graph::of_flows(&flows());
    let kinds: Vec<&str> = graph.nodes.iter().map(|n| n.kind.as_str()).collect();
    assert_eq!(kinds, ["source", "propagation", "sink", "check"]);
    assert_eq!(graph.edges.len(), 4);
    assert!(!graph.cut);
    let cut = FlowSet { capped: true, ..flows() };
    assert!(Graph::of_flows(&cut).cut);
}

#[test]
fn the_relations_of_tables_and_of_a_call_tree_are_edges() {
    let edges = |g: &Graph| -> Vec<String> {
        g.edges.iter().map(|e| format!("{} {} {}", e.from, e.kind, e.to)).collect()
    };
    let calls = table(&["Caller", "Calls", "File", "Line"], &[&["main", "helper", "a.js", "3"]]);
    assert_eq!(edges(&Graph::of_table(&calls).unwrap()), ["main call helper"]);
    let list = table(
        &["Method", "Full Name", "Immediate Dominator", "File"],
        &[&["b", "b", "a", ""], &["a", "a", "no single function is on every path", ""]],
    );
    assert_eq!(edges(&Graph::of_table(&list).unwrap()), ["a dominates b"]);
    let chain = table(
        &["Target", "#", "Dominator", "Full Name", "File"],
        &[&["t", "1", "a", "a", ""], &["t", "2", "b", "b", ""], &["u", "1", "c", "c", ""]],
    );
    assert_eq!(edges(&Graph::of_table(&chain).unwrap()), ["a dominates b", "b dominates t", "c dominates u"]);
    let mut path = table(&["#", "Method", "Full Name", "File"], &[&["1", "a", "a", ""], &["2", "b", "b", ""]]);
    assert!(Graph::of_table(&path).is_none(), "an order is no relation");
    path.title = "Shortest Path: a to b".into();
    assert_eq!(edges(&Graph::of_table(&path).unwrap()), ["a call b"]);
    assert!(Graph::of_table(&table(&["Name"], &[&["x"]])).is_none());

    let node = |label: &str, depth| CallTreeNode { label: label.into(), depth, ..Default::default() };
    let tree = [node("r", 0), node("a", 1), node("b", 2), node("c", 1), node("b", 2)];
    let graph = Graph::of_call_tree("Call tree", &tree);
    assert_eq!(graph.nodes.len(), 4);
    assert_eq!(edges(&graph), ["r call a", "a call b", "r call c", "c call b"]);
}

#[test]
fn a_file_of_flows_says_which_of_them_are_set_aside_or_left_out() {
    let mut meta = meta("dataflows");
    let write = |meta: &Meta, format| render(&Content::Flows(flows()), format, meta).unwrap();
    for format in [Format::Markdown, Format::Json, Format::GraphMl] {
        assert!(!write(&meta, format).to_lowercase().contains("aside"));
    }
    meta.aside = Aside { here: [(0, "dismissed: <b>only for tests".to_string())].into(), left_out: 2 };
    let words = "1 flow here is set aside by a decision. 2 flows that are set aside by a decision were left out.";
    let told = write(&meta, Format::Markdown);
    assert!(told.contains(words) && told.contains("Set aside, dismissed: ") && !told.contains("<b>"), "{told}");
    assert!(write(&meta, Format::GraphMl).contains(&format!("<data key=\"g_aside\">{words}</data>")));
    let told: Value = serde_json::from_str(&write(&meta, Format::Json)).unwrap();
    assert_eq!(told["flows"][0]["setAside"], "dismissed: <b>only for tests");
    assert_eq!(told["setAside"], json!({"here": 1, "leftOut": 2}));
}

#[test]
fn graphml_escapes_its_text_and_holds_no_character_that_xml_forbids() {
    let mut set = flows();
    set.flows[0].steps[0].code = "a<b && \"c\"\u{0}\u{1b}]]>\r\n\u{fffe}".into();
    let text = render(&Content::Flows(set), Format::GraphMl, &meta("x<y>")).unwrap();
    assert!(text.contains("a&lt;b &amp;&amp; &quot;c&quot;\u{fffd}\u{fffd}]]&gt;&#13;\n\u{fffd}"), "{text}");
    assert!(text.chars().all(|c| c >= ' ' || c == '\n' || c == '\t'));
    assert!(text.contains("attr.name=\"code\"") && text.contains("attr.name=\"method\""), "{text}");
    assert!(text.contains("<data key=\"g_query\">x&lt;y&gt;</data>"), "{text}");
    assert_eq!(text.matches("<node ").count(), 5);
}

#[test]
fn graphml_has_a_place_a_shape_and_a_text_for_each_node_as_yed_reads_them() {
    let mut set = flows();
    set.flows[0].steps[0].code = format!("first <\n   second {}", "x".repeat(80));
    let text = render(&Content::Flows(set), Format::GraphMl, &meta("dataflows")).unwrap();
    assert!(text.contains("xmlns:y=\"http://www.yworks.com/xml/graphml\""));
    for on in ["node", "edge"] {
        assert!(text.contains(&format!("for=\"{on}\" yfiles.type=\"{on}graphics\"")), "{text}");
    }
    let nodes = text.matches("<node ").count();
    let places: std::collections::BTreeSet<&str> =
        text.lines().filter_map(|l| l.split_once("<y:Geometry ")?.1.split_once(" width")).map(|(at, _)| at).collect();
    assert_eq!(places.len(), nodes, "each node has a place of its own");
    assert_eq!(text.matches("<y:PolyLineEdge>").count(), text.matches("<edge ").count());
    // Long code is one shortened line in the drawing and whole in the data.
    let label = text.split_once("<y:NodeLabel").unwrap().1.split_once('>').unwrap().1;
    assert!(label.starts_with("first &lt; second xxx") && label.lines().next().unwrap().ends_with('\u{2026}'), "{label}");
    assert!(text.contains(&"x".repeat(80)));
    // A reader that takes the last text as the label gets the whole one.
    let node = text.split_once("<node ").unwrap().1;
    assert!(node.find("y:NodeLabel") < node.find("<data key=\"label\">"));
}

#[test]
fn a_conversation_has_questions_and_answers_without_secrets() {
    let secret = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
    let turns = vec![
        Turn { question: format!("Is {secret} used?\nWhere?"), answer: format!("Yes, {secret} is.") },
        Turn { question: "Unanswered".into(), answer: String::new() },
    ];
    let content = Content::Conversation(turns);
    let markdown = render(&content, Format::Markdown, &meta(&format!("about {secret}"))).unwrap();
    let json = render(&content, Format::Json, &meta(&format!("about {secret}"))).unwrap();
    for text in [&markdown, &json] {
        assert!(!text.contains(secret) && text.contains("***redacted***"), "{text}");
    }
    assert!(markdown.contains("Where?") && markdown.contains("## ❯ Unanswered"), "{markdown}");
    let json: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(json["schema"], SCHEMA);
    assert_eq!(json["turns"].as_array().unwrap().len(), 2);
    assert!(render(&content, Format::GraphMl, &meta("q")).is_err());
    assert!(render(&content, Format::Csv, &meta("q")).is_err());
    assert!(!file_name(&meta(secret), Format::Json).contains("ghp_abc"));
}

#[test]
fn every_format_says_when_rows_were_left_out() {
    let mut rows = table(&["Caller", "Calls"], &[&["=cmd()", "b"]]);
    rows.total = 9;
    let content = of_table(rows);
    let meta = meta("atom.call");
    let all = [Format::Markdown, Format::Json, Format::Csv, Format::GraphMl]
        .map(|f| render(&content, f, &meta).unwrap());
    assert!(all[0].contains("Rows were left out: 1 of 9"), "{}", all[0]);
    let json: Value = serde_json::from_str(&all[1]).unwrap();
    assert_eq!((json["cut"].as_bool(), json["total"].as_i64()), (Some(true), Some(9)));
    assert_eq!(json["edges"][0]["from"], "=cmd()");
    assert!(all[2].contains("\r\n'=cmd(),b\r\n") && all[2].contains("Rows were left out"), "{}", all[2]);
    assert!(all[3].contains("<data key=\"g_cut\">true</data>"), "{}", all[3]);

    let flows = Content::Flows(FlowSet { capped: true, ..flows() });
    let said = render(&flows, Format::Markdown, &meta).unwrap();
    assert!(said.contains("at least 2"), "{said}");
}

#[test]
fn a_filtered_result_and_findings_say_what_they_have() {
    let mut meta = meta("Findings");
    meta.filtered = Some((1, 2));
    let findings = vec![finding("first", ("a.py", 1), Severity::High, &[("a.py", 1, "run(x)")])];
    let content = Content::Findings(Report { findings, total: 2, complete: false, left_out: vec!["Tests.".into()] });
    let markdown = render(&content, Format::Markdown, &meta).unwrap();
    assert!(markdown.contains("1 of 2 findings") && markdown.contains("Tests.") && markdown.contains("not complete"));
    let json: Value = serde_json::from_str(&render(&content, Format::Json, &meta).unwrap()).unwrap();
    assert_eq!(json["filtered"]["of"], 2);
    assert_eq!(json["findings"][0]["title"], "first");
    assert_eq!(json["leftOut"][0], "Tests.");
}

#[test]
fn a_file_name_is_safe_and_a_file_is_whole_or_not_there() {
    let mut meta = meta("atom.method.name(\"a/../b\").caller | con: *?<>");
    meta.project = "..\u{202e}".into();
    let name = file_name(&meta, Format::GraphMl);
    assert!(name.starts_with("atom-method-name-a-b-caller-con-2") && name.ends_with(".graphml"), "{name}");
    meta.query = "é".repeat(500);
    assert!(file_name(&meta, Format::Csv).len() < 100);

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("out.md");
    write_file(&file, "one").unwrap();
    write_file(&file, "two").unwrap();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "two");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    let why = write_file(&dir.path().join("none/out.md"), "x").unwrap_err();
    assert!(why.contains("none"), "{why}");
}

#[test]
fn the_engine_is_asked_and_an_older_one_is_named() {
    let mut old = |_: &str, _: Value| Err::<Value, String>("engine returned error: unknown command: raw".into());
    let why = whole_result(&mut old, "atom.call", false).unwrap_err();
    assert!(why.contains("older"), "{why}");
    let mut lost = |_: &str, args: Value| {
        assert_eq!(args["rerun"], false);
        Ok(json!({"kept": false}))
    };
    assert_eq!(whole_result(&mut lost, "atom.call", false), Ok(None));
    assert_eq!(graph_of_result(&mut lost, "t", "atom.call", false), Ok(None));

    let mut graph = |cmd: &str, _: Value| {
        assert_eq!(cmd, "graph");
        Ok(json!({"nodes": [{"id": "1", "label": "a", "kind": "method", "file": "a.js", "line": 2, "more": {"code": "c"}}],
                  "edges": [{"from": "1", "to": "1", "kind": "CALLS"}], "cut": true}))
    };
    let found = graph_of_query(&mut graph, "Methods", "methods", None).unwrap();
    assert_eq!((found.nodes[0].line, found.edges.len(), found.cut), (2, 1, true));
}

#[test]
fn the_tools_of_the_command_line_are_asked_again() {
    let Some(Tool::Relations(expr)) = tool_of(":atom_callgraph name=ping direction=callers limit=5") else {
        panic!("no relations")
    };
    assert_eq!(
        expr,
        "{ val a = atom.method.name(\"ping\").l; (a.iterator ++ a.iterator.caller(using NoResolve)).distinct.take(5) }"
    );
    let Some(Tool::Relations(expr)) = tool_of(":atom_controlflow name=exec relation=dominatedBy") else {
        panic!("no relations")
    };
    assert!(expr.starts_with("{ val a = atom.call.name(\"exec\").l; (a.iterator ++ a.iterator.dominatedBy)"), "{expr}");
    assert!(matches!(tool_of(":atom_algorithms name=dominators"), Some(Tool::Table("algo", _))));
    assert!(matches!(tool_of(":atom_callsites name=exec"), Some(Tool::Table("query", _))));
    assert!(matches!(tool_of(":atom_reaches name=exec"), Some(Tool::Flows(_))));
    assert_eq!(tool_of(":ripgrep pattern=x"), None);
    assert_eq!(tool_of("atom.method"), None);
}

#[test]
fn a_new_file_never_replaces_one_even_when_two_are_written_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.b.md");
    let files: Vec<_> = std::thread::scope(|scope| {
        let all: Vec<_> = (0..8).map(|n| scope.spawn({ let path = &path; move || (n, write_new_file(path, &n.to_string()).unwrap()) })).collect();
        all.into_iter().map(|t| t.join().unwrap()).collect()
    });
    for (n, file) in &files {
        assert_eq!(std::fs::read_to_string(file).unwrap(), n.to_string());
    }
    assert!(path.is_file() && dir.path().join("a.b-8.md").is_file());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 8);
}
