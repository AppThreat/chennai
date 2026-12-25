use std::sync::Arc;
use super::*;
use crate::blint::BlintReports;
use crate::shared::LoadedReport;
use serde_json::json;

fn parsed(report: &str) -> Value {
    serde_json::from_str(report).unwrap()
}

fn loaded(report: &str) -> LoadedReport {
    LoadedReport { report: parsed(report).into(), report_path: String::new() }
}

/// One backend of each kind, from the reports that the analyzers wrote for small samples.
pub fn backends() -> Vec<Box<dyn Backend>> {
    vec![
        Box::new(crate::rusi::RusiCtx {
            report: loaded(include_str!("../rusi/fixtures/calls-4.7.0.json")),
            source_root: "/src/rs".into(),
            callgraph_path: None,
            dataflow_path: None, memory: Vec::new(),
        }),
        Box::new(golem()),
        Box::new(crate::kosi::KosiCtx { report: loaded(include_str!("../kosi/fixtures/report-4.7.0.json")) }),
        Box::new(crate::dosai::DosaiCtx {
            dataflows: loaded(include_str!("../dosai/fixtures/flows-5.2.1.json")),
            methods: None,
            crypto: None,
            source_root: "/src/cs".into(),
        }),
        Box::new(binary()),
    ]
}

pub fn golem() -> crate::golem::GolemCtx {
    crate::golem::GolemCtx {
        report: loaded(include_str!("../golem/fixtures/flows-4.6.0.json")),
        source_root: "/src/go".into(),
        callgraph_path: None,
        dataflow_path: None,
    }
}

pub fn binary() -> BlintCtx {
    BlintCtx {
        reports: BlintReports {
            metadata: loaded(include_str!("../blint/fixtures/metadata-4.2.0.json")),
            findings: Some(loaded(include_str!("../blint/fixtures/apk-findings-4.2.0.json"))),
            reviews: Some(loaded(include_str!("../blint/fixtures/reviews-4.2.0.json"))),
            fuzzables: None,
            sbom: Some(loaded(include_str!("../blint/fixtures/sbom-4.2.0.cdx.json"))),
            callgraph_path: None,
            extra_callgraphs: Vec::new(),
            artifact_type: "MachO".into(),
        },
        artifact_path: String::new(),
    }
}

/// The rows of a table as text, with ` | ` between the cells.
#[track_caller]
fn rows(shown: Shown) -> Vec<String> {
    let Shown::Table(table) = shown else { panic!("no table: {shown:?}") };
    assert!(table.rows.iter().all(|r| r.len() == table.columns.len()), "{table:?}");
    table.rows.iter().map(|r| r.iter().map(|c| c.v.as_str()).collect::<Vec<_>>().join(" | ")).collect()
}

#[track_caller]
fn has(shown: Shown, row: &str) {
    let rows = rows(shown);
    assert!(rows.iter().any(|r| r == row), "no {row:?} in {rows:#?}");
}

#[test]
fn every_view_of_every_backend_shows_something_or_says_why_not() {
    for backend in backends() {
        for view in View::ALL {
            let name = backend.backend_name();
            match of_backend(backend.as_ref(), view, None) {
                Shown::Table(table) => {
                    assert!(!table.rows.is_empty() && !table.columns.is_empty(), "{name} {view:?}");
                    assert!(table.rows.iter().all(|r| r.len() == table.columns.len()), "{name} {view:?}");
                }
                Shown::Flows(flows) => assert!(!flows.flows.is_empty(), "{name}"),
                Shown::Nothing(title, why) => {
                    assert_eq!(title, view.title());
                    assert!(why.len() > 20 && why.ends_with('.'), "{name} {view:?}: {why}");
                }
            }
        }
        // An empty report must not look like a project without anything in it.
        let empty = rusi(&Value::Null, View::Calls);
        assert!(matches!(empty, Shown::Nothing(..)));
    }
}

#[test]
fn summaries_have_the_analyzer_and_counts() {
    let all = backends();
    let shown: Vec<_> = all.iter().map(|b| rows(of_backend(b.as_ref(), View::Summary, None))).collect();
    let row = |i: usize, row: &str| assert!(shown[i].iter().any(|r| r == row), "no {row:?} in {:#?}", shown[i]);
    row(0, "Analyzer | rusi 4.7.0");
    row(0, "Calls | 3");
    row(1, "Module | example.com/demo");
    row(1, "Data flows | 2");
    row(2, "Endpoints | 1");
    row(2, "Uses | 12");
    row(3, "Data flows | 3");
    row(4, "Processor | ARM64");
    row(4, "Hardening findings | 4");
    row(4, "canary | no");
}

#[test]
fn data_flows_have_their_steps_and_ends() {
    for backend in &backends()[..4] {
        let Shown::Flows(flows) = of_backend(backend.as_ref(), View::Flows, Some("/src/go")) else {
            panic!("{} has no flows", backend.backend_name());
        };
        assert_eq!(flows.total as usize, flows.flows.len());
        for flow in &flows.flows {
            assert!(!flow.source.is_empty() && !flow.sink.is_empty());
            assert_eq!(flow.steps.first().unwrap().kind, "source");
            assert_eq!(flow.steps.last().unwrap().kind, "sink");
            assert!(flow.steps.iter().all(|s| !s.file.starts_with("/src/go")), "{flow:?}");
        }
    }
    let Shown::Nothing(_, why) = of_backend(&binary(), View::Flows, None) else { panic!() };
    assert!(why.contains("does not follow values"), "{why}");
}

#[test]
fn calls_name_both_functions() {
    has(rusi(&parsed(include_str!("../rusi/fixtures/calls-4.7.0.json")), View::Calls), "rj::main | rj::run::Runner::go | src/main.rs | 5");
    has(
        kosi(&parsed(include_str!("../kosi/fixtures/report-4.7.0.json")), View::Calls),
        "demo.Runner.ping | demo.Runner.execute | src/main/kotlin/Runner.kt | 6",
    );
    has(blint(&binary(), View::Calls), "_run_command | _system");
    let mut graph = binary();
    graph.reports.metadata.report = json!({"callgraph": {
        "nodes": [{"id": 0, "name": "main"}, {"id": 1, "name": "run"}],
        "edges": [{"src": 0, "dst": 1}],
    }}).into();
    assert_eq!(rows(blint(&graph, View::Calls)), ["main | run"]);
    let go = json!({
        "rootModules": [{"dir": "/p"}],
        "callGraph": {
            "nodes": [{"id": "a", "local": true}, {"id": "b"}, {"id": "c"}],
            "edges": [
                {"sourceId": "a", "targetId": "b", "sourceName": "example.com/x/web.Get", "targetName": "os/exec.Command",
                 "position": {"filename": "/p/web/get.go", "line": 7}},
                {"sourceId": "b", "targetId": "c", "sourceName": "os/exec.Command", "targetName": "os.Open"},
            ],
        },
    });
    assert_eq!(rows(super::golem(&go, "", View::Calls)), ["web.Get | os/exec.Command | web/get.go | 7"]);
    let net = json!({"CallGraph": {"Edges": [{
        "SourceId": "Shop.Pages.Go(string):Result", "TargetName": "Web.Redirect(string)",
        "FileName": "Pages.cs", "CallLocation": {"LineNumber": 9},
    }]}});
    assert_eq!(rows(dosai(&Value::Null, Some(&net), None, View::Calls)), ["Shop.Pages.Go | Web.Redirect | Pages.cs | 9"]);
}

#[test]
fn endpoints_have_a_method_a_path_and_a_handler() {
    let all = backends();
    has(of_backend(all[1].as_ref(), View::Endpoints, None), "listener | :8080 | nil");
    has(
        of_backend(all[2].as_ref(), View::Endpoints, None),
        "GET | /ping | demo.Status.status | src/main/kotlin/Main.kt | 10",
    );
    has(of_backend(all[3].as_ref(), View::Endpoints, None), "GET | /run | RunController.Get | Program.cs | 10");
    let mut marked = binary();
    Arc::make_mut(&mut marked.reports.metadata.report)["symtab_symbols"] =
        json!([{"name": "_run", "address": "0x1", "is_exported": true}, {"name": "_system", "is_imported": true}]);
    assert_eq!(rows(blint(&marked, View::Endpoints)), ["_run | 0x1"]);
    has(blint(&marked, View::Summary), "Imports | 1");
    // Functions that a binary exports are not HTTP endpoints, and the title says so.
    let mut exporting = binary();
    Arc::make_mut(&mut exporting.reports.metadata.report)["exports"] = json!([{"name": "run", "address": "0x10"}]);
    let Shown::Table(table) = blint(&exporting, View::Endpoints) else { panic!() };
    assert!(table.title.contains("no HTTP routes"), "{}", table.title);
}

#[test]
fn the_tags_of_an_atom_become_endpoints() {
    let row = |cells: [&str; 6]| cells.map(|v| Cell { v: v.into(), k: String::new() }).to_vec();
    let mut tags = ResultTable {
        title: String::new(),
        columns: Vec::new(),
        rows: vec![
            row(["framework-route", "", "METHOD", "user", "app.py", "31"]),
            row(["route-path", "/user", "METHOD", "user", "app.py", "31"]),
            row(["http-method", "POST", "METHOD", "user", "app.py", "31"]),
            row(["framework-route", "", "METHOD", "ping", "app.py", "9"]),
        ],
        total: 4,
        offset: 0,
    };
    assert_eq!(rows(atom_endpoints(&tags)), ["POST | /user | user | app.py | 31"]);
    // Without a path there is still the function.
    tags.rows.remove(1);
    assert_eq!(rows(atom_endpoints(&tags)), [" | ping | app.py | 9", "POST | user | app.py | 31"]);
}

#[test]
fn packages_are_counted_with_the_first_place() {
    let report = json!({
        "modules": [{"name": "my-app"}],
        "imports": [
            {"path": "std::fs", "position": {"filename": "src/main.rs", "line": 1}},
            {"path": "serde::Serialize", "position": {"filename": "src/main.rs", "line": 2}},
            {"path": "serde::Deserialize", "position": {"filename": "src/a.rs", "line": 3}},
            {"path": "my_app::a", "position": {"filename": "src/main.rs", "line": 4}},
            {"path": "crate::b", "position": {"filename": "src/a.rs", "line": 5}},
        ],
    });
    assert_eq!(
        rows(rusi(&report, View::Packages)),
        ["serde | crate | 2 | src/main.rs | 2", "std | standard library | 1 | src/main.rs | 1"]
    );
    has(
        kosi(&parsed(include_str!("../kosi/fixtures/report-4.7.0.json")), View::Packages),
        "org.springframework.web.bind.annotation | imported | 3 | src/main/kotlin/Main.kt | 3",
    );
    let item = |module: &str, builtin, line| Use {
        file: "app.py".into(),
        line,
        method: String::new(),
        module: module.into(),
        path: String::new(),
        kind: String::new(),
        builtin,
        purl: None,
    };
    let uses = [item("os", true, 1), item("flask", false, 2), item("flask", false, 9)];
    assert_eq!(rows(package_uses(&uses)), ["flask | third party | 2 | app.py | 2", "os | standard library | 1 | app.py | 1"]);
}

#[test]
fn reported_things_have_a_severity_and_a_place() {
    has(
        rusi(&parsed(include_str!("../rusi/fixtures/report-4.6.0.json")), View::Crypto),
        "weak-crypto | high | crypto-finding-d9ffe028b211891e | MD5 usage detected | src/main.rs | 7",
    );
    let shown = rows(blint(&binary(), View::Signals));
    assert!(shown.iter().any(|r| r.contains("Missing Canary Protection")), "{shown:#?}");
    assert!(shown.iter().any(|r| r.starts_with("capability | ") && r.contains("Process execution")), "{shown:#?}");
}

#[test]
fn text_of_a_project_cannot_control_the_terminal() {
    let report = json!({"api_endpoints": [{"method": "GET", "path": "/a\u{1b}[2J\n\u{202e}b", "handler": "h\u{7}"}]});
    assert_eq!(rows(rusi(&report, View::Endpoints)), ["GET | /a[2J U+202Eb | h"]);
    assert_eq!(one_line(&"x".repeat(1000)).chars().count(), MAX_CELL);
    let mut table = text_table("t", "a\u{1b}]0;title\u{7}\nb");
    clean_table(&mut table);
    assert_eq!(table.rows[0][0].v, "a]0;title");
}

#[test]
fn a_long_table_says_that_it_is_cut() {
    let calls: Vec<Value> = (0..MAX_ROWS + 5).map(|i| json!({"callee_text": format!("f{i}"), "line": 1})).collect();
    let Shown::Table(table) = rusi(&json!({"call_graph": {"edges": calls}}), View::Calls) else { panic!() };
    assert_eq!((table.rows.len(), table.total), (MAX_ROWS, MAX_ROWS as i64 + 5));
    assert!(table.title.ends_with("the first 5000 of 5005"), "{}", table.title);
}

#[test]
fn text_is_wrapped_between_words() {
    assert_eq!(wrap("one two three", 7), ["one two", "three"]);
    assert_eq!(wrap("abcdefgh ij", 5), ["abcde", "fgh", "ij"]);
    assert_eq!(wrap("äöüß x", 3), ["äöü", "ß x"]);
    assert!(wrap("", 5).is_empty());
}
