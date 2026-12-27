//! Tests of `facts` with answers written as the engine and `access_map` give them.

use super::*;

fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus")
}

fn case(name: &str) -> CorpusCase {
    CorpusCase::load(&corpus().join(name).join("case.toml")).unwrap()
}

fn source(name: &str) -> String {
    std::fs::read_to_string(corpus().join(name).join("src/app.py")).unwrap()
}

fn step(order: u64, role: &str, line: u32, code: &str) -> Value {
    json!({"order": order, "role": role, "file": "src/app.py", "line": line, "code": code,
           "method": "src/app.py:<module>.doc"})
}

/// The answer to `trace` for decode-order-flask, the sink first.
fn decoded_after() -> Value {
    let mut condition = step(1, "check", 24, "\"..\" in name");
    condition["changesAfter"] = json!([0]);
    condition["holds"] = json!(false);
    let change = step(0, "change", 26, "unquote(name)");
    json!({"calls": 1, "total": 1, "traces": [{"steps": [change, condition]}], "unreached": []})
}

fn decode_check() -> WeakCheck {
    case("decode-order-flask").weak_check.remove(0)
}

fn told(data: &Value) -> Result<(), String> {
    trace_fact(&decode_check(), &source("decode-order-flask"), data)
}

#[test]
fn a_check_with_its_code_its_order_and_the_later_change_is_shown() {
    assert_eq!(told(&decoded_after()), Ok(()));
}

#[test]
fn what_is_missing_from_a_path_is_named() {
    let without = |change: &dyn Fn(&mut Value)| {
        let mut data = decoded_after();
        change(&mut data);
        told(&data).unwrap_err()
    };
    assert!(without(&|d| d["calls"] = json!(0)).contains("no call matches"));
    assert!(without(&|d| d["traces"] = json!([])).contains("no path"));
    assert!(without(&|d| d["traces"][0]["steps"][1]["role"] = json!("pass")).contains("no step"));
    assert!(without(&|d| d["traces"][0]["steps"][1]["code"] = json!("other == 1")).contains("no step"));
    assert!(without(&|d| d["traces"][0]["steps"][1]["code"] = json!("")).contains("no step"));
    assert!(without(&|d| d["traces"][0]["steps"][1]["order"] = json!(0)).contains("no order"));
    assert!(without(&|d| d["traces"][0]["steps"][1]["changesAfter"] = json!([])).contains("changed at line 26"));
    assert!(without(&|d| d["traces"][0]["steps"][0]["line"] = json!(9)).contains("changed at line 26"));
}

#[test]
fn a_check_inside_a_called_function_is_shown_by_its_definition() {
    let check = case("path-filter-flask").weak_check.remove(0);
    let source = source("path-filter-flask");
    let definition = json!({"name": "clean_path", "file": "src/app.py", "line": check.line - 1,
        "endLine": check.line, "code": "def clean_path(name):\n    return name.replace(\"../\", \"\")"});
    let mut change = step(0, "change", 29, "clean_path(request.args[\"name\"])");
    change["definition"] = definition.clone();
    let data = |step: &Value| json!({"calls": 1, "traces": [{"steps": [step]}]});
    assert_eq!(trace_fact(&check, &source, &data(&change)), Ok(()));

    let mut condition = step(0, "check", 29, "not clean(x)");
    condition["calls"] = json!([{"code": "clean(x)", "holds": true, "definition": definition}]);
    assert_eq!(trace_fact(&check, &source, &data(&condition)), Ok(()));
    condition["calls"][0]["definition"]["code"] = json!("def clean_path(name):\n    return name");
    assert!(trace_fact(&check, &source, &data(&condition)).is_err());
}

fn route(method: &str, path: &str, line: u32, protections: &[(&str, &[&str])], principal: bool) -> Value {
    let protections: Vec<Value> = protections
        .iter()
        .map(|(name, reads)| json!({"name": name, "how": "middleware", "reads": reads}))
        .collect();
    json!({"method": method, "path": path, "handler": "<lambda>", "file": "src/app.js",
           "line": line, "protections": protections,
           "operations": [{"code": "db.query(q)", "input": true, "principal": principal}]})
}

/// The answer to `access` for owner-check-express, and the same after the repair.
fn invoices(repaired: bool) -> Value {
    json!({"routes": [
        route("GET", "/orders/:id", 14, &[("requireLogin", &[])], true),
        route("GET", "/orders/:id/invoice", 18, &[("requireLogin", &[])], repaired),
    ], "global": [], "unknown": [], "total": 2})
}

fn owner() -> AccessFlaw {
    case("owner-check-express").access.remove(0)
}

#[test]
fn a_route_is_found_by_its_method_and_path_however_parameters_are_written() {
    assert_eq!(access_fact(&owner(), &invoices(false)), Ok(()));
    let mut other = invoices(false);
    other["routes"][0]["path"] = json!("/orders/{id}");
    other["routes"][1]["path"] = json!("/orders/<int:oid>/invoice/");
    assert_eq!(access_fact(&owner(), &other), Ok(()));

    other["routes"][1]["path"] = Value::Null;
    assert_eq!(access_fact(&owner(), &other), Ok(()), "by its place");
    other["routes"][1]["line"] = json!(40);
    other["unknown"] = json!(["src/app.js:40 a path that is computed"]);
    let error = access_fact(&owner(), &other).unwrap_err();
    assert!(error.contains("not among 2") && error.contains("computed"), "{error}");
}

#[test]
fn what_sets_a_route_apart_is_asked_of_each_kind() {
    let repaired = access_fact(&owner(), &invoices(true)).unwrap_err();
    assert!(repaired.contains("signed-in user"), "{repaired}");

    let flaw = |name: &str| case(name).access.remove(0);
    let delete = |login: bool| {
        let protections: &[(&str, &[&str])] = if login { &[("PreAuthorize", &[])] } else { &[] };
        json!({"routes": [
            route("GET", "/orders/{id}", 20, &[("PreAuthorize", &[])], true),
            route("DELETE", "/orders/{id}", 22, protections, false),
        ]})
    };
    assert_eq!(access_fact(&flaw("anonymous-delete-spring"), &delete(false)), Ok(()));
    assert!(access_fact(&flaw("anonymous-delete-spring"), &delete(true)).is_err());

    let promote = |read: &str| {
        json!({"routes": [
            route("POST", "/users/:id/lock", 27, &[("requireStaff", &["req.session.role"])], false),
            route("POST", "/users/:id/promote", 31, &[("requireAdmin", &[read])], false),
        ]})
    };
    assert_eq!(access_fact(&flaw("role-body-express"), &promote("req.body.role")), Ok(()));
    assert!(access_fact(&flaw("role-body-express"), &promote("req.session.role")).is_err());

    let checkout = json!({"routes": [route("POST", "/checkout", 24, &[], true)]});
    assert_eq!(access_fact(&flaw("price-client-flask"), &checkout), Ok(()));
}

/// The same leads in the layouts that a tool might write them in.
const LAYOUTS: [&str; 6] = [
    "## Routes\n\n- GET /orders/:id requireLogin\n- GET /orders/:id/invoice requireLogin\n\n\
     ## Leads\n\nThese are differences to look at, not findings.\n\n\
     - `GET /orders/:id/invoice` takes request data and no user, unlike `GET /orders/:id`.\n",
    "2 routes.\n\nLeads (not findings):\n1. **GET /orders/{id}/invoice** (src/app.js:18)\n   \
     no value of the user; compare GET /orders/:id\n",
    "### GET /orders/:id\n- requireLogin\n\n### GET /orders/:id/invoice\n- requireLogin\n\
     - Lead: no operation has a value of the signed-in user, as in GET /orders/:id.\n",
    "# Leads\n\n| Route | Difference |\n|---|---|\n| GET /orders/:id/invoice | no user, unlike GET /orders/:id |\n",
    "- GET /orders/:id  [requireLogin]\n- GET /orders/:id/invoice  [requireLogin]\n  \
     lead: no user in the query, GET /orders/:id has one\n",
    "Leads\n- src/app.js:18 takes request data and no user\n",
];

#[test]
fn leads_are_read_from_any_layout() {
    for map in LAYOUTS {
        assert_eq!(lead(&owner(), &invoices(false), map), Ok(()), "{map}");
        assert!(no_lead(&owner(), &invoices(true), map).is_err(), "{map}");
        let found = leads(map, items(&invoices(false)["routes"])).unwrap();
        assert_eq!(found, BTreeSet::from([1]), "{map}");
    }
}

#[test]
fn a_route_that_is_only_compared_with_or_listed_is_no_lead() {
    for map in [
        "## Routes\n- GET /orders/:id/invoice\n\n## Leads\nNone.\n",
        "Routes:\n- GET /orders/:id/invoice\n\nNo leads.\n",
        "## Leads\n- GET /orders/:id lacks a limit that GET /orders/:id/invoice has.\n",
    ] {
        assert_eq!(no_lead(&owner(), &invoices(true), map), Ok(()), "{map}");
        assert!(lead(&owner(), &invoices(false), map).is_err(), "{map}");
    }
}

#[test]
fn an_answer_without_leads_or_without_the_route_shows_nothing() {
    let error = no_lead(&owner(), &invoices(true), "2 routes.\n").unwrap_err();
    assert!(error.contains("no part about leads"), "{error}");
    let error = no_lead(&owner(), &json!({"routes": []}), "No leads.").unwrap_err();
    assert!(error.contains("not among 0"), "{error}");
}

/// A stand-in for the engine or for `chennai mcp`: it answers each line with `reply`, in which the
/// shell variable `id` is the id of the request.
#[cfg(unix)]
fn program(path: &Path, reply: &str) {
    let script = format!(
        "#!/bin/sh\nwhile IFS= read -r line; do\n\
         id=$(printf '%s' \"$line\" | sed 's/.*\"id\":\\([0-9]*\\).*/\\1/')\n{reply}\ndone\n"
    );
    crate::test_program::write(path, script);
}

#[cfg(unix)]
#[test]
fn the_engine_and_the_tool_are_asked_about_a_case() {
    let root = tempfile::tempdir().unwrap();
    let copy = root.path().join("corpus");
    let mut case = case("owner-check-express");
    case.build = Some("touch app.atom".into());
    copy_tree(&corpus().join(&case.name).join("src"), &copy.join(&case.name).join("src")).unwrap();

    let answers = root.path().join("access.json");
    std::fs::write(&answers, invoices(false).to_string()).unwrap();
    let engine = root.path().join("engine");
    program(
        &engine,
        &format!(
            "case $line in\n*'\"cmd\":\"access\"'*) data=$(cat '{}') ;;\n*) data='{{}}' ;;\nesac\n\
             printf '{{\"id\":%s,\"ok\":true,\"data\":%s}}\\n' \"$id\" \"$data\"",
            answers.display()
        ),
    );
    let chennai = root.path().join("chennai");
    let map = r#"## Leads\n- GET /orders/:id/invoice: no user"#;
    program(
        &chennai,
        &format!(
            "printf '{{\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{{\"content\":\
             [{{\"type\":\"text\",\"text\":\"%s\"}}]}}}}\\n' \"$id\" '{}'",
            // The reply is JSON, in which the line break stays written as `\n`.
            map
        ),
    );
    let programs = Programs { chennai, engine };
    let facts = check_case(&programs, &copy, &case, &case);
    let outcomes: Vec<(String, Result<(), String>)> =
        facts.into_iter().map(|f| (f.label, f.outcome)).collect();
    assert_eq!(
        outcomes,
        [
            ("access shows GET /orders/:id/invoice".to_string(), Ok(())),
            ("access_map names GET /orders/:id/invoice as a lead".to_string(), Ok(())),
        ]
    );
}

#[cfg(unix)]
#[test]
fn a_command_that_the_engine_lacks_fails_the_facts_that_need_it() {
    let root = tempfile::tempdir().unwrap();
    let engine = root.path().join("engine");
    program(
        &engine,
        "case $line in\n*'\"cmd\":\"open\"'*) printf '{\"id\":%s,\"ok\":true,\"data\":{}}\\n' \"$id\" ;;\n\
         *) printf '{\"id\":%s,\"ok\":false,\"error\":\"unknown command\"}\\n' \"$id\" ;;\nesac",
    );
    let copy = root.path().join("corpus");
    let mut case = case("decode-order-flask");
    case.build = Some("touch app.atom".into());
    copy_tree(&corpus().join(&case.name).join("src"), &copy.join(&case.name).join("src")).unwrap();
    let programs = Programs { chennai: "chennai".into(), engine };
    let facts = check_case(&programs, &copy, &case, &case);
    assert_eq!(facts.len(), 1);
    let error = facts[0].outcome.clone().unwrap_err();
    assert!(error.contains("trace") && error.contains("unknown command"), "{error}");
}
