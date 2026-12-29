//! The grounds against a scripted engine, and against a real one where there is one.

use super::*;

#[test]
fn a_file_is_only_for_tests_when_its_build_tool_or_its_folder_says_so() {
    let dir = tempfile::tempdir().unwrap();
    for file in ["crate/Cargo.toml", "shop/pom.xml"] {
        std::fs::create_dir_all(dir.path().join(file).parent().unwrap()).unwrap();
        std::fs::write(dir.path().join(file), "").unwrap();
    }
    let root = dir.path().to_str();
    for file in ["a/run_test.go", "crate/tests/it.rs", "shop/src/test/java/A.java"] {
        assert!(built_only_for_tests(root, file).is_some(), "{file}");
    }
    for file in ["crate/src/tests/it.rs", "tests/it.rs", "src/test/java/A.java", "crate/tests/it.py", "a/latest.go"] {
        assert!(built_only_for_tests(root, file).is_none(), "{file}");
    }
    for file in ["tests/a.py", "src/__tests__/a.js", "app/tests/test_a.py", "app/api/tests/a.spec.ts"] {
        assert!(is_in_tests(file), "{file}");
    }
    // A folder of routes can serve tests, and a file outside of a folder can be about a test.
    for file in ["app/api/tests/route.ts", "src/test_connection.py", "src/latest/a.py"] {
        assert!(!is_in_tests(file), "{file}");
    }
}

#[test]
fn only_what_nothing_outside_can_call_is_private() {
    for (file, line, name) in [
        ("a.py", "def _old(x):", "_old"),
        ("a.js", "function old(x) {", "old"),
        ("a.go", "func old(x int) {", "old"),
        ("A.java", "    private static void old(String x) {", "old"),
        ("a.c", "static int old(char *x) {", "old"),
    ] {
        assert!(defines_private(file, line, name), "{line}");
    }
    for (file, line, name) in [
        ("a.py", "def old(x):", "old"),
        ("a.py", "    def _old(self):", "_old"),
        ("a.py", "def __getattr__(name):", "__getattr__"),
        ("a.js", "export function old(x) {", "old"),
        ("a.js", "module.exports = function old(x) {", "old"),
        ("a.go", "func Old(x int) {", "Old"),
        ("a.go", "func (s *S) old(x int) {", "old"),
        ("a.go", "func init() {", "init"),
        ("A.java", "    public void old(String x) {", "old"),
        ("A.java", "    private void readObject(ObjectInputStream in) {", "readObject"),
        ("a.c", "int old(char *x) {", "old"),
        ("a.c", "static __attribute__((constructor)) void old(void) {", "old"),
        ("a.rb", "def old(x)", "old"),
    ] {
        assert!(!defines_private(file, line, name), "{line}");
    }
}

#[test]
fn a_file_is_the_same_only_by_whole_folders() {
    assert!(same_file("src/a.py", "a.py") && same_file("a\\b.py", "a/b.py"));
    assert!(!same_file("data.py", "a.py") && !same_file("a.py", ""));
    assert!(has_word("x = _old(1)", "_old") && !has_word("x = _older(1)", "_old") && !has_word("my_old", "_old"));
}

#[cfg(all(test, unix))]
mod engine_tests {
    use super::*;
    use crate::agent::finding::{Confidence, Severity};
    use crate::agent::proof::ProofState;
    use crate::agent::record::{CheckState, Verdict};
    use crate::agent::review::tests::{Reply, ctx, finding_at, get};
    use crate::agent::trace::tests::engine_with;

    /// The program that the answers of the engine are about. They have the shape and the facts that
    /// the engine gives for an atom of this file.
    const APP: &str = r#"import subprocess
from flask import request

@app.route("/ping")
@needs
def ping():
    host = request.args.get("host")
    if host not in ALLOWED:
        abort(400)
    subprocess.call("ping " + host, shell=True)

def _old():
    host = request.args.get("host")
    subprocess.call("ping " + host, shell=True)
"#;
    const SINK: u32 = 10;

    fn trace(file: &str, line: u32, source: u32, method: &str) -> Value {
        json!({"calls": 1, "total": 1, "shown": 1, "nextOffset": null, "capped": false, "unreached": [], "traces": [{
            "sink": {"code": "subprocess.call(\"ping \" + host, shell = True)", "file": file, "line": line,
                "method": method, "name": "call", "tags": ["shell-exec"], "argument": 1, "argumentName": null},
            "source": {"code": "request.args", "file": file, "line": source, "method": method},
            "steps": []}]})
    }

    /// A flow with a list of guards for each value of the call.
    fn flows(origin: Value) -> Value {
        json!({"total": 1, "capped": false, "flows": [{"sinkArgument": 1, "sinkTags": ["shell-exec"],
            "steps": [{"file": "app.py", "line": 7}, {"file": "app.py", "line": SINK, "symbol": "call"}],
            "facts": {"origin": origin}}]})
    }

    fn guard(code: &str, line: u32, proves: Value) -> Value {
        json!({"kind": "condition", "file": "app.py", "line": line, "code": code, "proves": proves, "address": false})
    }

    fn allowed() -> Value {
        guard("host not in ALLOWED", 8, json!("a look into a fixed list"))
    }

    fn route(protections: Value) -> Value {
        json!({"total": 1, "global": [], "unknown": [], "routes": [{"method": "GET", "path": "/ping", "handler": "ping",
            "handler_files": ["app.py"], "file": "app.py", "line": 6, "protections": protections, "operations": [],
            "handler_is_protection": false}]})
    }

    fn protection(code: &str) -> Value {
        json!({"name": "needs", "how": "annotation", "code": "@needs", "file": "app.py", "line": 5, "refuses": true,
            "identity": true, "library": null, "reads": [], "definition": {"name": "needs", "code": code}})
    }

    fn no_rows() -> Value {
        json!({"rows": [], "total": 0})
    }

    fn row(cells: &[&str]) -> Value {
        json!({"rows": [cells.iter().map(|c| json!({"v": c})).collect::<Vec<_>>()], "total": 1})
    }

    struct Case {
        dir: tempfile::TempDir,
        file: &'static str,
        lines: (u32, u32),
        cwe: &'static str,
        answers: Vec<(&'static str, Value)>,
    }

    impl Case {
        fn new(answers: &[(&'static str, Value)]) -> Case {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("app.py"), APP).unwrap();
            Case { dir, file: "app.py", lines: (7, SINK), cwe: "CWE-78", answers: answers.to_vec() }
        }

        fn at(mut self, file: &'static str, lines: (u32, u32)) -> Case {
            (self.file, self.lines) = (file, lines);
            self
        }

        fn write(self, file: &str, text: &str) -> Case {
            let path = self.dir.path().join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
            self
        }

        /// The finding as it is after a refuter gave this ground, through the whole stage.
        fn refuted(&self, ground: &'static str) -> Finding {
            let engines = tempfile::tempdir().unwrap();
            let file = self.file;
            let (mut ctx, _) = ctx(
                Some(self.dir.path()),
                Box::new(move |seen| {
                    Reply::Call(
                        "review_finding",
                        json!({"finding_id": seen.finding_id(), "verdict": "refuted", "ground": ground,
                               "reason": "read the code", "citations": [{"file": file, "line": 1}]}),
                    )
                }),
            );
            let engine = Engine::spawn(&engine_with(engines.path(), &self.answers), None, &[]).unwrap();
            ctx.engine = Some(Arc::new(Mutex::new(engine)));
            let id = finding_at(&ctx, self.file, self.lines, self.cwe, ProofState::Proven, "framework-input");
            crate::agent::review::run(&ctx, None, None, 4, 1);
            get(&ctx, &id)
        }

        #[track_caller]
        fn verified(&self, ground: &'static str, why: &str) {
            let f = self.refuted(ground);
            let check = f.review.as_ref().unwrap().check.clone().unwrap();
            assert_eq!(check.state, CheckState::Verified, "{}", check.reason);
            assert!(check.reason.contains(why), "{}", check.reason);
            assert!(f.refuted() && !f.disputed() && !f.asserted && f.confidence == Confidence::Low);
        }

        #[track_caller]
        fn unverified(&self, ground: &'static str, why: &str) {
            let f = self.refuted(ground);
            let review = f.review.as_ref().unwrap();
            assert_eq!(review.verdict, Verdict::Refuted, "{}", review.reason);
            let check = review.check.clone().unwrap();
            assert_eq!(check.state, CheckState::Unverified, "{}", check.reason);
            assert!(check.reason.contains(why), "{}", check.reason);
            assert!(f.disputed() && !f.refuted() && f.asserted);
            assert_eq!((f.confidence, f.severity), (Confidence::Confirmed, Severity::High));
        }
    }

    #[test]
    fn sanitized_needs_a_check_that_limits_every_value() {
        let case = |origin: Value| Case::new(&[("trace", trace("app.py", SINK, 7, "ping")), ("flows", flows(origin))]);
        case(json!([[allowed()]])).verified("sanitized", "`host not in ALLOWED` is a look into a fixed list at `app.py:8`");
        // The program makes every value itself.
        case(json!([])).verified("sanitized", "the program makes every value");

        case(json!([[guard("len(host) > 200", 8, Value::Null)]])).unverified("sanitized", "`len(host) > 200` does not show");
        // One checked value says nothing about another beside it.
        case(json!([[allowed()], [guard("clean(more)", 9, Value::Null)]])).unverified("sanitized", "no check limits");
        case(Value::Null).unverified("sanitized", "cannot tell every value");
        // What is known of an address does not make a command safe.
        let mut address = allowed();
        address["address"] = json!(true);
        case(json!([[address]])).unverified("sanitized", "no check limits");

        let mut other = case(json!([[allowed()]]));
        other.cwe = "CWE-862";
        other.unverified("sanitized", "this kind of weakness");
    }

    #[test]
    fn sanitized_is_not_verified_by_an_answer_with_gaps() {
        let safe = || flows(json!([[allowed()]]));
        let paths = |change: &dyn Fn(&mut Value)| {
            let mut trace = trace("app.py", SINK, 7, "ping");
            change(&mut trace);
            Case::new(&[("trace", trace), ("flows", safe())])
        };
        paths(&|t| t["capped"] = json!(true)).unverified("sanitized", "more paths");
        paths(&|t| t["total"] = json!(2)).unverified("sanitized", "more paths");
        paths(&|t| (t["traces"], t["total"]) = (json!([]), json!(0))).unverified("sanitized", "finds no path");
        // Another path ends at the call, and not the claimed one.
        paths(&|t| t["traces"][0]["source"]["line"] = json!(1)).unverified("sanitized", "claimed source");
        let mut more = safe();
        more["capped"] = json!(true);
        Case::new(&[("trace", trace("app.py", SINK, 7, "ping")), ("flows", more)]).unverified("sanitized", "more paths");
        // The answer of the engine is no JSON.
        Case::new(&[]).unverified("sanitized", "the engine failed");
    }

    #[test]
    fn a_bound_value_is_sanitized_and_the_text_of_a_statement_is_not() {
        let case = |argument: i64| {
            let mut data = flows(Value::Null);
            data["flows"][0]["sinkTags"] = json!(["sql"]);
            data["flows"][0]["sinkArgument"] = json!(argument);
            data["flows"][0]["steps"][1]["symbol"] = json!("execute");
            let mut case = Case::new(&[("trace", trace("app.py", SINK, 7, "ping")), ("flows", data)]);
            case.cwe = "CWE-89";
            case
        };
        case(2).verified("sanitized", "bound as a parameter");
        case(1).unverified("sanitized", "cannot tell every value");
    }

    /// A claim that nothing checks who calls the route.
    fn missing(answers: &[(&'static str, Value)]) -> Case {
        let mut case = Case::new(answers);
        case.cwe = "CWE-862";
        case
    }

    const ROLE: &str = "def needs(f):\n    def inner():\n        if session.get(\"role\") != \"admin\":\n            abort(403)\n";
    const LOGIN: &str = "def needs(f):\n    def inner():\n        if \"user\" not in session:\n            abort(401)\n";

    #[test]
    fn authorized_needs_a_check_of_the_right_on_the_route() {
        let case = |protections: Value| missing(&[("trace", trace("app.py", SINK, 7, "ping")), ("access", route(protections))]);
        case(json!([protection(ROLE)])).verified("authorized", "`GET /ping` runs `needs` first");

        case(json!([])).unverified("authorized", "finds no access check for `GET /ping`");
        case(json!([protection(LOGIN)])).unverified("authorized", "nothing shows that it asks what the caller may do");
        // A comment and a name are no check.
        let named = LOGIN.replace("if", "# return if role == 'admin'\n        if").replace("needs", "admin_role");
        let mut named = protection(&named);
        (named["name"], named["definition"]["name"]) = (json!("admin_role"), json!("admin_role"));
        case(json!([named])).unverified("authorized", "nothing shows");

        // Above the decorator of the route, it wraps a function that the route does not run.
        let mut outside = case(json!([protection(ROLE)]));
        outside.answers[1].1["routes"][0]["protections"][0]["line"] = json!(3);
        outside.unverified("authorized", "nothing shows");
    }

    /// A right to open a page is no right to run commands on the host or to read the whole database.
    #[test]
    fn a_role_does_not_authorize_what_an_injection_allows() {
        let mut case = missing(&[("trace", trace("app.py", SINK, 7, "ping")), ("access", route(json!([protection(ROLE)])))]);
        for cwe in ["CWE-862", "CWE-306", "CWE-425"] {
            case.cwe = cwe;
            case.verified("authorized", "`GET /ping` runs `needs` first");
        }
        for cwe in ["CWE-78", "CWE-89", "CWE-22", "CWE-918", "CWE-79", "CWE-352"] {
            case.cwe = cwe;
            case.unverified("authorized", "an access check does not stop this weakness");
        }
        for cwe in ["CWE-639", "CWE-863", "CWE-285", "CWE-287"] {
            case.cwe = cwe;
            case.unverified("authorized", "the access check is wrong");
        }
    }

    #[test]
    fn every_route_to_the_code_has_to_be_authorized() {
        let two = |second: Value| {
            let mut data = route(json!([protection(ROLE)]));
            let mut other = data["routes"][0].clone();
            (other["path"], other["protections"]) = (json!("/open"), second);
            data["routes"].as_array_mut().unwrap().push(other);
            data["total"] = json!(2);
            missing(&[("trace", trace("app.py", SINK, 7, "ping")), ("access", data)])
        };
        two(json!([protection(ROLE)])).verified("authorized", "`GET /open` runs");
        two(json!([])).unverified("authorized", "finds no access check for `GET /open`");

        let changed = |change: &dyn Fn(&mut Value)| {
            let mut data = route(json!([protection(ROLE)]));
            change(&mut data);
            missing(&[("trace", trace("app.py", SINK, 7, "ping")), ("access", data)])
        };
        changed(&|d| d["total"] = json!(1001)).unverified("authorized", "does not list all routes");
        changed(&|d| d["unknown"] = json!(["app.py:40 a second path of ping"])).unverified("authorized", "could be resolved");
        changed(&|d| d["routes"][0]["handler"] = json!("other")).unverified("authorized", "no route was found for `ping`");
    }

    #[test]
    fn a_check_in_the_handler_counts_only_when_it_decides_about_the_sink() {
        let mut check = protection("");
        for (key, value) in [("name", "session.get(\"role\") != \"admin\""), ("code", "session.get(\"role\") != \"admin\""), ("how", "body")] {
            check[key] = json!(value);
        }
        (check["line"], check["definition"]) = (json!(8), Value::Null);
        let case = |conditions: Value| {
            let guards = json!({"total": 1, "calls": [{"call": {"file": "app.py", "line": SINK}, "conditions": conditions}]});
            let answers = [("trace", trace("app.py", SINK, 7, "ping")), ("access", route(json!([check.clone()]))), ("guards", guards)];
            missing(&answers)
        };
        case(json!([{"file": "app.py", "line": 8, "holds": false}])).verified("authorized", "runs `session.get(\"role\")");
        // The check comes after the call.
        case(json!([])).unverified("authorized", "before the code runs");
    }

    fn unused() -> Vec<(&'static str, Value)> {
        vec![
            ("trace", trace("app.py", 14, 13, "_old")),
            ("entries", no_rows()),
            ("namedCalls", no_rows()),
            ("access", route(json!([]))),
        ]
    }

    #[test]
    fn dead_code_has_no_caller_no_route_and_no_other_mention() {
        let dead = || Case::new(&unused()).at("app.py", (13, 14));
        dead().verified("dead_code", "`_old` is private, no call and no route leads to it");
        // The name in a file that no analyzer reads can be how it is called.
        dead().write("deploy/jobs.yaml", "run: app._old\n").unverified("dead_code", "named at `deploy/jobs.yaml:1`");
        dead().write("app.py", &APP.replace("def _old", "@job\ndef _old")).at("app.py", (14, 15)).unverified("dead_code", "");

        let with = |cmd: &str, answer: Value| {
            let mut case = dead();
            case.answers.iter_mut().find(|a| a.0 == cmd).unwrap().1 = answer;
            case
        };
        with("entries", row(&["app.py:14", "app.run", "1"])).unverified("dead_code", "reached from the entry point `app.run`");
        with("namedCalls", row(&["_old", "_old()", "app.py", "40", "run"])).unverified("dead_code", "called at `app.py:40`");
        let mut routed = route(json!([]));
        routed["routes"][0]["handler"] = json!("_old");
        with("access", routed).unverified("dead_code", "handles the route");
    }

    #[test]
    fn a_name_in_any_file_can_be_how_dead_code_is_called() {
        let dead = || Case::new(&unused()).at("app.py", (13, 14));
        for file in [".github/workflows/jobs.yml", ".env", "node_modules/tool/run.js", "venv/hook.py"] {
            dead().write(file, "run: app._old\n").unverified("dead_code", &format!("named at `{file}:1`"));
        }
        let large = format!("{}\n_old\n", "x".repeat(1024 * 1024 + 1));
        dead().write("data/jobs.txt", &large).unverified("dead_code", "named at `data/jobs.txt:2`");
        dead().write("jobs.bin", "\0\u{1}_old\0").unverified("dead_code", "named in `jobs.bin`");
        // Two bytes for each character.
        dead().write("jobs.ps1", "r\0u\0n\0 \0_\0o\0l\0d\0").unverified("dead_code", "named in `jobs.ps1`");
        dead().write("__pycache__/job.cpython-313.pyc", "\0_old\0").unverified("dead_code", "named in");

        // What was made from the file itself repeats its names, and nobody calls code from the history.
        for file in ["__pycache__/app.cpython-313.pyc", "app.atom", ".git/COMMIT_EDITMSG", ".chen/notes.json"] {
            dead().write(file, "\0_old\0").verified("dead_code", "no other line of the project names it");
        }
    }

    #[test]
    fn a_file_that_cannot_be_searched_leaves_dead_code_unverified() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dead = || Case::new(&unused()).at("app.py", (13, 14));
        let close = |path: &std::path::Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        for (closed, open) in [("jobs/run.yaml", 0o600), ("jobs", 0o700)] {
            let case = dead().write("jobs/run.yaml", "x\n");
            let path = case.dir.path().join(closed);
            close(&path, 0o000);
            // An administrator reads it all the same.
            let closed = std::fs::read(case.dir.path().join("jobs/run.yaml")).is_err();
            if closed {
                case.unverified("dead_code", "could not be searched for");
            }
            close(&path, open);
        }
        let elsewhere = tempfile::tempdir().unwrap();
        let case = dead();
        symlink(elsewhere.path(), case.dir.path().join("jobs")).unwrap();
        case.unverified("dead_code", "`jobs` leads out of the project");
        let case = dead().write("venv/pyvenv.cfg", "");
        symlink(elsewhere.path(), case.dir.path().join("venv/python")).unwrap();
        symlink("app.py", case.dir.path().join("same.py")).unwrap();
        symlink("nowhere", case.dir.path().join("gone.py")).unwrap();
        case.verified("dead_code", "no other line of the project names it");
    }

    #[test]
    fn a_function_that_others_can_call_is_not_dead() {
        let mut case = Case::new(&unused()).at("app.py", (13, 14)).write("app.py", &APP.replace("_old", "old"));
        case.answers[0].1 = trace("app.py", 14, 13, "old");
        case.unverified("dead_code", "`old` is named at `app.py:12`");
        case.answers[0].1 = trace("app.py", 14, 13, "<module>");
        case.unverified("dead_code", "not in one function with a name");
    }

    #[test]
    fn test_code_is_in_a_test_folder_and_nothing_else_runs_it() {
        let answers = || vec![("trace", trace("tests/t.py", 3, 2, "helper")), ("access", route(json!([]))), ("namedCalls", no_rows())];
        let test = || Case::new(&answers()).write("tests/t.py", "a\nb\nc\n").at("tests/t.py", (2, 3));
        test().verified("test_code", "nothing outside of them runs it");

        let mut called = test();
        called.answers[2].1 = row(&["helper", "helper()", "app.py", "9", "ping"]);
        called.unverified("test_code", "called at `app.py:9`, which is no test");
        let mut served = test();
        served.answers[1].1["routes"][0]["handler_files"] = json!(["tests/t.py"]);
        served.unverified("test_code", "registers a function of `tests/t.py` as the route `GET /ping`");
        Case::new(&answers()).unverified("test_code", "not in a folder of tests");
    }

    /// `helper` in `tests/t.py` is called by `wrap` in another file of the tests, and that one by others.
    fn helped(wrap: Value, caller: &str) -> Case {
        let answers = [
            ("trace", trace("tests/t.py", 3, 2, "helper")),
            ("access", route(json!([]))),
            ("helper", row(&["helper", "helper()", "tests/util.py", "4", caller])),
            ("wrap", wrap),
        ];
        let dir = tempfile::tempdir().unwrap();
        let mut case = Case { dir, file: "app.py", lines: (7, SINK), cwe: "CWE-78", answers: answers.to_vec() };
        case = case.write("tests/t.py", "a\nb\nc\n").at("tests/t.py", (2, 3));
        case
    }

    #[test]
    fn callers_of_test_code_are_followed_until_they_end_in_tests() {
        helped(no_rows(), "wrap").verified("test_code", "nothing outside of them runs it");
        // A function that calls itself ends too.
        helped(row(&["wrap", "wrap()", "tests/util.py", "5", "wrap"]), "wrap").verified("test_code", "nothing outside");
        helped(row(&["wrap", "wrap()", "app.py", "9", "ping"]), "wrap")
            .unverified("test_code", "`wrap` is called at `app.py:9`, which is no test");
        let mut capped = no_rows();
        capped["total"] = json!(5);
        helped(capped, "wrap").unverified("test_code", "there are more calls of `wrap` than were read");
        // Nothing tells who calls a constructor or a function without a name.
        for caller in ["__init__", "<lambda>0", "<module>", ""] {
            helped(no_rows(), caller).unverified("test_code", "no function whose callers can be looked up");
        }
        // The runner of the tests starts a file with the name of a test.
        let mut started = helped(no_rows(), "<module>");
        started.answers[2].1 = row(&["helper", "helper()", "tests/test_a.py", "4", "<module>"]);
        started.verified("test_code", "nothing outside of them runs it");
        // The function that calls the helper is served by the program.
        let mut served = helped(no_rows(), "wrap");
        served.answers[1].1["routes"][0]["handler_files"] = json!(["tests/util.py"]);
        served.unverified("test_code", "registers a function of `tests/util.py` as the route `GET /ping`");
    }

    #[test]
    fn grounds_that_no_engine_knows_stay_unverified() {
        let case = Case::new(&[]);
        case.unverified("trusted_input", "only a rule of the threat model");
        case.unverified("out_of_scope", "only a rule of the threat model");
    }

    /// The answers of a real engine about the grounds of one finding, without a model.
    fn ask(root: &std::path::Path, atom: &std::path::Path, cases: &[(&'static str, u32, u32, &str, RefutationGround)]) -> Vec<GroundCheck> {
        let command = std::env::var("CHENNAI_ENGINE").expect("set CHENNAI_ENGINE");
        let mut engine = Engine::spawn(std::path::Path::new(&command), None, &[]).unwrap();
        engine.request::<Value>("open", json!({"path": atom, "sourceRoot": root})).unwrap();
        let (mut ctx, _) = ctx(Some(root), Box::new(|_| Reply::Say("")));
        ctx.engine = Some(Arc::new(Mutex::new(engine)));
        cases
            .iter()
            .map(|&(file, source, sink, cwe, ground)| {
                ctx.findings.lock().unwrap().findings.clear();
                let id = finding_at(&ctx, file, (source, sink), cwe, ProofState::Proven, "framework-input");
                let review = Review {
                    verdict: Verdict::Refuted,
                    ground: Some(ground),
                    reason: "r".into(),
                    citations: vec![],
                    check: None,
                };
                let check = check(&ctx, &get(&ctx, &id), &[], &review);
                println!("{file}:{source}-{sink} {ground:?}: {check:?}");
                check
            })
            .collect()
    }

    #[test]
    #[ignore = "needs a built engine in CHENNAI_ENGINE"]
    fn real_engine_verifies_no_false_ground_of_the_python_smoke_atom() {
        let smoke = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../ci/smoke/python");
        // An atom that is open is locked, and another test uses this one.
        let dir = tempfile::tempdir().unwrap();
        let atom = dir.path().join("app.atom");
        std::fs::copy(smoke.join("app.atom"), &atom).unwrap();
        let grounds = [
            (RefutationGround::Sanitized, "no check limits"),
            (RefutationGround::Authorized, "an access check does not stop this weakness"),
            (RefutationGround::DeadCode, ""),
            (RefutationGround::TestCode, "not in a folder of tests"),
        ];
        for (source, sink, cwe) in [(18, 12, "CWE-89"), (24, 25, "CWE-78")] {
            let checks = ask(&smoke, &atom, &grounds.map(|(ground, _)| ("app.py", source, sink, cwe, ground)));
            let missing = ask(&smoke, &atom, &[("app.py", source, sink, "CWE-862", RefutationGround::Authorized)]);
            assert!(missing[0].reason.contains("finds no access check for"), "{}", missing[0].reason);
            for (check, (ground, why)) in checks.iter().zip(grounds) {
                assert_eq!(check.state, CheckState::Unverified, "{ground:?}: {}", check.reason);
                assert!(check.reason.contains(why), "{ground:?}: {}", check.reason);
            }
        }
    }
}
