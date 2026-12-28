use crate::shared::programs::RealPath;
use super::calls::{CALL_RULES, Test};
use super::facts::{Call, CallRule, calls_that_match};
use super::graph::{Facts, Guard, GuardCall, Passed, SinkCall, Start};
use super::own::{RuleSet, copy, marks, rule_of};
use super::rules::{self, Input, Need, Origin, RULES};
use super::*;
use crate::agent::report::ExportFormat;
use crate::agent::proof::FlowStep;
use std::path::PathBuf;

fn step(file: &str, line: u32, code: &str) -> FlowStep {
    FlowStep { file: file.into(), line: Some(line), method: String::new(), code: code.into() }
}

/// A path from line 1 to the last line of `text`, with the ends an analyzer gives it.
fn path(ends: Ends, codes: &[&str]) -> Candidate {
    let steps = codes.iter().zip(1..).map(|(code, line)| step("app.js", line, code)).collect();
    Candidate { path: FlowPath { id: None, steps }, input: rules::input(&ends.source), ends, builds_text: true, facts: None, doubt: None, checks: Vec::new() }
}

fn ends(source: &str, sink: &str, call: &str, argument: Option<(i64, Option<&str>)>) -> Ends {
    Ends {
        source: source.into(),
        sink: sink.into(),
        call: call.into(),
        argument: argument.map(|(at, name)| (at, name.map(String::from))),
        goes_on: false,
    }
}

#[test]
fn a_project_without_build_files_is_read_in_the_language_of_its_files() {
    let dir = tempfile::tempdir().unwrap();
    for (file, language) in [("A.java", "java"), ("a.py", "py"), ("a.c", "cpp")] {
        std::fs::write(dir.path().join(file), "").unwrap();
        assert_eq!(crate::bom::atom_gen::language_for(dir.path()), language, "{file}");
        std::fs::remove_file(dir.path().join(file)).unwrap();
    }
    assert_eq!(crate::bom::atom_gen::language_for(dir.path()), "all");
}

fn analyzer(name: &str) -> Analyzer {
    Analyzer { name: name.into(), version: None, roots: Vec::new() }
}

/// Apply the rules to paths through one file with this text.
fn judge_text(name: &str, text: &str, candidates: Vec<Candidate>) -> Scan {
    judge_file("app.js", name, text, candidates)
}

/// The same for a file with this name, which the paths then go through.
fn judge_file(file: &str, name: &str, text: &str, mut candidates: Vec<Candidate>) -> Scan {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(file), text).unwrap();
    for step in candidates.iter_mut().flat_map(|c| &mut c.path.steps) {
        step.file = file.into();
    }
    for candidate in &mut candidates {
        if name == "atom" && candidate.facts.is_none() {
            candidate.facts = Some(plain_facts(candidate, text));
        }
    }
    apply(candidates, &analyzer(name), dir.path().to_str(), &RuleSet::built_in(), None)
}

/// What the engine says of a path with no guard: the call at its end, the texts of the code and the
/// fixed text that the first argument starts with.
fn plain_facts(candidate: &Candidate, text: &str) -> Facts {
    let code = candidate.path.steps.last().map_or(String::new(), |s| s.code.clone());
    let quoted = regex::Regex::new(r#"'[^']*'|"[^"]*""#).unwrap();
    let literals = quoted.find_iter(text).map(|m| m.as_str().to_string()).collect();
    let start = regex::Regex::new(r#"\(\s*['"]([^'"]*)['"]\s*\+"#).unwrap();
    let starts = start.captures(&code).map(|c| Start { text: c[1].to_string(), followed: true, route: false });
    Facts { sink: Some(SinkCall { code }), literals, starts: starts.into_iter().collect(), ..Facts::default() }
}

/// A condition on the value with one call, which said `holds` where the sink is reached.
fn condition(head: &str, holds: Option<bool>) -> Guard {
    let calls = vec![GuardCall { head: head.into(), code: format!("{head}value)"), holds }];
    Guard { kind: "condition".into(), file: "app.js".into(), line: 2, code: format!("{head}value)"), proves: None, address: false, bare: false, calls }
}

fn passed(head: &str, code: &str) -> Passed {
    Passed { head: head.into(), code: code.into(), file: "app.js".into(), line: 2 }
}

/// Code at the sink that has what the rule needs, and code that has not.
fn code_for(need: Need) -> (&'static str, Option<&'static str>) {
    match need {
        Need::Nothing => ("call(value)", None),
        Need::Unclear(_) => ("", Some("call(value)")),
        Need::Shell => ("start('sh', '-c', value)", Some("start('ping', value)")),
        Need::Html => ("call('<h1>' + value + '</h1>')", Some("call(value)")),
        Need::Unescaped => ("call('{{ v | safe }}', value)", Some("call('{{ v }}', value)")),
        Need::Document => ("call({ $where: 'a' + value })", Some("call(x => x == value)")),
        Need::LocationHeader => ("call('Location: ' + value)", Some("call('Location: /a.php?b=' + value)")),
        Need::Curl => ("call(c, CURLOPT_URL, value)", Some("call(c, CURLOPT_TIMEOUT, value)")),
        Need::Bound => ("call(value)", Some("db.ExecuteSqlRaw(\"a = {0}\", value)")),
        Need::Statement => ("call(value)", Some("call(q, args...); q = '$%d'")),
        Need::FreeStart => ("call(value)", Some("call('https://example.com/a/' + value)")),
    }
}

#[test]
fn every_sink_of_every_rule_is_reported_by_its_rule_only() {
    for rule in RULES {
        assert!(crate::agent::proof::shown_by_data_flow(rule.cwe), "{} cannot be shown by a path", rule.id);
        for sink in rule.sinks {
            let call = sink.calls.first().copied().unwrap_or("some.call");
            let at = sink.arguments.first().map(|n| (*n, None)).or(Some((7, None)));
            let (weak, other) = code_for(sink.need);
            let file = format!("app.{}", sink.files.first().unwrap_or(&"js"));
            let run = |code: &str, source: &str, argument| {
                let text = format!("value = input\nother()\n{code}\n");
                let codes = ["input", "value", code];
                let through = path(ends(source, sink.category, call, argument), &codes);
                judge_file(&file, sink.analyzer, &text, vec![through])
            };
            let place = format!("{} {} {}", rule.id, sink.analyzer, sink.category);
            if !weak.is_empty() {
                let found = run(weak, "http-input", at);
                assert_eq!(found.findings.len(), 1, "{place}: {:?}", found.left_out);
                let finding = &found.findings[0];
                assert_eq!(rule_of(finding), rule.id, "{place}");
                assert_eq!(finding.proof.state, crate::agent::proof::ProofState::Proven);
                assert_eq!(finding.confidence, Confidence::Plausible);
                assert!(finding.asserted && finding.review.is_none());

                let local = run(weak, "cli", at);
                assert_eq!(local.findings.len(), usize::from(rule.origin == Origin::Any), "{place}");
                assert_eq!(local.left_out.is_empty(), rule.origin == Origin::Any, "{place}");
            }
            if let Some(other) = other {
                let left = run(other, "http-input", at);
                assert!(left.findings.is_empty(), "{place}");
                assert!(left.left_out[0].contains(&format!("{file}:3")), "{place}: {:?}", left.left_out);
            }
            if !sink.arguments.is_empty() && !weak.is_empty() {
                let left = run(weak, "http-input", Some((9, None)));
                assert!(left.findings.iter().all(|f| rule_of(f) != rule.id), "{place}");
            }
        }
    }
}

#[test]
fn the_ids_of_the_rules_are_unique_and_listed() {
    let ids: BTreeSet<&str> = RULES.iter().map(|r| r.id).collect();
    assert_eq!(ids.len(), RULES.len());
    let list = list_rules();
    assert_eq!(list.lines().count(), RULES.len() + CALL_RULES.len());
    assert!(ids.iter().all(|id| list.contains(id)));
}

#[test]
fn every_check_of_a_rule_leaves_the_path_out() {
    for rule in RULES {
        let sink = rule.sinks.iter().find(|s| !matches!(s.need, Need::Unclear(_))).unwrap();
        let (weak, _) = code_for(sink.need);
        let call = sink.calls.first().copied().unwrap_or("some.call");
        let at = sink.arguments.first().map(|n| (*n, None)).or(Some((7, None)));
        for check in rule.checks {
            let text = format!("value = input\nif (!{check} value)) return\n{weak}\n");
            let mut candidate = path(ends("http", sink.category, call, at), &["input", "value", weak]);
            let mut facts = plain_facts(&candidate, &text);
            facts.guards.push(condition(check, Some(true)));
            candidate.facts = Some(facts);
            let found = judge_text(sink.analyzer, &text, vec![candidate]);
            assert!(found.findings.is_empty(), "{} {check}", rule.id);
            assert!(found.left_out[0].contains("app.js:2"), "{:?}", found.left_out);
        }
    }
}

const SQL: &str = "db.query('SELECT ' + value)";

/// The finding for a path to a query with these facts, or none.
fn sql_with(facts: Facts) -> Scan {
    let mut candidate = path(ends("framework-input", "sql", "query", Some((1, None))), &["input", "value", SQL]);
    candidate.facts = Some(facts);
    judge_text("atom", &format!("value = input\nother()\n{SQL}\n"), vec![candidate])
}

#[test]
fn a_check_counts_only_when_it_holds_where_the_sink_is_reached() {
    let run = |guard: Guard| sql_with(Facts { guards: vec![guard], ..Facts::default() });
    assert!(run(condition("ALLOWED.test(", Some(true))).findings.is_empty());
    // The sink is reached when the check says no.
    assert_eq!(run(condition("ALLOWED.test(", Some(false))).findings.len(), 1);
    // By its whole name.
    assert_eq!(run(condition("contest(", Some(true))).findings.len(), 1);
    // The result is kept and nothing is decided by it.
    let kind = |kind: &str| Guard { kind: kind.into(), ..condition("ALLOWED.test(", None) };
    assert_eq!(run(kind("before")).findings.len(), 1);
    assert!(run(kind("statement")).findings.is_empty());
}

#[test]
fn a_guard_that_cannot_be_judged_is_named_and_does_not_leave_the_path_out() {
    let run = |head: &str, holds| {
        let found = sql_with(Facts { guards: vec![condition(head, holds)], ..Facts::default() });
        assert_eq!(found.findings.len(), 1, "{head}: {:?}", found.left_out);
        let finding = &found.findings[0];
        (finding.confidence.clone(), finding.proof.reason.clone())
    };
    let (confidence, reason) = run("isSafe(", Some(true));
    assert_eq!(confidence, Confidence::Low);
    assert!(reason.contains("`isSafe`") && reason.contains("only its name"), "{reason}");
    let (confidence, reason) = run("ALLOWED.test(", None);
    assert_eq!(confidence, Confidence::Low);
    assert!(reason.contains("cannot be told"), "{reason}");
    assert_eq!(run("log(", Some(true)).0, Confidence::Plausible);
}

#[test]
fn a_value_that_is_made_a_number_is_left_out() {
    let run = |head: &str, code: &str| sql_with(Facts { calls: vec![passed(head, code)], ..Facts::default() }).findings.len();
    assert_eq!(run("int(", "int(input)"), 0);
    assert_eq!(run("parseInt(", "parseInt(input, 10)"), 0);
    assert_eq!(run("print(", "print(input)"), 1);
    assert_eq!(run("join(", "join(int(a), input)"), 1);
}

#[test]
fn a_value_that_the_program_knows_is_left_out() {
    let run = |origin| sql_with(Facts { origin, ..Facts::default() });
    assert_eq!(run(None).findings.len(), 1);
    assert!(run(Some(Vec::new())).left_out[0].contains("the program makes every value of the call itself"));
    let proven = Guard { proves: Some("a look into a fixed list".into()), ..condition("has(", None) };
    assert!(run(Some(vec![vec![proven.clone()]])).left_out[0].contains("a look into a fixed list (app.js:2)"));
    // Every value needs a guard.
    assert_eq!(run(Some(vec![vec![proven], Vec::new()])).findings.len(), 1);
    // A fixed start says nothing about a query.
    let start = Guard { address: true, proves: Some("a fixed start of the address".into()), ..Guard::default() };
    assert_eq!(run(Some(vec![vec![start]])).findings.len(), 1);
}

#[test]
fn paths_to_one_call_are_one_finding_with_the_shortest_as_proof() {
    let at = |source: &str, codes: &[(u32, &str)]| {
        let steps = codes.iter().map(|(line, code)| step("app.js", *line, code)).collect();
        let ends = ends(source, "sql", "query", Some((1, None)));
        Candidate { path: FlowPath { id: None, steps }, input: rules::input(source), ends, builds_text: true, facts: None, doubt: None, checks: Vec::new() }
    };
    let candidates = || {
        vec![
            at("framework-input", &[(1, "a"), (2, "b"), (9, SQL)]),
            at("cli-source", &[(4, "argv"), (9, SQL)]),
            at("framework-input", &[(3, "c"), (9, SQL)]),
            at("framework-input", &[(3, "c"), (20, SQL)]),
        ]
    };
    let forward = apply(candidates(), &analyzer("atom"), None, &RuleSet::built_in(), None);
    let mut turned = candidates();
    turned.reverse();
    let backward = apply(turned, &analyzer("atom"), None, &RuleSet::built_in(), None);
    assert_eq!(
        serde_json::to_string(&forward.findings).unwrap(),
        serde_json::to_string(&backward.findings).unwrap()
    );
    assert_eq!(forward.findings.len(), 2);
    let first = &forward.findings[0];
    // Input of another person counts before what is typed at the terminal.
    assert_eq!((first.source.line, first.sink.line, first.proof.path_count), (Some(3), Some(9), 3));
    assert_eq!(first.other_sources.iter().map(|s| s.line).collect::<Vec<_>>(), [Some(1), Some(4)]);
}

#[test]
fn what_is_left_out_is_named_once_and_not_beside_a_finding() {
    let bound = || path(ends("framework-input", "sql", "query", Some((2, None))), &["a", "b", SQL]);
    let hit = path(ends("framework-input", "sql", "query", Some((1, None))), &["a", "b", SQL]);
    let both = apply(vec![bound(), hit], &analyzer("atom"), None, &RuleSet::built_in(), None);
    assert_eq!((both.findings.len(), both.left_out.len()), (1, 0));
    let left = apply(vec![bound(), bound()], &analyzer("atom"), None, &RuleSet::built_in(), None);
    assert_eq!(left.left_out.len(), 1);
    assert!(left.left_out[0].contains("1 call(s)") && left.left_out[0].contains("app.js:3"));

    let many = (1..=MAX_PLACES as u32 + 3)
        .map(|line| {
            let mut candidate = bound();
            candidate.path.steps[2].line = Some(line);
            candidate
        })
        .collect();
    assert!(apply(many, &analyzer("atom"), None, &RuleSet::built_in(), None).left_out[0].ends_with("and 3 more."));
}

#[test]
fn paths_without_a_rule_are_counted() {
    let run = |sink: &str, source: &str| {
        apply(vec![path(ends(source, sink, "f", None), &["a", "b"])], &analyzer("golem"), None, &RuleSet::built_in(), None).left_out
    };
    assert_eq!(run("logging", "http-input"), ["No rule covers the paths to these calls: logging f (1)."]);
    assert!(run("filesystem", "crypto-material")[0].contains("filesystem f from crypto-material (1)"));
}

#[test]
fn tests_dependencies_and_unfinished_paths_are_no_findings() {
    let at = |file: &str| {
        let mut candidate = path(ends("http", "sql-query", "query", None), &["a", "b", SQL]);
        candidate.path.steps.iter_mut().for_each(|s| s.file = file.into());
        candidate
    };
    for (file, reported) in [
        ("src/app.kt", 1),
        ("src/test/app.kt", 0),
        ("tests/app.py", 0),
        ("src/app_test.go", 0),
        ("src/app.spec.ts", 0),
        ("src/contest.py", 1),
        ("node_modules/a/i.js", 0),
        ("/usr/lib/go/src/a.go", 0),
    ] {
        assert_eq!(apply(vec![at(file)], &analyzer("kosi"), None, &RuleSet::built_in(), None).findings.len(), reported, "{file}");
    }
    let mut goes_on = at("a.kt");
    goes_on.ends.goes_on = true;
    let result = apply(vec![goes_on], &analyzer("kosi"), None, &RuleSet::built_in(), None);
    assert!(result.findings.is_empty() && result.left_out.is_empty());
}

#[test]
fn a_parameter_of_a_library_needs_text_that_is_put_together() {
    let run = |builds_text, name: &str| {
        let mut candidate = path(ends("parameter", "sql", "executeQuery", Some((1, None))), &["a", "b", SQL]);
        candidate.builds_text = builds_text;
        apply(vec![candidate], &analyzer(name), None, &RuleSet::built_in(), None).findings
    };
    let found = run(true, "atom");
    assert_eq!(found[0].confidence, Confidence::Low);
    assert!(found[0].title.contains("not known"), "{}", found[0].title);
    assert!(run(false, "atom").is_empty());
}

#[test]
fn a_shell_counts_only_for_the_program_it_starts() {
    let run = |text: &str, line: u32, call: &str| {
        let steps = vec![step("app.js", 1, "a"), step("app.js", line, "x")];
        let ends = ends("cli", "process-exec", call, None);
        let candidate =
            Candidate { path: FlowPath { id: None, steps }, input: Input::Local, ends, builds_text: false, facts: None, doubt: None, checks: Vec::new() };
        judge_text("rusi", text, vec![candidate]).findings.len()
    };
    let chain = "fn f() {\n    Command::new(\"sh\")\n        .arg(\"-c\")\n        .arg(line)\n        .status();\n}\n";
    assert_eq!(run(chain, 4, "arg"), 1);
    let apart = "fn f() {\n    let mut c = Command::new(\"/bin/bash\");\n    c.arg(line);\n}\n";
    assert_eq!(run(apart, 3, "arg"), 1);
    let two = "fn f() {\n    Command::new(\"bash\").arg(\"x\");\n    Command::new(\"ls\").arg(line);\n}\n";
    assert_eq!(run(two, 3, "arg"), 0);
    let other = "fn g() {\n    Command::new(\"bash\");\n}\nfn f() {\n    c.arg(line);\n}\n";
    assert_eq!(run(other, 5, "arg"), 0);
    assert_eq!(run("fn f() {\n    Command::new(program);\n}\n", 2, "new"), 1);
}

#[test]
fn a_shell_can_be_named_by_a_constant_and_the_context_of_go_is_no_program() {
    let run = |text: &str, line: u32, call: &str, at: i64| {
        let steps = vec![step("app.js", 1, "a"), step("app.js", line, "x")];
        let ends = ends("http", "command-execution", call, Some((at, None)));
        let candidate =
            Candidate { path: FlowPath { id: None, steps }, input: Input::Remote, ends, builds_text: false, facts: None, doubt: None, checks: Vec::new() };
        judge_text("golem", text, vec![candidate])
    };
    let text = "const shell = \"/bin/sh\"\nfunc f() {\n  exec.Command(shell, \"-c\", v)\n}\n";
    assert_eq!(run(text, 3, "os/exec.Command", 2).findings.len(), 1);
    let text = "const tool = \"ls\"\nfunc f() {\n  exec.Command(tool, \"-c\", v)\n}\n";
    assert!(run(text, 3, "os/exec.Command", 2).left_out[0].contains("no shell is named near the call"));
    let text = "\nexec.CommandContext(ctx, v)\n";
    assert_eq!(run(text, 2, "os/exec.CommandContext", 1).findings.len(), 1);
    assert_eq!(run(text, 2, "os/exec.CommandContext", 2).findings.len(), 0);
}

#[test]
fn only_the_argument_with_the_value_can_fix_the_host() {
    let run = |starts: &[(&str, bool)]| {
        let code = "requests.get(url)";
        let ends = ends("framework-input", "ssrf", "get", Some((1, None)));
        let mut candidate = path(ends, &["input", "url", code]);
        let starts = starts.iter().map(|(text, followed)| Start { text: text.to_string(), followed: *followed, route: false });
        candidate.facts = Some(Facts { starts: starts.collect(), ..Facts::default() });
        judge_text("atom", &format!("x\nurl = y\n{code}\n"), vec![candidate]).findings.len()
    };
    assert_eq!(run(&[("", true)]), 1);
    assert_eq!(run(&[("https://a.example/", true)]), 0);
    assert_eq!(run(&[("https://a.example", true)]), 1, "the host goes on");
    assert_eq!(run(&[("/search?q=", true)]), 0);
    assert_eq!(run(&[("https://a.example/", true), ("", true)]), 1, "one way has no fixed start");
    assert_eq!(run(&[("https://a.example/", true), ("/", false)]), 0);
}

#[test]
fn a_template_in_a_constant_is_read() {
    let run = |page: &str| {
        let code = "render_template_string(PAGE, name=value)";
        let ends = ends("framework-input", "template-injection", "render_template_string", Some((7, None)));
        judge_text("atom", &format!("{page}\n{code}\n"), vec![path(ends, &["input", code])])
    };
    // The path ends at line 2, so the template is one line.
    assert_eq!(run("PAGE = '<b>{{ name|safe }}</b>'").findings.len(), 1);
    assert!(run("PAGE = '<b>{{ name }}</b>'").left_out[0].contains("the template escapes the value"));
    assert!(run("PAGE = load()").left_out[0].contains("the template was not found"));
}

#[test]
fn a_call_that_the_value_passes_through_counts() {
    let run = |head: &str| {
        let code = "open(name)";
        let ends = ends("framework-input", "file-io", "open", Some((1, None)));
        let mut candidate = path(ends, &["input", "name", code]);
        candidate.facts = Some(Facts { calls: vec![passed(head, head)], ..Facts::default() });
        judge_text("atom", &format!("{code}\n"), vec![candidate]).findings.len()
    };
    assert_eq!(run("secure_filename("), 0);
    assert_eq!(run("join("), 1);
}

/// A rule of a file, which goes by patterns on the statement.
const TEXT_RULE: CallRule = CallRule {
    id: "weak-digest",
    cwe: "CWE-328",
    severity: Severity::High,
    title: "A password is hashed with MD5",
    calls: &["md5"],
    test: Test::Text { code: &[r"\bmd5\(", "password"], unless: &["bcrypt"] },
    remediation: "Use bcrypt.",
};

/// What the rule says about a call: how often it is broken, and how often something excuses it.
fn broken(text: &str, name: &str) -> (usize, usize) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.py"), text).unwrap();
    let root = dir.path().to_str();
    let call = Call { name: name.into(), code: text.into(), file: "a.py".into(), line: 1 };
    let found = calls_that_match(&[call], &[&TEXT_RULE], root, &mut source::Sources::new(root));
    (found.0.len(), found.1.len())
}

#[test]
fn a_comment_does_not_change_what_a_statement_does() {
    for (code, file, rest) in [
        ("md5(password)  # not bcrypt", "a.py", "md5(password)  "),
        ("get('#', \"scan: \" + u, verify=False)", "a.py", "get('#', \"scan: \" + u, verify=False)"),
        ("a = 7 // 2", "a.py", "a = 7 // 2"),
        ("x = \"\"\"\nit's # text\n\"\"\"  # note", "a.py", "x = \"\"\"\nit's # text\n\"\"\"  "),
        ("md5(p /* bcrypt\n */) // more", "a.js", "md5(p  ) "),
        ("/https?:\\/\\//.test(u) && md5(p)", "a.js", "/https?:\\/\\//.test(u) && md5(p)"),
        ("'http://x' + `// ${p}`", "a.ts", "'http://x' + `// ${p}`"),
        ("#[Route] f(); # x", "a.php", "#[Route] f(); "),
        ("a /* open", "a.c", "a  "),
        ("é \\", "a.c", "é \\"),
    ] {
        assert_eq!(source::without_comments(code, file), rest, "{code}");
    }
    assert_eq!(broken("h = hashlib.md5(password)  # TODO: bcrypt", "md5"), (1, 0));
    assert_eq!(broken("h = hashlib.md5(body)  # not a password", "md5"), (0, 0));
    assert_eq!(broken("h = bcrypt(hashlib.md5(password))", "md5"), (0, 1));
    assert_eq!(broken("h = hashlib.md5(password)", "other"), (0, 0));
}

#[test]
fn a_path_through_the_change_counts_when_the_finding_shows_another() {
    let dir = tempfile::tempdir().unwrap();
    let git = |args: &[&str]| {
        let identity = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false",
            "-c", "core.hooksPath=/dev/null"];
        assert!(std::process::Command::new("git").current_dir(dir.path()).args(identity).args(args).output().unwrap().status.success());
    };
    std::fs::write(dir.path().join("app.js"), "exec(v)\n").unwrap();
    git(&["init", "-q", "-b", "main"]);
    git(&["add", "."]);
    git(&["commit", "-qm", "one"]);
    std::fs::write(dir.path().join("new.js"), "run(req.query)\n").unwrap();
    let change = Change::since(dir.path(), "main").unwrap();
    let from = |file: &str, extra: usize| {
        let mut candidate = path(ends("http", "code-execution", "exec", None), &["req.query", "v", "exec(v)"]);
        for step in &mut candidate.path.steps {
            step.file = "app.js".into();
            step.line = Some(1);
        }
        let middle = FlowStep { file: file.into(), ..candidate.path.steps[1].clone() };
        candidate.path.steps.splice(1..1, vec![middle; extra]);
        candidate
    };
    let root = dir.path().to_str();
    let run = |paths| apply(paths, &analyzer("atom"), root, &RuleSet::built_in(), Some(&change));
    let both = run(vec![from("app.js", 0), from("new.js", 1)]);
    assert_eq!((both.findings.len(), both.changed_paths.len()), (1, 1));
    assert!(both.findings[0].proof.witness.iter().flat_map(|w| &w.steps).all(|s| s.file == "app.js"));
    assert!(run(vec![from("app.js", 0)]).changed_paths.is_empty());
}

#[test]
fn every_rule_has_a_name_of_its_own() {
    let ids: BTreeSet<&str> = RULES.iter().map(|r| r.id).chain(CALL_RULES.iter().map(|r| r.id)).collect();
    assert_eq!(ids.len(), RULES.len() + CALL_RULES.len());
    // Only the rules of a file go by patterns.
    assert!(CALL_RULES.iter().all(|r| matches!(r.test, Test::Graph(_)) && !r.calls.is_empty()));
}

#[test]
fn an_objection_to_cryptography_needs_something_to_protect() {
    use crate::shared::facts::Fact;
    let dir = tempfile::tempdir().unwrap();
    let run = |rule: &str, title: &str, code: &str| {
        std::fs::write(dir.path().join("a.go"), code).unwrap();
        let fact = Fact {
            rule: rule.into(), title: title.into(), severity: "high".into(), file: "a.go".into(), line: Some(1),
            ..Default::default()
        };
        facts::collect(vec![fact], &analyzer("golem"), dir.path().to_str())
    };
    let md5 = ("GOLEM-CRYPTO-WEAK-MD5", "MD5 cryptographic primitive detected.");
    assert_eq!(run(md5.0, md5.1, "sum := md5.Sum(token)").findings.len(), 1);
    assert!(run(md5.0, md5.1, "name := md5.Sum(body)").left_out[0].contains("protects something"));
    let key = ("GOLEM-CRYPTO-LITERAL-MATERIAL", "Potential hardcoded material");
    assert_eq!(run(key.0, key.1, "key := []byte(\"9f8a7b6c5d4e3f2a1b0c\")").findings.len(), 1);
    assert!(run(key.0, key.1, "key := \"Authorization\"").left_out[0].contains("looks like a key"));
    assert_eq!(run("GOLEM-CRYPTO-WEAK-DES", "DES cipher", "c, _ := des.NewCipher(k)").findings.len(), 1);
}

const OWN: &str = r#"
disable = ["debug-server"]

[[rule]]
id = "audit-log-forging"
cwe = "CWE-117"
severity = "medium"
reaches = "the audit log"
sink = [{ calls = ["writeAudit"], arguments = [1] }]
checks = ["oneLine"]

[[call]]
id = "old-client"
cwe = "CWE-477"
severity = "low"
title = "The old client is used"
calls = ["LegacyClient"]
code = ['LegacyClient\(']

[[source]]
calls = ["readQueue"]

[[validator]]
calls = ["cleanPath"]
rules = ["path-traversal"]
"#;

#[test]
fn a_rule_file_adds_rules_and_switches_them_off() {
    let mut set = RuleSet::built_in();
    set.add(OWN, "team.toml").unwrap();
    assert_eq!(set.rules.len(), RULES.len() + 1);
    // One is new and one is off.
    assert_eq!(set.calls.len(), CALL_RULES.len());
    assert_eq!(set.sources, ["readQueue"]);
    assert_eq!(set.validators("path-traversal"), ["cleanPath("]);
    assert!(set.validators("sql-injection").is_empty());
    assert!(set.notes[0].contains("team.toml") && set.notes[1].contains("debug-server"));
    let tags = rules::atom_tags(&set.rules);
    assert!(tags.iter().any(|(tag, names)| *tag == "*" && names.contains(&"writeAudit")));

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_str();
    let run = |code: &str, category: &str, call: &str| {
        std::fs::write(dir.path().join("app.js"), format!("x\n{code}\n")).unwrap();
        let ends = ends("http", category, call, Some((1, None)));
        let inner = &code[code.find('(').unwrap() + 1..code.len() - 1];
        let mut candidate = path(ends, &["input", inner, code]);
        let calls = ["oneLine(", "cleanPath("].into_iter().filter(|c| code.contains(c)).map(|c| passed(c, c));
        candidate.facts = Some(Facts { calls: calls.collect(), ..plain_facts(&candidate, code) });
        apply(vec![candidate], &analyzer("atom"), root, &set, None)
    };
    assert_eq!(rule_of(&run("writeAudit(v)", "*", "writeAudit").findings[0]), "audit-log-forging");
    assert!(run("writeAudit(oneLine(v))", "*", "writeAudit").findings.is_empty());
    let checked = run("open(cleanPath(v))", "file-io", "open");
    assert!(checked.findings.is_empty() && checked.left_out[0].contains("declares it as a validator"));
}

#[test]
fn a_wrong_rule_file_is_refused_with_the_reason() {
    let refused = |text: &str| RuleSet::built_in().add(text, "a.toml").unwrap_err();
    let rule = |id: &str, cwe: &str, severity: &str, sink: &str| {
        format!("[[rule]]\nid='{id}'\ncwe='{cwe}'\nseverity='{severity}'\nreaches='x'\nsink=[{sink}]\n")
    };
    let sink = "{tag='sql'}";
    assert!(refused(&rule("sql-injection", "CWE-1", "low", sink)).contains("already"));
    assert!(refused(&rule("A b", "CWE-1", "low", sink)).contains("not an identifier"));
    assert!(refused(&rule("a", "1", "low", sink)).contains("not a CWE"));
    assert!(refused(&rule("a", "CWE-1", "bad", sink)).contains("not a severity"));
    assert!(refused(&rule("a", "CWE-1", "low", "{analyzer='grep', tag='x'}")).contains("not one of"));
    assert!(refused(&rule("a", "CWE-1", "low", "{}")).contains("needs a `tag`"));
    assert!(refused(&rule("a", "CWE-1", "low", "")).contains("needs a [[rule.sink]]"));
    assert!(refused("disable = ['nothing']").contains("no rule `nothing`"));
    assert!(refused("[[validator]]\ncalls=['a']\nrules=['nothing']").contains("no rule `nothing`"));
    assert!(refused("[[rules]]\nid='a'").contains("unknown field"));
    let call = "[[call]]\nid='a'\ncwe='CWE-1'\nseverity='low'\ntitle='x'\ncalls=['f']\ncode=['(']\n";
    assert!(refused(call).contains("not a pattern"));
}

#[test]
fn a_generated_file_is_set_aside() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.go"), "// Code generated by x. DO NOT EDIT.\npackage a\n").unwrap();
    std::fs::write(dir.path().join("b.go"), "package b\n").unwrap();
    let mut sources = source::Sources::new(dir.path().to_str());
    assert!(sources.is_generated("a.go") && sources.is_generated("x.pb.go"));
    assert!(!sources.is_generated("b.go"));
}

#[test]
fn a_script_compiled_from_a_source_of_the_project_is_generated() {
    let dir = tempfile::tempdir().unwrap();
    let write = |file: &str, text: &str| {
        std::fs::create_dir_all(dir.path().join(file).parent().unwrap()).unwrap();
        std::fs::write(dir.path().join(file), text).unwrap();
    };
    let script = |name: &str| format!("run()\n//# sourceMappingURL={name}.js.map\n");
    write("routes/a.ts", "run()");
    write("build/routes/a.js", &script("a"));
    write("build/routes/a.js.map", r#"{"sources":["../../routes/a.ts"]}"#);
    // Only the compiled file is shipped, or the map is not there, or it names the script itself.
    write("dist/b.js", &script("b"));
    write("dist/b.js.map", r#"{"sources":["../src/b.ts"]}"#);
    write("dist/c.js", &script("c"));
    write("dist/d.js", &script("d"));
    write("dist/d.js.map", r#"{"sources":["d.js"]}"#);
    let mut sources = source::Sources::new(dir.path().to_str());
    assert!(sources.is_generated("build/routes/a.js"));
    for file in ["dist/b.js", "dist/c.js", "dist/d.js", "routes/a.ts"] {
        assert!(!sources.is_generated(file), "{file}");
    }
}

#[test]
fn files_that_were_not_analyzed_are_named() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for file in ["a.py", "bad.py", "tests/b.py", "web/main.go", "web/lib.min.js", ".hidden/c.py", "node_modules/x/i.js"] {
        std::fs::create_dir_all(root.join(file).parent().unwrap()).unwrap();
        std::fs::write(root.join(file), "x").unwrap();
    }
    let reports = root.join("reports");
    let named = files::Analyzed { files: BTreeSet::from(["a.py".to_string()]), ..Default::default() };
    let others = "it failed";
    let (sentences, own) = files::missing(root, &reports, &named, others);
    assert!(own);
    assert_eq!(sentences.len(), 2, "{sentences:?}");
    assert!(sentences[0].contains("Go") && sentences[0].ends_with("it failed: web/main.go."), "{sentences:?}");
    assert!(sentences[1].starts_with("1 file(s) in Python") && sentences[1].ends_with(": bad.py."), "{sentences:?}");
    let named = files::Analyzed { endings: BTreeSet::from(["py"]), ..Default::default() };
    let (sentences, own) = files::missing(root, &reports, &named, others);
    assert_eq!((sentences.len(), own), (1, false));
    assert!(sentences[0].contains(others), "{sentences:?}");
    assert_eq!(files::languages(root, &reports), [("Python", "py"), ("Go", "go")]);
}

#[test]
fn a_project_has_a_part_for_each_language_and_workspace() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().real_path().unwrap().join("project");
    let write = |file: &str, text: &str| {
        std::fs::create_dir_all(root.join(file).parent().unwrap()).unwrap();
        std::fs::write(root.join(file), text).unwrap();
    };
    let package = |name: &str| format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n");
    write("Cargo.toml", "[workspace]\nmembers = [\"a\"]\nresolver = \"3\"\n");
    for (at, name) in [("a", "a"), ("tools/b", "b"), ("tests/c", "c")] {
        write(&format!("{at}/Cargo.toml"), &(package(name) + if name == "b" { "[workspace]\n" } else { "" }));
        write(&format!("{at}/src/main.rs"), "fn main() {}\n");
    }
    write("web/a.js", "x");
    write("web/b.js", "x");
    write("web/c.js", "x");
    write("third_party/zlib/a.c", "x");
    let reports = root.join("reports");
    let (parts, left) = parts::parts(&root, &reports);
    assert_eq!(left, None);
    let titles: Vec<String> = parts.iter().map(parts::Part::title).collect();
    // The build file names Rust, although more files are in JavaScript.
    assert_eq!(titles, ["Rust", "Rust in tools/b", "JavaScript and TypeScript"]);
    assert_eq!(parts[0].reports_dir, reports);
    assert_eq!(parts[1].reports_dir, reports.join("parts").join("rust-tools-b"));
    assert_eq!(parts::copies(&root, &reports), [("third_party".to_string(), 1)]);
}

#[test]
fn only_an_unchanged_analysis_of_unchanged_code_is_used_again() {
    let dir = tempfile::tempdir().unwrap();
    let (root, reports) = (dir.path().join("p"), dir.path().join("r"));
    std::fs::create_dir_all(root.join("bin")).unwrap();
    std::fs::create_dir_all(&reports).unwrap();
    std::fs::write(root.join("bin/a.js"), "x").unwrap();
    let results = [reports.join("app.atom")];
    std::fs::write(&results[0], "atom").unwrap();
    let made = || files::Made {
        folder: root.display().to_string(),
        directory: String::new(),
        analyzer: String::new(),
        code: files::code(&root, &reports).unwrap(),
    };
    let current = || files::compare(&made(), &reports, &results) == files::Verdict::Current;
    let remember = || files::remember(&made(), &reports, &results);
    assert!(!current(), "it came with the project");
    remember();
    assert!(current());
    std::fs::write(root.join("bin/a.js"), "xy").unwrap();
    assert!(!current(), "the code changed");
    remember();
    std::fs::write(&results[0], "other").unwrap();
    assert!(!current(), "the analysis changed");
    remember();
    std::fs::remove_file(root.join("bin/a.js")).unwrap();
    assert!(!current(), "a file is gone");
}

#[test]
fn a_python_source_has_to_look_like_input() {
    let dir = tempfile::tempdir().unwrap();
    let mut sources = Sources::new(dir.path().to_str());
    let mut count = 0;
    let mut confirm = |text: &str, line: u32, code: &str, method: &str, tags: &str| {
        count += 1;
        let file = format!("m{count}.py");
        std::fs::write(dir.path().join(&file), text).unwrap();
        let mut first = step(&file, line, code);
        first.method = method.into();
        sources.confirm(&first, tags)
    };
    let tag = "framework-input";
    assert_eq!(confirm("x = request.args", 1, "request.args", "m", tag), Input::Remote);
    assert_eq!(confirm("x = model.path", 1, "model.path", "m", tag), Input::Field);
    assert_eq!(confirm("@app.get('/a')\ndef a(item):", 2, "a(item)", "a", tag), Input::Remote);
    assert_eq!(confirm("def a(request):", 1, "a(request)", "a", tag), Input::Remote);
    assert_eq!(confirm("def a(item):", 1, "a(item)", "a", tag), Input::Parameter);
    assert_eq!(confirm("@cli.command()\ndef a(item):", 2, "a(item)", "a", tag), Input::Local);
    assert_eq!(confirm("def a(o: argparse.Namespace):", 1, "a(o)", "a", tag), Input::Local);
    assert_eq!(confirm("def a(item):", 1, "a(item)", "a", "cli-source framework-input"), Input::Local);
    assert_eq!(sources.confirm(&step("a.js", 1, "model.path"), tag), Input::Remote);
}

#[test]
fn a_file_outside_the_project_is_not_read() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("in")).unwrap();
    // The check is in a file that the analyzer names and the project does not have.
    std::fs::write(dir.path().join("out.js"), format!("value = input\nif (!A.test(value)) return\n{SQL}\n")).unwrap();
    let mut candidate = path(ends("framework-input", "sql", "query", Some((1, None))), &["input", "value", SQL]);
    candidate.path.steps.iter_mut().for_each(|s| s.file = "../out.js".into());
    let found = apply(vec![candidate], &analyzer("atom"), dir.path().join("in").to_str(), &RuleSet::built_in(), None);
    assert_eq!(found.findings.len(), 1);
}

#[test]
fn the_reply_of_the_engine_becomes_a_path() {
    let flow = json!({
        "sourceTags": ["framework-input"], "sinkArgument": -1, "sinkArgumentName": "sql",
        "steps": [
            {"file": "a.java", "line": 3, "code": "q", "symbol": "q", "method": "m"},
            {"file": "a.java", "line": 4, "code": "\"a\" + q", "symbol": "<operator>.addition", "method": "m"},
            {"file": "a.java", "line": 0, "code": "new java.io.File(q)", "symbol": "<init>", "method": "m"},
        ],
    });
    let read = candidate(&flow, "sql", false);
    assert_eq!(read.ends, ends("framework-input", "sql", "java.io.File", Some((-1, Some("sql")))));
    assert!(read.builds_text);
    assert_eq!((read.path.steps.len(), read.path.steps[2].line), (3, None));
    assert_eq!(candidate(&flow, "sql", true).input, Input::Parameter);
}

#[test]
fn a_path_through_the_classes_of_scala_becomes_a_finding() {
    let step = |line: u32, code: &str, symbol: &str| json!({"file": "Tools.scala", "line": line, "code": code, "symbol": symbol, "method": "main"});
    let flow = json!({
        "sinkArgument": 1,
        "steps": [
            step(4, "main(this, java.lang.String[] args)", "args"),
            step(5, "makeConcatWithConstants(line, \"convert \\u0001 out.png\")", "makeConcatWithConstants"),
            step(6, "$stack6.exec(args)", "exec"),
        ],
    });
    let read = candidate(&flow, "code-execution", true);
    assert!(read.builds_text);
    let found = apply(vec![read], &analyzer("atom"), None, &RuleSet::built_in(), None);
    assert_eq!(found.findings[0].cwe.as_deref(), Some("CWE-78"));
}

fn scan_sample(language: &str) {
    let samples = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/scan");
    let dir = tempfile::tempdir().unwrap();
    // The analyzers name files by their real paths. The analyzer of C leaves out directories whose name starts with a dot.
    let root = dir.path().real_path().unwrap().join("project");
    copy(&samples.join(language), &root).unwrap();
    let mut expected = BTreeSet::new();
    marks(&root, &root, &mut expected);
    assert!(!expected.is_empty());

    let options = run::Options { path: root.clone(), ..Default::default() };
    let view = crate::agent::report::View { min_severity: None, include_low_value: false };
    let outcome = run::run(&options, &view, &[]).unwrap();
    assert_eq!(outcome.failed, None);
    crate::agent::report::tests::assert_valid(&outcome.document);
    let text = |v: &Value| v.as_str().unwrap().to_string();
    let found: BTreeSet<(String, String, u32)> = outcome.document["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let finding: Finding = serde_json::from_value(f.clone()).unwrap();
            (rule_of(&finding), text(&f["sink"]["file"]), f["sink"]["line"].as_u64().unwrap() as u32)
        })
        .collect();
    assert_eq!(found, expected, "{language}: {}", outcome.document["coverage"]["not_assessed"]);

    // The same again, from the analysis that is there now. The engine of the first run has it locked.
    let (document, markdown) = (outcome.document.clone(), outcome.markdown.clone());
    drop(outcome);
    let again = run::run(&options, &view, &[]).unwrap();
    assert_eq!(document.to_string(), again.document.to_string());
    assert_eq!(markdown, again.markdown);
    drop(again);

    let surface = run::surface(&options).unwrap();
    // A dangerous call is a mark on the path that a surface lists as well.
    let reached: BTreeSet<(&str, Option<u32>)> =
        surface.entries.iter().flat_map(|e| &e.reaches).map(|r| (r.file.as_str(), r.line)).collect();
    for f in document["findings"].as_array().unwrap() {
        if f["proof"]["witness"]["steps"].as_array().is_some_and(|s| s.len() > 1) {
            let sink = (f["sink"]["file"].as_str().unwrap(), f["sink"]["line"].as_u64().map(|l| l as u32));
            assert!(reached.contains(&sink), "{language}: {sink:?} is not in the surface");
        }
    }
    assert!(!surface.render().is_empty());
}

macro_rules! samples {
    ($($name:ident: $language:literal, $needs:literal;)*) => {$(
        #[test]
        #[ignore = $needs]
        fn $name() {
            scan_sample($language);
        }
    )*};
}

samples! {
    the_python_sample: "python", "needs atom and the engine";
    the_node_sample: "node", "needs atom and the engine";
    the_java_sample: "java", "needs atom and the engine";
    the_java_web_sample: "java-web", "needs atom and the engine";
    the_python_tls_sample: "python-tls", "needs atom and the engine";
    the_java_tls_sample: "java-tls", "needs atom and the engine";
    the_c_sample: "c", "needs atom and the engine";
    the_php_sample: "php", "needs atom and the engine";
    the_go_sample: "go", "needs golem";
    the_kotlin_sample: "kotlin", "needs kosi";
    the_rust_sample: "rust", "needs rusi";
    the_dotnet_sample: "dotnet", "needs dosai";
}

#[test]
#[ignore = "needs atom, the engine and a JDK"]
fn a_package_is_scanned_by_itself() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().real_path().unwrap();
    let put = |name: &str, text: &str| {
        let path = root.join("src").join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        path
    };
    let sources = [
        put("javax/servlet/http/HttpServlet.java", "package javax.servlet.http;\npublic class HttpServlet {}\n"),
        put(
            "javax/servlet/http/HttpServletRequest.java",
            "package javax.servlet.http;\npublic interface HttpServletRequest { String getParameter(String name); }\n",
        ),
        put(
            "demo/Ping.java",
            "package demo;\nimport javax.servlet.http.*;\npublic class Ping extends HttpServlet {\n  \
             protected void doGet(HttpServletRequest request) throws java.io.IOException {\n    \
             Runtime.getRuntime().exec(\"sh -c \" + request.getParameter(\"host\"));\n  }\n}\n",
        ),
    ];
    let start = |program: &str, args: &[&std::ffi::OsStr]| {
        let done = std::process::Command::new(program).current_dir(&root).args(args).status().unwrap();
        assert!(done.success(), "{program}");
    };
    let mut compile: Vec<&std::ffi::OsStr> = ["-g", "-d", "classes"].map(AsRef::as_ref).to_vec();
    compile.extend(sources.iter().map(|s| s.as_os_str()));
    start("javac", &compile);
    // Only a package that ends in `.jar` or `.war` is known to atom by its name.
    for name in ["app.jar", "app.ear"] {
        start("jar", &["cf", name, "-C", "classes", "demo"].map(AsRef::as_ref));
        let options = run::Options { path: root.join(name), ..Default::default() };
        let view = crate::agent::report::View { min_severity: None, include_low_value: false };
        let outcome = run::run(&options, &view, &[]).unwrap();
        assert_eq!(outcome.failed, None);
        let findings = outcome.document["findings"].as_array().unwrap();
        let found: Vec<_> = findings.iter().map(|f| json!([f["cwe"], f["sink"]["file"], f["sink"]["line"]])).collect();
        assert_eq!(found, [json!(["CWE-78", "demo/Ping.class", 5])], "{name}");
    }
    // A package without a class is no package without findings.
    std::fs::write(root.join("note.txt"), "text").unwrap();
    start("jar", &["cf", "empty.jar", "note.txt"].map(AsRef::as_ref));
    let options = run::Options { path: root.join("empty.jar"), ..Default::default() };
    let view = crate::agent::report::View { min_severity: None, include_low_value: false };
    let outcome = run::run(&options, &view, &[]).unwrap();
    assert!(outcome.failed.is_some());
}

#[test]
#[ignore = "needs atom, the engine, golem and rusi"]
fn a_project_in_three_languages_is_one_report() {
    let samples = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/scan");
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().real_path().unwrap().join("project");
    for (sample, at) in [("go", "api"), ("node", "web"), ("rust", "tools/cli")] {
        copy(&samples.join(sample), &root.join(at)).unwrap();
    }
    let mut expected = BTreeSet::new();
    marks(&root, &root, &mut expected);
    // A crate that cannot be read is named, and the rest is analyzed.
    std::fs::create_dir_all(root.join("broken/src")).unwrap();
    std::fs::write(root.join("broken/Cargo.toml"), "[package").unwrap();
    std::fs::write(root.join("broken/src/main.rs"), "fn main() {}\n").unwrap();

    let options = run::Options { path: root, ..Default::default() };
    let view = crate::agent::report::View { min_severity: None, include_low_value: false };
    let outcome = run::run(&options, &view, &[]).unwrap();
    assert_eq!(outcome.failed, None);
    crate::agent::report::tests::assert_valid(&outcome.document);
    let mut found = BTreeSet::new();
    for f in outcome.document["findings"].as_array().unwrap() {
        let finding: Finding = serde_json::from_value(f.clone()).unwrap();
        found.insert((rule_of(&finding), finding.sink.file.clone(), finding.sink.line.unwrap()));
    }
    let coverage = &outcome.document["coverage"];
    assert_eq!(found, expected, "{}", coverage["not_assessed"]);
    assert_eq!(coverage["complete"], false);
    assert_eq!(coverage["languages"].as_array().unwrap().len(), 3, "{}", coverage["languages"]);
    assert!(coverage["not_assessed"].to_string().contains("The code in Rust in broken was not analyzed"));
}

#[test]
#[ignore = "needs atom and the engine"]
fn an_atom_that_cannot_show_a_path_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let samples = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/scan/node");
    copy(&samples, dir.path()).unwrap();
    let atom = crate::bom::atom_gen::find_atom().unwrap();
    let mut command = std::process::Command::new(atom);
    command.args(["-l", "javascript", "-o", "app.atom", "."]).current_dir(dir.path());
    assert!(command.output().unwrap().status.success());
    let path = dir.path().join("app.atom");
    let options = run::Options { path, ..Default::default() };
    let view = crate::agent::report::View { min_severity: None, include_low_value: false };
    let outcome = run::run(&options, &view, &[]).unwrap();
    assert!(outcome.failed.unwrap().contains("no data dependencies"));
    assert!(outcome.document["coverage"]["not_assessed"].to_string().contains("was not analyzed"));
    assert_eq!(outcome.document["coverage"]["complete"], false);
}

/// A change without a file needs no analyzer, and an analyzer that does not start is an answer.
#[test]
fn what_could_not_be_analyzed_is_in_the_report() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("app.atom"), "not an atom").unwrap();
    let options = run::Options {
        path: dir.path().join("app.atom"),
        engine: Some("/nonexistent/chennai-engine".into()),
        ..Default::default()
    };
    let view = crate::agent::report::View { min_severity: None, include_low_value: false };
    let outcome = run::run(&options, &view, &[ExportFormat::Sarif]).unwrap();
    assert!(outcome.failed.is_some());
    assert_eq!(outcome.document["coverage"]["complete"], false);
    assert!(outcome.markdown.contains("was not analyzed"), "{}", outcome.markdown);
}

#[test]
fn a_bom_and_a_missing_directory_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let bom = dir.path().join("sbom.cdx.json");
    std::fs::write(&bom, r#"{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}"#).unwrap();
    let view = crate::agent::report::View { min_severity: None, include_low_value: false };
    let run = |path: PathBuf| {
        let options = run::Options { path, ..Default::default() };
        run::run(&options, &view, &[]).err().unwrap()
    };
    assert!(run(bom).contains("is a BOM"));
    assert!(run(dir.path().join("nothing")).contains("nothing"));
}

/// The answer to a path of Python through these steps, whose last one is the call.
fn python(text: &str, steps: &[(u32, &str)], sink: &str, call: &str, argument: i64) -> Scan {
    python_with(text, steps, sink, call, argument, None)
}

fn python_with(text: &str, steps: &[(u32, &str)], sink: &str, call: &str, argument: i64, facts: Option<Facts>) -> Scan {
    let steps: Vec<_> = steps.iter().map(|(line, code)| step("a.py", *line, code)).collect();
    let ends = ends("framework-input", sink, call, Some((argument, None)));
    let path = FlowPath { id: None, steps };
    judge_file("a.py", "atom", text, vec![Candidate { path, input: Input::Remote, ends, builds_text: false, facts, doubt: None, checks: Vec::new() }])
}

#[test]
fn an_address_of_the_program_itself_is_no_open_redirect() {
    let redirect = |steps: &[(u32, &str)], at, facts| {
        let code = steps.last().unwrap().1;
        let facts = Facts { sink: Some(SinkCall { code: code.into() }), ..facts };
        python_with("", steps, "framework-output", "redirect", at, Some(facts))
    };
    let says = |scan: Scan, why: &str| {
        assert!(scan.findings.is_empty(), "{why}");
        assert!(scan.left_out[0].contains(why), "{:?}", scan.left_out);
    };
    let starts = |text: &str, route| Facts {
        starts: vec![Start { text: text.into(), followed: !route, route }],
        ..Facts::default()
    };
    let steps = [(1, "request.args"), (1, "code"), (2, "redirect(code)")];
    assert_eq!(redirect(&steps, 1, Facts::default()).findings.len(), 1);
    let named = [(1, "request.args"), (1, "code"), (2, "redirect('shop-item', code)")];
    says(redirect(&named, 2, Facts::default()), "another argument");
    says(redirect(&steps, 1, starts("", true)), "name of a route");
    says(redirect(&steps, 1, starts("/shop/", false)), "fixed text");

    // `//host/` stays when a slash is cut off, and that is done before any route is matched.
    let cut = [(1, "request.path"), (1, "redirect(request.path[:-1])")];
    assert_eq!(redirect(&cut, 1, Facts::default()).findings.len(), 1);
    let own = [(1, "request.path"), (1, "base"), (2, "redirect(base)")];
    says(redirect(&own, 1, Facts::default()), "path of the request");
}

#[test]
fn a_value_that_only_goes_into_the_whole_object_does_not_come_out_of_a_method() {
    let run = |call: &str, middle: &str| {
        let text = format!("form = request.args\nself.check(form)\nreturn redirect({call})\n");
        let last = format!("redirect({call})");
        let steps = [(1, "request.args"), (1, "form"), (2, "self"), (3, middle), (3, call), (3, last.as_str())];
        python(&text, &steps, "framework-output", "redirect", 1).findings.len()
    };
    assert_eq!(run("self.get_url('.index')", "self"), 0);
    assert_eq!(run("self.get_url(form)", "self"), 1);
    assert_eq!(run("self.get_url('.index')", "self.target"), 1);
    assert_eq!(run("self.target.strip('/')", "self"), 1, "a field is read");
    assert_eq!(run("self.get_target()", "self"), 1, "the method can return a field");
}

#[test]
fn a_query_object_needs_a_document_database() {
    let run = |file: &str, manifest: Option<&str>| {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("server")).unwrap();
        let call = "users.find({ id: req.query.id })";
        std::fs::write(dir.path().join(file), format!("{call}\n")).unwrap();
        if let Some(text) = manifest {
            std::fs::write(dir.path().join("package.json"), text).unwrap();
        }
        let steps = vec![step(file, 1, "req.query.id"), step(file, 1, call)];
        let ends = ends("framework-input", super::own::ANY_TAG, "find", Some((1, None)));
        let candidate = Candidate { path: FlowPath { id: None, steps }, input: Input::Remote, ends, builds_text: false, facts: None, doubt: None, checks: Vec::new() };
        let scan = apply(vec![candidate], &analyzer("atom"), dir.path().to_str(), &RuleSet::built_in(), None);
        assert_eq!(scan.findings.len() + scan.left_out.len(), 1, "{:?}", scan.left_out);
        scan.findings.len()
    };
    assert_eq!(run("server/a.js", None), 1);
    assert_eq!(run("server/a.js", Some(r#"{"dependencies": {"mongoose": "9"}}"#)), 1);
    assert_eq!(run("server/a.js", Some(r#"{"dependencies": {"knex": "3"}}"#)), 0);
    assert_eq!(run("server/a.js", Some(r#"{"workspaces": ["server", "db"]}"#)), 1);
}

#[test]
fn folders_of_examples_are_named_and_not_reported() {
    for (file, example) in [
        ("examples/auth/main.py", true),
        ("docs/examples/a.js", true),
        ("examples.py", false),
        ("src/main/java/org/acme/examples/Shop.java", false),
        ("src/example/a.py", false),
    ] {
        assert_eq!(super::is_example(file), example, "{file}");
    }
    assert!(super::is_test("test.c") && super::is_test("app/tests.py") && !super::is_test("latest.c"));
    assert!(super::runs_in_browser("app/static/js/a.js") && !super::runs_in_browser("app/static.js"));
    assert!(super::runs_in_browser("frontend/a.ts") && !super::runs_in_browser("frontend/pages/api/a.ts"));
    assert!(super::names_a_request("req.query.url") && !super::names_a_request("requests"));
    assert!(!super::runs_in_browser("public/upload.php"));
}

#[test]
fn a_condition_and_a_check_are_found_in_the_same_function() {
    let dir = tempfile::tempdir().unwrap();
    let write = |file: &str, text: &str| std::fs::write(dir.path().join(file), text).unwrap();
    write("a.js", "if (outer) {\n  function f() {\n    agent = off;\n    if (o.insecure) {\n      x = {\n        a: off,\n      };\n    }\n  }\n}\n");
    write("b.py", "if __name__ == '__main__':\n    get(url, verify=False)\n");
    let mut sources = Sources::new(dir.path().to_str());
    assert_eq!(sources.condition("a.js", 6).as_deref(), Some("(o.insecure)"));
    assert_eq!(sources.condition("a.js", 3), None, "the condition is outside of the function");
    assert_eq!(sources.condition("b.py", 2), None, "nobody chooses this");
}

#[test]
fn a_statement_with_numbered_placeholders_can_still_hold_input() {
    let run = |text: &str| {
        let line = text.lines().count() as u32;
        let last = text.lines().last().unwrap().trim();
        let steps = vec![step("a.go", 1, "net/http.(*Request)"), step("a.go", line, last)];
        let ends = ends("untrusted-input", "data", "database/sql.DB.Query", None);
        let candidate = Candidate { path: FlowPath { id: None, steps }, input: Input::Remote, ends, builds_text: true, facts: None, doubt: None, checks: Vec::new() };
        judge_file("a.go", "golem", text, vec![candidate])
    };
    let safe = run("func f(r *http.Request) {\n\tq := fmt.Sprintf(\"a = $%d\", n)\n\trows, err := db.Query(q, args...)");
    assert!(safe.findings.is_empty() && safe.left_out[0].contains("numbers"), "{:?}", safe.left_out);
    let text = "func f(r *http.Request) {\n\tq := fmt.Sprintf(\"a = $%d ORDER BY %s\", n, r.FormValue(\"by\"))\n\trows, err := db.Query(q, args...)";
    assert_eq!(run(text).findings.len(), 1);
}

#[cfg(unix)]
#[test]
fn a_source_file_that_cannot_be_read_makes_the_run_incomplete() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("a.py");
    std::fs::write(&file, "a = 1\n").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
    // Root reads it anyway.
    if std::fs::read(&file).is_ok() {
        return;
    }
    let texts = super::text::read(dir.path(), &dir.path().join("reports"));
    assert!(texts.incomplete);
    assert!(texts.notes.iter().any(|n| n.contains("could not be read") && n.contains("a.py")), "{:?}", texts.notes);
}

#[test]
fn broken_go_code_is_searched_for_checks_without_a_crash() {
    const PIECES: [&str; 11] = ["(", ")", "{", "}", "\"", "'", "`", "é", "/", "/*", "\n"];
    let text = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/scan/go/checks.go")).unwrap();
    let rounds: usize = std::env::var("CHENNAI_CHECK_ROUNDS").ok().and_then(|n| n.parse().ok()).unwrap_or(3);
    let call = regex::Regex::new(r"(\w+)\s*\(").unwrap();
    let mut seed = 0x9e37_79b9_u64;
    for round in 0..rounds {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        let from = (seed >> 33) as usize % text.len();
        let at = (from..=text.len()).find(|i| text.is_char_boundary(*i)).unwrap();
        let mut broken = text.clone();
        broken.insert_str(at, PIECES[round % PIECES.len()]);
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.go"), &broken).unwrap();
        let mut sources = Sources::new(dir.path().to_str());
        for (i, line) in broken.lines().enumerate() {
            for found in call.captures_iter(line) {
                for rule in ["open-redirect", "command-injection"] {
                    super::checks::proven(&mut sources, rule, "a.go", i as u32 + 1, &found[1]);
                }
            }
        }
    }
}

#[test]
fn a_value_of_go_is_proven_only_where_the_check_holds() {
    let run = |body: &str| {
        let text = format!("package a\n\nfunc view(w http.ResponseWriter, r *http.Request) {{\n\tx := r.FormValue(\"x\")\n{body}\n}}\n");
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.go"), &text).unwrap();
        let line = text.lines().position(|l| l.contains("USE")).unwrap() as u32 + 1;
        let mut sources = Sources::new(dir.path().to_str());
        super::checks::proven(&mut sources, "open-redirect", "a.go", line, "http.Redirect").is_some()
    };
    let go = "\thttp.Redirect(w, r, x, http.StatusFound) // USE";
    assert!(run(&format!("\tif x != \"/a\" {{\n\t\treturn\n\t}}\n{go}")) || run(&format!("\tif x == \"/a\" {{\n\t{go}\n\t}}")));
    assert!(!run(go));
    assert!(!run(&format!("\tif x == \"//evil\" {{\n\t\treturn\n\t}}\n{go}")));
}

#[test]
fn a_path_with_a_check_is_kept_as_a_lead() {
    let check = |line| super::graph::Check { what: "clean(q)".into(), file: Some("app.js".into()), line: Some(line) };
    let candidate = |checks: Vec<super::graph::Check>, facts: Option<Facts>| {
        let steps = vec![step("app.js", 1, "req.query.q"), step("app.js", 2, SQL)];
        let ends = ends("framework-input", "sql", "query", Some((1, None)));
        Candidate { path: FlowPath { id: None, steps }, input: Input::Remote, ends, builds_text: true, facts, doubt: None, checks }
    };
    let run = |candidates| apply(candidates, &analyzer("atom"), None, &RuleSet::built_in(), None);

    let reported = run(vec![candidate(vec![check(2)], None)]);
    assert_eq!((reported.findings.len(), reported.checked.len()), (1, 1));
    let lead = &reported.checked[0];
    assert_eq!((lead.file.as_str(), lead.line, lead.check_line, lead.reported), ("app.js", Some(2), Some(2), true));
    assert_eq!((lead.rule.as_str(), lead.cwe.as_str()), ("sql-injection", "CWE-89"));

    assert!(run(vec![candidate(Vec::new(), None)]).checked.is_empty());

    // One entry for a call, whatever stands on its paths.
    let check = |what: &str, line| super::graph::Check { what: what.into(), file: Some("a.py".into()), line: Some(line) };
    let merged = run(vec![candidate(vec![check("a(x)", 3)], None), candidate(vec![check("b(x)", 4), check("a(x)", 3)], None)]);
    assert_eq!(merged.checked.len(), 1, "{:?}", merged.checked);
    assert_eq!((merged.checked[0].check.as_str(), merged.checked[0].check_line), ("a(x); b(x)", Some(3)));

    // Left out by the rules for a check that may not be enough.
    let facts = Facts { guards: vec![condition("ALLOWED.test(", Some(true))], ..Facts::default() };
    let left = run(vec![candidate(Vec::new(), Some(facts))]);
    assert!(left.findings.is_empty(), "{:?}", left.left_out);
    assert_eq!(left.checked.len(), 1, "{:?}", left.left_out);
    assert!(!left.checked[0].reported && left.checked[0].check_line == Some(2), "{:?}", left.checked);
}

#[test]
fn the_checks_of_a_flow_are_read_from_its_steps_and_its_count() {
    let flow = json!({"checks": 1, "steps": [{"kind": "source", "code": "a"}, {"kind": "check", "code": "ok(a)", "file": "a.py", "line": 4}]});
    assert_eq!(checks_of(&flow), [super::graph::Check { what: "ok(a)".into(), file: Some("a.py".into()), line: Some(4) }]);
    assert_eq!(checks_of(&json!({"checks": 2, "steps": []})).len(), 1);
    let names = checks_of(&json!({"checks": 2, "steps": [{"kind": "check", "code": "a", "line": 2}, {"kind": "check", "code": "a.b"}]}));
    assert!(names.len() == 1 && names[0].line.is_none(), "a name is not a check: {names:?}");
    let condition = json!({"kind": "condition", "code": "!ok(a)", "file": "a.py", "line": 3});
    let passed = json!({"kind": "statement", "code": "log(a)", "file": "a.py", "line": 2});
    let flow = json!({"checks": 1, "steps": [{"kind": "check", "code": "a"}], "facts": {"guards": [passed, condition]}});
    assert_eq!(checks_of(&flow), [super::graph::Check { what: "!ok(a)".into(), file: Some("a.py".into()), line: Some(3) }]);
    assert_eq!(checks_of(&json!({"steps": [{"kind": "sanitizer", "code": "x"}]})).len(), 1);
    assert!(checks_of(&json!({"checks": 0, "steps": [{"kind": "sink", "code": "x"}]})).is_empty());
}
