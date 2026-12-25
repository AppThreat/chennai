use crate::shared::programs::RealPath;
use super::facts::{Call, CALL_RULES, calls_that_match};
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
    Candidate { path: FlowPath { id: None, steps }, input: rules::input(&ends.source), ends, builds_text: true }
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
    apply(candidates, &analyzer(name), dir.path().to_str(), &RuleSet::built_in(), None)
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
            let candidate = path(ends("http", sink.category, call, at), &["input", "value", weak]);
            let found = judge_text(sink.analyzer, &text, vec![candidate]);
            assert!(found.findings.is_empty(), "{} {check}", rule.id);
            assert!(found.left_out[0].contains("app.js:2"), "{:?}", found.left_out);
        }
    }
}

const SQL: &str = "db.query('SELECT ' + value)";

fn sql(codes: &[&str], text: &str) -> Scan {
    judge_text("atom", text, vec![path(ends("framework-input", "sql", "query", Some((1, None))), codes)])
}

#[test]
fn a_check_counts_only_for_the_value_and_by_its_whole_name() {
    let run = |line: &str| sql(&["input", "value", SQL], &format!("value = input\n{line}\n{SQL}\n")).findings.len();
    assert_eq!(run("log(value)"), 1);
    assert_eq!(run("if (!ALLOWED.test(value)) return"), 0);
    // Another value is checked.
    assert_eq!(run("if (!ALLOWED.test(other)) return"), 1);
    assert_eq!(run("if (!ALLOWED.test(values)) return"), 1);
}

#[test]
fn a_value_that_is_made_a_number_is_left_out() {
    let run = |code: &str| sql(&["input", code, SQL], &format!("x\ny\n{SQL}\n")).findings.len();
    assert_eq!(run("n = int(n) if n.isdigit() else n"), 1);
    assert_eq!(run("n = parseInt(n) || n"), 1);
    assert_eq!(run("int(input)"), 0);
    assert_eq!(run("value = parseInt(input, 10)"), 0);
    assert_eq!(run("value = int(tmp = request.args\ntmp.get('id'))"), 0);
    // These only have the name in them.
    assert_eq!(run("print(input)"), 1);
    assert_eq!(run("value = join(int(a), input)"), 1);
}

#[test]
fn paths_to_one_call_are_one_finding_with_the_shortest_as_proof() {
    let at = |source: &str, codes: &[(u32, &str)]| {
        let steps = codes.iter().map(|(line, code)| step("app.js", *line, code)).collect();
        let ends = ends(source, "sql", "query", Some((1, None)));
        Candidate { path: FlowPath { id: None, steps }, input: rules::input(source), ends, builds_text: true }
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
            Candidate { path: FlowPath { id: None, steps }, input: Input::Local, ends, builds_text: false };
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
            Candidate { path: FlowPath { id: None, steps }, input: Input::Remote, ends, builds_text: false };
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
    let run = |code: &str| {
        let ends = ends("framework-input", "ssrf", "get", Some((1, None)));
        judge_text("atom", &format!("x\nurl = y\n{code}\n"), vec![path(ends, &["input", "url", code])]).findings.len()
    };
    assert_eq!(run("requests.get(url, headers={'Referer': '/app/' + p})"), 1);
    assert_eq!(run("requests.get('https://a.example/' + url, timeout=3)"), 0);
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
fn a_check_inside_the_same_expression_counts() {
    let run = |step: &str| {
        let code = &format!("open({step})");
        let ends = ends("framework-input", "file-io", "open", Some((1, None)));
        judge_text("atom", &format!("{code}\n"), vec![path(ends, &["input", step, code])]).findings.len()
    };
    assert_eq!(run("secure_filename(request.args['f'])"), 0);
    assert_eq!(run("join(D, request.args['f'])"), 1);
}

fn broken(text: &str, name: &str) -> Vec<String> {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.py"), text).unwrap();
    let root = dir.path().to_str();
    let call = Call { name: name.into(), code: text.into(), file: "a.py".into(), line: 1 };
    let rules: Vec<_> = CALL_RULES.iter().collect();
    let found = calls_that_match(&[call], &rules, root, &mut source::Sources::new(root));
    found.0.into_iter().map(|f| f.rule).collect()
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
    assert_eq!(broken("h = hashlib.md5(password)  # TODO: bcrypt", "md5"), ["weak-password-hash"]);
    assert!(broken("h = hashlib.md5(body)  # not a password", "md5").is_empty());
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
fn a_call_that_is_weak_by_its_code_is_found() {
    for (rule, name, weak, strong) in [
        ("weak-password-hash", "md5", "h = hashlib.md5(password.encode())", "h = hashlib.md5(body)"),
        ("weak-password-hash", "update", "createHash('sha1').update(user.password)", "createHmac('sha1', k).update(b)"),
        ("weak-password-hash", "sha256", "k = sha256(passphrase)", "bcrypt.hashpw(sha256(password).digest(), salt)"),
        ("weak-cipher", "getInstance", "Cipher.getInstance(\"DES/CBC/PKCS5Padding\")", "Cipher.getInstance(\"AES/GCM/NoPadding\")"),
        ("weak-cipher", "getInstance", "Cipher.getInstance(\"AES\")", "Cipher.getInstance(\"RSA/ECB/OAEPPadding\")"),
        ("weak-cipher", "createCipheriv", "createCipheriv('aes-128-ecb', k, null)", "createCipheriv('aes-256-gcm', k, iv)"),
        ("weak-cipher", "new", "AES.new(key, AES.MODE_ECB)", "AES.new(key, AES.MODE_GCM)"),
        ("weak-cipher", "openssl_encrypt", "openssl_encrypt($d, 'des-cbc', $k)", "openssl_encrypt($d, 'aes-256-gcm', $k)"),
        ("certificate-check-off", "get", "requests.get(url, verify=False)", "requests.get(url, verify=ca)"),
        ("certificate-check-off", "request", "request({url, rejectUnauthorized: false})", "request({url})"),
        ("certificate-check-off", "curl_setopt", "curl_setopt($c, CURLOPT_SSL_VERIFYPEER, false)", "curl_setopt($c, CURLOPT_SSL_VERIFYPEER, true)"),
        ("token-not-verified", "decode", "jwt.decode(t, options={'verify_signature': False})", "jwt.decode(t, key, algorithms=['ES256'])"),
        ("predictable-secret", "random", "const token = Math.random().toString(36)", "const jitter = Math.random() * 10"),
        ("predictable-secret", "choice", "reset_token = random.choice(letters)", "token = secrets.choice(letters)"),
        ("predictable-secret", "randint", "session_id: str = random.randint(1, 9)", "num_tokens = random.randint(1, 9)"),
        ("debug-server", "run", "app.run(host='0.0.0.0', debug=True)", "app.run(debug=settings.DEBUG)"),
    ] {
        assert_eq!(broken(weak, name), [rule], "{weak}");
        assert!(broken(strong, name).is_empty(), "{strong}");
        assert!(broken(weak, "other").is_empty());
    }
    let ids: BTreeSet<&str> = RULES.iter().map(|r| r.id).chain(CALL_RULES.iter().map(|r| r.id)).collect();
    assert_eq!(ids.len(), RULES.len() + CALL_RULES.len());
    for rule in CALL_RULES {
        assert!(rule.code.iter().chain(rule.unless).all(|p| regex::Regex::new(p).is_ok()), "{}", rule.id);
    }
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
        apply(vec![path(ends, &["input", inner, code])], &analyzer("atom"), root, &set, None)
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
    if outcome.document["coverage"]["not_assessed"].to_string().contains("4.0.12 is the first that does") {
        expected.retain(|(rule, ..)| !["old-tls-version", "weak-tls-cipher"].contains(&rule.as_str()));
    }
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
    let steps: Vec<_> = steps.iter().map(|(line, code)| step("a.py", *line, code)).collect();
    let ends = ends("framework-input", sink, call, Some((argument, None)));
    let path = FlowPath { id: None, steps };
    judge_file("a.py", "atom", text, vec![Candidate { path, input: Input::Remote, ends, builds_text: false }])
}

#[test]
fn an_address_of_the_program_itself_is_no_open_redirect() {
    let redirect = |lines: &str, steps: &[(u32, &str)], at| python(lines, steps, "framework-output", "redirect", at);
    let says = |scan: Scan, why: &str| {
        assert!(scan.findings.is_empty(), "{why}");
        assert!(scan.left_out[0].contains(why), "{:?}", scan.left_out);
    };
    let text = "code = request.args\nreturn redirect(code)\n";
    assert_eq!(redirect(text, &[(1, "request.args"), (1, "code"), (2, "redirect(code)")], 1).findings.len(), 1);

    let text = "code = request.args\nreturn redirect('shop-item', code)\n";
    says(redirect(text, &[(1, "request.args"), (1, "code"), (2, "redirect('shop-item', code)")], 2), "another argument");

    let text = "code = request.args\nurl = reverse('item', args=[code])\nreturn redirect(url)\n";
    let steps = [(1, "request.args"), (1, "code"), (2, "reverse('item', args=[code])"), (2, "url"), (3, "redirect(url)")];
    says(redirect(text, &steps, 1), "name of a route");

    let text = "q = request.args\nurl = reverse('items')\nurl += q\nreturn redirect(url)\n";
    says(redirect(text, &[(1, "request.args"), (1, "q"), (3, "url"), (4, "redirect(url)")], 1), "name of a route");

    // `//host/` stays when a slash is cut off, and that is done before any route is matched.
    let text = "return redirect(request.path[:-1])\n";
    assert_eq!(redirect(text, &[(1, "request.path"), (1, "redirect(request.path[:-1])")], 1).findings.len(), 1);
    let text = "base = request.path\nreturn redirect(base)\n";
    says(redirect(text, &[(1, "request.path"), (1, "base"), (2, "redirect(base)")], 1), "path of the request");

    let text = "q = request.args\nurl = reverse('items')\nurl += '?a'\nurl = q\nreturn redirect(url)\n";
    let steps = [(1, "request.args"), (1, "q"), (4, "url"), (5, "redirect(url)")];
    assert_eq!(redirect(text, &steps, 1).findings.len(), 1, "the name gets another value later");

    let text = "q = request.args\nurl = base + '?' + q\nreturn redirect(url)\n";
    says(redirect(text, &[(1, "request.args"), (1, "q"), (2, "base + '?' + q"), (3, "redirect(url)")], 1), "fixed text");
    let text = "base = request.args\nurl = base + '?' + q\nreturn redirect(url)\n";
    let steps = [(1, "request.args"), (1, "base"), (2, "base + '?' + q"), (3, "redirect(url)")];
    assert_eq!(redirect(text, &steps, 1).findings.len(), 1, "the value comes before the query");

    // A list has a method with the name of the function of Django.
    let text = "names = request.args\nnames.reverse()\nreturn redirect(names)\n";
    let steps = [(1, "request.args"), (1, "names"), (2, "names.reverse()"), (3, "redirect(names)")];
    assert_eq!(redirect(text, &steps, 1).findings.len(), 1);

    let text = "url = request.args\nif _allow_redirect(url):\n    return redirect(url)\n";
    says(redirect(text, &[(1, "request.args"), (1, "url"), (3, "redirect(url)")], 1), "_allow_redirect");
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
        let candidate = Candidate { path: FlowPath { id: None, steps }, input: Input::Remote, ends, builds_text: false };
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
fn a_check_for_null_counts_where_it_keeps_null_from_the_use() {
    let dir = tempfile::tempdir().unwrap();
    let check = |body: &str| {
        let text = format!("int before(char *p) {{\n    if (p == NULL) return 1;\n    return 0;\n}}\n{body}\n");
        std::fs::write(dir.path().join("a.c"), &text).unwrap();
        let line = text.lines().position(|l| l.contains("USE")).unwrap() as u32 + 1;
        Sources::new(dir.path().to_str()).is_checked("a.c", Some(line), "p: may be NULL")
    };
    for checked in [
        "int f(T *p) {\n    if (p == NULL) return 1;\n    USE(p->a);\n}",
        "int f(T *p) {\n    if (!p) {\n        log();\n        goto out;\n    }\n    USE(p->a);\n}",
        "int f(T *p) {\n    if (p) {\n        USE(p->a);\n    }\n}",
        "int f(T *p) {\n    while ((p = next(p)) != NULL) {\n        USE(p->a);\n    }\n}",
        "int f(T *p) {\n    assert(p != NULL);\n    USE(p->a);\n}",
        "int f(T *p) {\n    return p && USE(p->a);\n}",
        "int f(T *p, T *q) {\n    q = grow();\n    if (!q) return 1;\n    p = q;\n    USE(p->a);\n}",
    ] {
        assert!(check(checked), "{checked}");
    }
    for unchecked in [
        "int f(T *p) {\n    USE(p->a);\n}",
        "int f(T *p) {\n    if (!p->ready) return 1;\n    USE(p->a);\n}",
        "int f(T *p) {\n    if (s->p == NULL) return 1;\n    USE(p->a);\n}",
        "int f(T *p) {\n    if (p) {\n        p->a = 1;\n    }\n    USE(p->b);\n}",
        "int f(T *p) {\n    if (!p)\n        log();\n    USE(p->b);\n}",
        "int f(T *p) {\n    if (!p) return 1;\n    p = next(p);\n    USE(p->b);\n}",
        "int f(T *p) {\n    if (p == NULL)\n        p = malloc(9);\n    USE(p->a);\n}",
        "int f(T *p) {\n    free(p);\n    USE(p->b);\n}",
        "class A {\n    int f(T *p) {\n        if (!p) return 1;\n    }\n    int g(T *p) {\n        USE(p->b);\n    }\n};",
        "} while (USE(p->b));",
    ] {
        assert!(!check(unchecked), "{unchecked}");
    }
    assert!(!Sources::new(dir.path().to_str()).is_checked("missing.c", Some(3), "p: may be NULL"));
}

#[test]
fn a_statement_with_numbered_placeholders_can_still_hold_input() {
    let run = |text: &str| {
        let line = text.lines().count() as u32;
        let last = text.lines().last().unwrap().trim();
        let steps = vec![step("a.go", 1, "net/http.(*Request)"), step("a.go", line, last)];
        let ends = ends("untrusted-input", "data", "database/sql.DB.Query", None);
        let candidate = Candidate { path: FlowPath { id: None, steps }, input: Input::Remote, ends, builds_text: true };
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

/// Whether the values of the first call named `call` on the line with `USE` are proven for `rule`.
fn all_proven(rule: &str, file: &str, text: &str, call: &str) -> bool {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(file), text).unwrap();
    let line = text.lines().position(|l| l.contains("USE")).unwrap() as u32 + 1;
    let mut sources = Sources::new(dir.path().to_str());
    super::checks::proven(&mut sources, rule, file, line, call, None).is_some()
}

#[test]
fn a_value_that_a_condition_checks_is_proven_only_where_the_check_holds() {
    let python = |body: &str| {
        let text = format!("PAGES = {{'a': '/a'}}\n\ndef view(request):\n    x = request.args['x']\n    y = request.args['y']\n{body}\n");
        all_proven("open-redirect", "a.py", &text, "redirect")
    };
    for proven in [
        "    if x not in ('/a', '/b'):\n        abort(400)\n    redirect(x)  # USE",
        "    if x in PAGES:\n        redirect(x)  # USE",
        "    if x == '/a' and y:\n        redirect(x)  # USE",
        "    x = PAGES.get(x, '/a')\n    redirect(x)  # USE",
        "    x = PAGES[x]\n    redirect(x)  # USE",
        "    if y:\n        x = '/a'\n    elif x:\n        x = '/b'\n    else:\n        x = '/c'\n    redirect(x)  # USE",
        "    x = int(x)\n    redirect('/n/' + str(uuid4()))  # USE",
        "    x = url_for('home')\n    x += '?next=' + y\n    redirect(x)  # USE",
    ] {
        assert!(python(proven), "{proven}");
    }
    for open in [
        // Another value is checked.
        "    if y not in PAGES:\n        abort(400)\n    redirect(x)  # USE",
        // The check comes too late.
        "    redirect(x)  # USE\n    if x not in PAGES:\n        abort(400)",
        // It only logs.
        "    if x not in PAGES:\n        log(x)\n    redirect(x)  # USE",
        // A list of what is forbidden.
        "    if x in ('//evil', '/b'):\n        abort(400)\n    redirect(x)  # USE",
        "    if x not in BLOCKED:\n        redirect(x)  # USE",
        // Either side of `or` lets the value through.
        "    if x in PAGES or y:\n        redirect(x)  # USE",
        // The value changes after the check.
        "    if x in PAGES:\n        x = y\n        redirect(x)  # USE",
        // Only one branch gives a fixed value.
        "    if y:\n        x = '/a'\n    redirect(x)  # USE",
        "    for n in y:\n        redirect(x)  # USE\n        x = n",
        "    x = PAGES.get(x, x)\n    redirect(x)  # USE",
        "    x = '/' + y\n    redirect(x)  # USE",
        "    if y:\n        pass\n    else:\n        x = '/a'\n    redirect(x)  # USE",
        "    if y:\n        x = '/a'\n    elif x:\n        pass\n    else:\n        x = '/c'\n    redirect(x)  # USE",
        "    parts = ['/a']\n    parts.append(y)\n    redirect(parts[0])  # USE",
    ] {
        assert!(!python(open), "{open}");
    }
}

#[test]
fn a_value_from_a_function_or_a_caller_is_proven_only_when_all_of_them_are() {
    let run = |functions: &str| {
        let text = format!("from flask import redirect, request, url_for\n\n{functions}\n");
        all_proven("open-redirect", "a.py", &text, "redirect")
    };
    let safe = "def safe(t):\n    return urlparse(t).netloc == urlparse(request.host_url).netloc\n\n";
    let target = "def target():\n    t = request.args['t']\n    if t and safe(t):\n        return t\n    return url_for('home')\n\n";
    let view = "def view():\n    redirect(target())  # USE\n";
    assert!(run(&format!("{safe}{target}{view}")));
    // Read by its body and not by its name.
    let logs = "def safe(t):\n    log(urlparse(t).netloc)\n    return True\n\n";
    let denies = "def safe(t):\n    return urlparse(t).netloc != 'evil.example'\n\n";
    let itself = "def safe(t):\n    other = urlparse(t)\n    return other.netloc == urlparse(t).netloc\n\n";
    for check in [logs, denies, itself] {
        assert!(!run(&format!("{check}{target}{view}")), "{check}");
    }
    let unchecked = target.replace("return url_for('home')", "return t");
    assert!(!run(&format!("{safe}{unchecked}{view}")));
    // Two functions of one name: which is meant is not known.
    let twice = "class A:\n    def target(self):\n        return '/a'\n\n";
    assert!(run(&format!("{safe}{target}{twice}{view}")), "a method is not what a plain call means");
    assert!(!run(&format!("{safe}{target}{target}{view}")));

    let ensure = "def ensure(v):\n    if v not in ('/a', '/b'):\n        raise ValueError(v)\n\n";
    let checked = "def view():\n    t = request.args['t']\n    ensure(t)\n    redirect(t)  # USE\n";
    assert!(run(&format!("{ensure}{checked}")));
    for weak in [ensure.replace("raise ValueError(v)", "log(v)"), ensure.replace("raise ValueError(v)", "return")] {
        assert!(!run(&format!("{weak}{checked}")), "{weak}");
    }
    assert!(!run(&format!("{ensure}{}", checked.replace("ensure(t)", "ensure(other)"))));

    let forward = "def forward(to):\n    redirect(to)  # USE\n\n";
    let one = "def one():\n    forward(url_for('home'))\n\n";
    let two = "def two():\n    forward(request.args['t'])\n";
    assert!(run(&format!("{forward}{one}")));
    assert!(!run(&format!("{forward}{one}{two}")));
    assert!(!run(forward), "no caller is visible");
    assert!(!run(&format!("{forward}{one}register(forward)\n")), "anything may call it");
    assert!(!run(&format!("@app.route('/f')\n{forward}{one}")));
}

#[test]
fn a_number_of_each_part_is_a_check_and_a_pattern_only_of_all_of_the_value() {
    let php = |body: &str| all_proven("command-injection", "a.php", &format!("<?php\nfunction f() {{\n    $a = $_GET['a'];\n{body}\n}}\n"), "system");
    assert!(php("    if (is_numeric($a)) {\n        system('ping ' . $a); // USE\n    }"));
    assert!(php("    if (!preg_match('/^[a-z0-9]+$/', $a)) {\n        return;\n    }\n    system(\"ping $a\"); // USE"));
    assert!(!php("    if (is_numeric($a[0])) {\n        system('ping ' . $a); // USE\n    }"));
    assert!(!php("    if (!preg_match('/^[a-z0-9]+/', $a)) {\n        return;\n    }\n    system('ping ' . $a); // USE"));
    assert!(!php("    if (in_array($a, ['1', '2'])) {\n        system('ping ' . $a); // USE\n    }"));
    assert!(!php("    if (!is_numeric($a)) {\n        error_log($a);\n    }\n    system('ping ' . $a); // USE"));
    assert!(!php("    system('ping'); // USE"), "constants only: the value is elsewhere");
}

#[test]
fn a_check_of_c_counts_when_it_covers_the_use() {
    let bounded = |rule: &str, title: &str, body: &str| {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.c"), format!("void f(const char *s, size_t len, size_t n)\n{{\n{body}\n}}\n")).unwrap();
        let line = body.lines().position(|l| l.contains("USE")).unwrap() as u32 + 3;
        let mut sources = Sources::new(dir.path().to_str());
        super::checks::bounded(&mut sources, "a.c", Some(line), rule, title).is_some()
    };
    let copy = |body: &str| bounded("MS-BOUND-002", "len: copy", body);
    assert!(copy("    char *d = x_malloc(len + 1);\n    memcpy(d, s, len); /* USE */"));
    assert!(!copy("    char *d = x_malloc(n + 1);\n    memcpy(d, s, len); /* USE */"));
    assert!(!copy("    char *d = x_malloc(len + 1);\n    len = len + n;\n    memcpy(d, s, len); /* USE */"));
    assert!(!copy("    char *d = x_malloc(len + 1);\n    d = other;\n    memcpy(d, s, len); /* USE */"));
    assert!(!copy("    char *d = small;\n    if (n) {\n        d = x_malloc(len + 1);\n    }\n    memcpy(d, s, len); /* USE */"));
    assert!(!copy("    char *d = x_malloc(len + 1);\n    memcpy(d + n, s, len); /* USE */"));
    let sum = |body: &str| bounded("MS-INT-001", "len + n: sum", body);
    assert!(sum("    if (len + n <= len)\n        return;\n    p = malloc(len + n); /* USE */"));
    assert!(!sum("    if (len + n <= len)\n        log();\n    p = malloc(len + n); /* USE */"));
    assert!(!sum("    p = malloc(len + n); /* USE */\n    if (len + n <= len)\n        return;"));
    assert!(!sum("    if (len + 1 <= len)\n        return;\n    p = malloc(len + n); /* USE */"));
    let cast = |body: &str| bounded("MS-INT-002", "(int)len: cast", body);
    assert!(cast("    if (len > INT_MAX) return;\n    g((int)len); /* USE */"));
    assert!(!cast("    if (n > INT_MAX) return;\n    g((int)len); /* USE */"));
    assert!(!cast("    if (len > UINT_MAX) return;\n    g((int)len); /* USE */"));
}

#[test]
fn what_only_looks_checked_is_not_proven() {
    let mut failed = false;
    let script = |body: &str| {
        let text = format!("const PAGES = {{'a': '/a'}};\n\nfunction view(req, res) {{\n  let x = req.query.x;\n{body}\n}}\n");
        all_proven("open-redirect", "a.js", &text, "redirect")
    };
    assert!(script("  if (x === '/a') {\n    res.redirect(x); // USE\n  }"));
    assert!(script("  if (x === '/a')\n    res.redirect(x); // USE"));
    assert!(script("  x = PAGES[x];\n  res.redirect(x); // USE"));
    for open in [
        // The indentation does not say what the brackets say.
        "  if (req.query.y) {\n  x = '/a';\n  }\n  res.redirect(x); // USE",
        "  if (req.query.y)\n  x = '/a';\n  res.redirect(x); // USE",
        "  if (x === '/a')\n    log(x);\n    res.redirect(x); // USE",
        "  if (x === '/a') {\n    log(x);\n  }\n    res.redirect(x); // USE",
        // The table changes.
        "  PAGES.b = req.query.y;\n  x = PAGES[x];\n  res.redirect(x); // USE",
        "  Object.assign(PAGES, req.query);\n  x = PAGES[x];\n  res.redirect(x); // USE",
        // A quote in a pattern starts no text.
        "  x = '/a';\n  log(x.replace(/`/g, ''));\n  x = req.query.y;\n  log(x.replace(/`/g, ''));\n  res.redirect(x); // USE",
        "  x = '/a'; log(/[/'\"]/);\n  if (/'/.test(req.query.z)) x = req.query.y;\n  res.redirect(x); // USE",
    ] {
        if script(open) { eprintln!("HOLE {open}"); failed = true; }
    }
    let php = |body: &str| all_proven("command-injection", "a.php", &format!("<?php\nfunction f() {{\n    $a = '1';\n{body}\n}}\n"), "system");
    assert!(php("    system('ping ' . $a); // USE"));
    for open in [
        "    ?><p>Don't</p><?php $a = $_GET['a'];\n    system('ping ' . $a); // USE",
        "    ?><a href=\"#\">x</a> # <?php $a = $_GET['a'];\n    system('ping ' . $a); // USE",
        "    $t = <<<END\n/*\nEND;\n    $a = $_GET['a'];\n    $t = '*/';\n    system('ping ' . $a); // USE",
    ] {
        if php(open) { eprintln!("HOLE {open}"); failed = true; }
    }
    assert!(!failed);
    let long = format!("  x = '/a'; log('{}'); x = req.query.y;\n  res.redirect(x); // USE", "a".repeat(2000));
    assert!(!script(&long), "the end of a long line is not read");
    let c = "void f(const char *s, size_t len, size_t n)\n{\n    char *d = small;\n    if (n) {\n    d = x_malloc(len + 1);\n    }\n    memcpy(d, s, len);\n}\n";
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.c"), c).unwrap();
    let mut sources = Sources::new(dir.path().to_str());
    assert!(super::checks::bounded(&mut sources, "a.c", Some(7), "MS-BOUND-002", "len: copy").is_none());
}

#[test]
fn a_proof_of_an_argument_says_nothing_about_what_the_call_is_made_on() {
    let dir = tempfile::tempdir().unwrap();
    let text = "class A {\n    void f(String x) {\n        String y = \"/a\";\n        x.redirect(y); // USE\n    }\n}\n";
    std::fs::write(dir.path().join("A.java"), text).unwrap();
    let mut sources = Sources::new(dir.path().to_str());
    let mut of = |argument| super::checks::proven(&mut sources, "open-redirect", "A.java", 4, "redirect", argument).is_some();
    assert!(of(Some(1)));
    assert!(!of(Some(0)));
}

#[test]
fn broken_code_is_searched_for_checks_without_a_crash() {
    const PIECES: [&str; 14] = ["(", ")", "{", "}", "\"", "'", "`", "é", "/", "/*", "<<<é", "?>", "\\é", "\n"];
    let samples = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/scan");
    let rounds: usize = std::env::var("CHENNAI_CHECK_ROUNDS").ok().and_then(|n| n.parse().ok()).unwrap_or(3);
    std::thread::scope(|scope| {
        for (file, name) in [
            ("python/app/checks.py", "a.py"), ("node/src/checks.js", "a.js"), ("php/checks.php", "a.php"),
            ("go/checks.go", "a.go"), ("java/src/main/java/shop/ReportStore.java", "a.java"), ("c/checks.c", "a.c"),
        ] {
            let text = std::fs::read_to_string(samples.join(file)).unwrap();
            scope.spawn(move || {
                let call = regex::Regex::new(r"(\w+)\s*\(").unwrap();
                let mut seed = 0x9e37_79b9_u64;
                for round in 0..rounds {
                    seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                    let from = (seed >> 33) as usize % text.len();
                    let at = (from..=text.len()).find(|i| text.is_char_boundary(*i)).unwrap();
                    let mut broken = text.clone();
                    broken.insert_str(at, PIECES[round % PIECES.len()]);
                    let dir = tempfile::tempdir().unwrap();
                    std::fs::write(dir.path().join(name), &broken).unwrap();
                    let mut sources = Sources::new(dir.path().to_str());
                    for (i, line) in broken.lines().enumerate() {
                        let line_number = i as u32 + 1;
                        for found in call.captures_iter(line) {
                            for rule in ["open-redirect", "command-injection"] {
                                super::checks::proven(&mut sources, rule, name, line_number, &found[1], None);
                            }
                        }
                        super::checks::bounded(&mut sources, name, Some(line_number), "MS-BOUND-002", "len: copy");
                    }
                }
            });
        }
    });
}
