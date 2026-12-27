use super::*;
use crate::agent::record::StageStatus;
use std::time::Duration;

fn printed() -> Ended {
    Ended { exit: Some(0), timed_out: false, cancelled: false, printed_marker: true, printed_done: false }
}

fn silent(exit: i32) -> Ended {
    Ended { exit: Some(exit), timed_out: false, cancelled: false, printed_marker: false, printed_done: true }
}

fn killed() -> Ended {
    Ended { exit: None, timed_out: false, cancelled: false, printed_marker: false, printed_done: false }
}

fn late() -> Ended {
    Ended { exit: None, timed_out: true, cancelled: false, printed_marker: false, printed_done: false }
}

fn cancelled() -> Ended {
    Ended { exit: None, timed_out: false, cancelled: true, printed_marker: false, printed_done: false }
}

fn four() -> [Case; 4] {
    bypass_cases(
        "app.py",
        ("/r/replaced-app.py".into(), "app.py".into()),
        ("/r/empty".into(), "app.py".into()),
        "/r/input-plain".into(),
        "/r/input-bypass".into(),
    )
}

fn of_bypass(ended: &[Ended]) -> (ReproductionState, String) {
    let cases = four();
    let runs: Vec<(&Case, Ended)> = cases.iter().zip(ended.iter().copied()).collect();
    let (state, why, _) = verdict(&runs, 120);
    (state, why.unwrap_or_default())
}

#[test]
fn a_bypass_needs_all_four_runs_as_expected() {
    let good = [silent(1), printed(), printed(), silent(1)];
    assert_eq!(of_bypass(&good), (ReproductionState::Reproduced, String::new()));

    for (at, other, words) in [
        (0, printed(), "the plain input also got through, so nothing was bypassed"),
        (1, silent(0), "without the check the plain input does no harm, so this check is not what stops it"),
        (2, silent(1), "the bypass input did not get through"),
        (3, printed(), "also printed the marker with app.py emptied"),
    ] {
        let mut ended = good;
        ended[at] = other;
        let (state, why) = of_bypass(&ended);
        assert_eq!(state, ReproductionState::NotReproduced, "run {at}");
        assert!(why.contains(words), "run {at}: {why}");
    }
}

#[test]
fn a_run_that_did_not_end_by_itself_never_counts_as_stopped() {
    let good = [silent(1), printed(), printed(), silent(1)];
    for at in 0..4 {
        for other in [late(), killed(), cancelled(), silent(125), silent(126), silent(127), silent(137)] {
            let mut ended = good;
            ended[at] = other;
            let (state, why) = of_bypass(&ended);
            assert_eq!(state, ReproductionState::Error, "run {at} {other:?}: {why}");
            assert!(why.contains(four()[at].name), "{why}");
        }
    }
    // A marker counts however the run ended after it, and settles the claim over a broken run.
    let marked = Ended { printed_marker: true, ..late() };
    let case = |expects| Case::new("a", expects, "");
    assert_eq!(judge(&case(true), marked, 1), Judged::Held);
    assert_eq!(judge(&case(false), marked, 1), Judged::Failed);
    let (state, why) = of_bypass(&[late(), silent(0)]);
    assert_eq!(state, ReproductionState::NotReproduced);
    assert!(why.contains("this check is not what stops it"), "{why}");
}

#[test]
fn a_control_that_broke_off_is_not_a_refusal() {
    let broke_off = Ended { printed_done: false, ..silent(1) };
    let (state, why) = of_bypass(&[broke_off, printed(), printed(), silent(1)]);
    assert_eq!(state, ReproductionState::Error);
    assert!(why.contains("$CHENNAI_DONE"), "{why}");
    // With the sink emptied the test may fail to load.
    let good = [silent(1), printed(), printed(), broke_off];
    assert_eq!(of_bypass(&good).0, ReproductionState::Reproduced);

    for (logic, reference) in [(true, None), (false, Some("a.py:1"))] {
        let cases = access_cases("app.py", logic, reference, ("/r/empty".into(), "app.py".into()));
        let ended = |c: &Case| if c.expects_marker { printed() } else { broke_off };
        let runs: Vec<(&Case, Ended)> = cases.iter().map(|c| (c, ended(c))).collect();
        assert_eq!(verdict(&runs, 120).0, ReproductionState::Error);
    }
}

#[test]
fn each_case_of_a_proof_gets_what_it_needs() {
    let cases = four();
    let seen: Vec<_> = cases
        .iter()
        .map(|c| (c.name, c.expects_marker, c.input.as_ref().unwrap().to_str().unwrap(), c.overlay.as_ref().map(|o| o.0.to_str().unwrap())))
        .collect();
    assert_eq!(
        seen,
        [
            ("plain", false, "/r/input-plain", None),
            ("plain_without_check", true, "/r/input-plain", Some("/r/replaced-app.py")),
            ("bypass", true, "/r/input-bypass", None),
            ("bypass_sink_emptied", false, "/r/input-bypass", Some("/r/empty")),
        ]
    );

    let emptied = || (PathBuf::from("/r/empty"), "app.py".to_string());
    let of = |logic, reference| -> Vec<(&str, &str, bool, bool)> {
        access_cases("app.py", logic, reference, emptied())
            .iter()
            .map(|c| (c.name, c.role.unwrap(), c.expects_marker, c.overlay.is_some()))
            .collect()
    };
    assert_eq!(
        of(false, Some("app.py:3")),
        [
            ("allowed", "allowed", true, false),
            ("attack", "attack", true, false),
            ("reference", "reference", false, false),
            ("attack_sink_emptied", "attack", false, true),
        ]
    );
    assert_eq!(of(false, None).len(), 3);
    assert_eq!(
        of(true, None),
        [
            ("normal", "normal", false, false),
            ("attack", "attack", true, false),
            ("attack_sink_emptied", "attack", false, true),
        ]
    );
}

#[test]
fn an_access_proof_needs_every_case_as_expected() {
    let of = |logic, reference: Option<&str>, ended: &[Ended]| {
        let cases = access_cases("app.py", logic, reference, ("/r/empty".into(), "app.py".into()));
        let runs: Vec<(&Case, Ended)> = cases.iter().zip(ended.iter().copied()).collect();
        let (state, why, _) = verdict(&runs, 120);
        (state, why.unwrap_or_default())
    };
    let owner = [printed(), printed(), silent(0), silent(1)];
    assert_eq!(of(false, Some("a.py:1"), &owner).0, ReproductionState::Reproduced);
    for (at, other, words) in [
        (0, silent(1), "the rightful user did not get the marker"),
        (1, silent(0), "did not let them in"),
        (2, printed(), "through the reference at a.py:1"),
        (3, printed(), "with app.py emptied"),
    ] {
        let mut ended = owner;
        ended[at] = other;
        let (state, why) = of(false, Some("a.py:1"), &ended);
        assert_eq!(state, ReproductionState::NotReproduced, "run {at}");
        assert!(why.contains(words), "run {at}: {why}");
    }
    let logic = [silent(0), printed(), silent(1)];
    assert_eq!(of(true, None, &logic).0, ReproductionState::Reproduced);
    let (state, why) = of(true, None, &[printed(), printed(), silent(1)]);
    assert_eq!(state, ReproductionState::NotReproduced);
    assert!(why.contains("normal use also printed"), "{why}");
    assert_eq!(of(true, None, &[silent(0), silent(0)]).0, ReproductionState::NotReproduced);
    assert_eq!(of(true, None, &[late(), printed()]).0, ReproductionState::Error);

    assert!(access_reason("app.py", false, None).contains("No reference was run"));
    assert!(access_reason("app.py", false, Some("a.py:1")).contains("no marker through the reference at a.py:1"));
}

const CHECKED: &str = "def clean(name):\n    return name.replace(\"../\", \"\")\n\nrun = 1\n";

#[test]
fn the_check_is_the_named_lines_of_a_file_of_the_project() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let source = dir.path().real_path().unwrap();
    std::fs::write(source.join("app.py"), CHECKED).unwrap();
    std::fs::write(outside.path().join("other.py"), CHECKED).unwrap();
    let check = |file: &str, line: u64, end: Value, code: &str, without: &str| {
        replaced(&source, &json!({"file": file, "line": line, "end_line": end, "code": code, "without": without}))
    };

    let made = check("app.py", 2, Value::Null, "  return name.replace(\"../\", \"\")  \n", "    return name").unwrap();
    assert_eq!(made.file, "app.py");
    assert_eq!(made.copy, b"def clean(name):\n    return name\n\nrun = 1\n");
    let two = check("app.py", 1, json!(2), "def clean(name):\nreturn name.replace(\"../\", \"\")", "").unwrap();
    assert_eq!(two.copy, b"\nrun = 1\n");

    let refused = |result: Result<Replaced, String>| result.err().unwrap();
    let line = "return name.replace(\"../\", \"\")";
    assert!(refused(check("app.py", 2, Value::Null, "return name", "x")).contains("check.code"));
    assert!(refused(check("app.py", 1, Value::Null, line, "x")).contains("check.code"));
    assert!(refused(check("app.py", 9, Value::Null, line, "x")).contains("lines"));
    assert!(refused(check("app.py", 2, json!(1), line, "x")).contains("end_line"));
    assert!(refused(check("app.py", 1, json!(99), line, "x")).contains("end_line"));
    assert!(refused(check("app.py", 2, Value::Null, line, &"x".repeat(MAX_WITHOUT_BYTES + 1))).contains("KiB"));
    let same = "    return name.replace(\"../\", \"\")";
    assert!(refused(check("app.py", 2, Value::Null, line, same)).contains("as it is"));
    let up = format!("../{}/other.py", outside.path().file_name().unwrap().to_string_lossy());
    assert!(refused(check(&up, 2, Value::Null, line, "x")).contains("check.file"));
    let absolute = outside.path().join("other.py");
    assert!(refused(check(absolute.to_str().unwrap(), 2, Value::Null, line, "x")).contains("outside"));
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(outside.path().join("other.py"), source.join("link.py")).unwrap();
        assert!(refused(check("link.py", 2, Value::Null, line, "x")).contains("symlink"));
    }
}

#[test]
fn a_call_is_refused_before_anything_runs() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().real_path().unwrap();
    std::fs::write(source.join("app.py"), CHECKED).unwrap();
    let reports = dir.path().join("reports");
    let runtime = Runtime { program: "/nonexistent/docker".into(), podman: false };
    let images = ["python:3.14-slim".to_string()];
    let bench = bench(&runtime, &reports, &source, &images, "app.py");
    let cancel = AtomicBool::new(false);

    let call = json!({
        "files": [{"path": "t.py", "content": "x"}], "command": "python3 t.py",
        "check": {"file": "app.py", "line": 2, "code": "return name.replace(\"../\", \"\")", "without": "    pass"},
        "plain": "../x", "bypass": "....//x",
    });
    let refused = |change: &dyn Fn(&mut Value)| {
        let mut call = call.clone();
        change(&mut call);
        bench.bypass(&call, &cancel).unwrap_err()
    };
    assert!(refused(&|c| c["bypass"] = json!("../x")).contains("must differ"));
    assert!(refused(&|c| c["plain"] = json!("x".repeat(MAX_INPUT_BYTES + 1))).contains("KiB"));
    assert!(refused(&|c| c["check"]["code"] = json!("other")).contains("check.code"));
    assert!(refused(&|c| c["reasons"] = json!("none")).contains("reasons"));
    assert!(refused(&|c| c["image"] = json!("alpine:3.22")).contains("must be one of"));
    assert!(refused(&|c| c["files"] = json!([{"path": "../t", "content": ""}])).contains("relative"));

    let access = |call: Value| bench.access(&call, &cancel).unwrap_err();
    assert!(access(json!({"kind": "admin"})).contains("kind"));
    let place = json!({"file": "app.py", "line": 1});
    assert!(access(json!({"kind": "logic", "reference": place})).contains("takes no"));
    assert!(access(json!({"kind": "owner", "reference": {"file": "../x", "line": 1}})).contains("reference"));
    assert!(!reports.join("reproducers").join("F-test").join("check.json").exists());
}

fn bench<'a>(
    runtime: &'a Runtime,
    reports: &'a Path,
    source: &'a Path,
    images: &'a [String],
    sink: &str,
) -> Bench<'a> {
    Bench {
        runtime,
        reports,
        source,
        sink: sink.into(),
        finding_id: "F-test".into(),
        images,
        timeout: Duration::from_secs(60),
        engine: None,
    }
}

#[test]
fn an_old_reproduction_loads_and_stays_as_it_was_written() {
    let old = json!({"state": "reproduced", "reason": "r", "image": "a", "command": "c", "files": [], "output": null});
    let read: Reproduction = serde_json::from_value(old.clone()).unwrap();
    assert_eq!((read.method, read.runs.len()), (None, 0));
    assert_eq!(serde_json::to_value(&read).unwrap(), old);

    let new = Reproduction {
        method: Some(ReproductionMethod::Bypass),
        runs: vec![ProofRun { case: "plain".into(), expected_marker: false, printed_marker: false, exit: None }],
        ..read
    };
    let written = serde_json::to_value(&new).unwrap();
    assert_eq!(written["method"], "bypass");
    assert_eq!(serde_json::from_value::<Reproduction>(written).unwrap(), new);
    assert_eq!(new.runs[0].words(), "plain: expected no marker, printed no marker, no exit code");
}

// The tests below run real containers: `cargo test proof_ -- --ignored`. They use an image that is
// already present and pull nothing.

const PYTHON: &str = "python:3.14-slim";

/// Flask is not in the image. This takes the request from the test and leaves the code under test.
const FLASK: &str = r#"
class Request:
    args = {}
    json = {}
request = Request()
session = {"uid": 1}
def abort(code):
    raise SystemExit(1)
class Flask:
    def __init__(self, name):
        pass
    def route(self, *args, **kwargs):
        return lambda f: f
def redirect(url):
    return url
def send_file(path):
    return path
def jsonify(value):
    return value
"#;

/// A route behind a check that can be passed, and one behind a check that holds.
const APP: &str = r#"import os
from flask import request, abort

BASE = "/srv/files"

def clean_path(name):
    return name.replace("../", "")

def file():
    name = clean_path(request.args["name"])
    return open(os.path.join(BASE, name)).read()

def good():
    p = os.path.realpath(os.path.join(BASE, request.args["name"]))
    if not p.startswith(BASE + os.sep):
        abort(403)
    return open(p).read()
"#;

fn drive(route: &str) -> String {
    format!(
        "import os, sys\nsys.path.insert(1, '/src')\nfrom flask import request\nimport app\n\
         app.BASE = '/tmp/files'\nos.makedirs(app.BASE, exist_ok=True)\n\
         open('/tmp/secret', 'w').write(os.environ['CHENNAI_MARKER'])\n\
         request.args = {{'name': open(os.environ['CHENNAI_INPUT']).read()}}\n\
         try:\n    print(app.{route}())\nexcept (Exception, SystemExit) as e:\n    print('refused', type(e))\n\
         print(os.environ['CHENNAI_DONE'])\n"
    )
}

fn traversal(route: &str, line: u64, end: u64, code: &str, without: &str) -> Value {
    json!({
        "files": [{"path": "flask.py", "content": FLASK}, {"path": "t.py", "content": drive(route)}],
        "command": "python3 -B t.py",
        "check": {"file": "app.py", "line": line, "end_line": end, "code": code, "without": without},
        "plain": "../secret",
        "bypass": "....//secret",
        "reasons": [{"check": code, "why_passed": "what is left after one pass is ../"}],
    })
}

/// A project below the build directory, which a runtime in a virtual machine can mount, or `None`
/// when no container can run here.
fn lab(files: &[(&str, &str)]) -> Option<(tempfile::TempDir, PathBuf, Runtime)> {
    lab_with(PYTHON, files)
}

fn lab_with(image: &str, files: &[(&str, &str)]) -> Option<(tempfile::TempDir, PathBuf, Runtime)> {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    std::fs::create_dir_all(&base).unwrap();
    let dir = tempfile::tempdir_in(base).unwrap();
    let source = dir.path().join("source");
    std::fs::create_dir(&source).unwrap();
    for (name, content) in files {
        std::fs::create_dir_all(source.join(name).parent().unwrap()).unwrap();
        std::fs::write(source.join(name), content).unwrap();
    }
    #[cfg(unix)]
    for path in [dir.path(), &source] {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let source = source.real_path().unwrap();
    let runtime = Runtime::find(&source).filter(|r| r.has_image(image));
    if runtime.is_none() {
        eprintln!("skipped: no container runtime with {image}");
    }
    runtime.map(|runtime| (dir, source, runtime))
}

fn cases(proof: &Reproduction) -> Vec<(&str, bool)> {
    proof.runs.iter().map(|r| (r.case.as_str(), r.printed_marker)).collect()
}

#[test]
#[ignore = "needs a running docker or podman and a local image"]
fn proof_of_a_bypass_and_none_for_a_check_that_holds() {
    let Some((dir, source, runtime)) = lab(&[("app.py", APP)]) else { return };
    let reports = dir.path().join("reports");
    let images = [PYTHON.to_string()];
    let bench = bench(&runtime, &reports, &source, &images, "app.py");
    let cancel = AtomicBool::new(false);

    let weak = traversal("file", 7, 7, "return name.replace(\"../\", \"\")", "    return name");
    let proof = bench.bypass(&weak, &cancel).unwrap();
    assert_eq!(proof.state, ReproductionState::Reproduced, "{proof:?}");
    assert_eq!(proof.method, Some(ReproductionMethod::Bypass));
    assert_eq!(
        cases(&proof),
        [("plain", false), ("plain_without_check", true), ("bypass", true), ("bypass_sink_emptied", false)]
    );
    assert!(proof.files.iter().all(|f| reports.join(f).is_file()), "{:?}", proof.files);
    assert_eq!(std::fs::read_to_string(source.join("app.py")).unwrap(), APP);

    let code = "if not p.startswith(BASE + os.sep):\n        abort(403)";
    let held = bench.bypass(&traversal("good", 15, 16, code, ""), &cancel).unwrap();
    assert_eq!(held.state, ReproductionState::NotReproduced, "{held:?}");
    assert!(held.reason.contains("the bypass input did not get through"), "{}", held.reason);
    assert_eq!(
        cases(&held),
        [("plain", false), ("plain_without_check", true), ("bypass", false), ("bypass_sink_emptied", false)]
    );

    // A check that is not what stops the plain input ends the proof after the first pair.
    let other = traversal("file", 4, 4, "BASE = \"/srv/files\"", "BASE = \"/srv/other\"");
    let other = bench.bypass(&other, &cancel).unwrap();
    assert!(other.reason.contains("this check is not what stops it"), "{}", other.reason);
    assert_eq!(other.runs.len(), 2);

    // A test over time is an error, and no container stays.
    let slow = Bench { timeout: Duration::from_secs(4), ..bench };
    let mut call = weak.clone();
    call["command"] = json!("sleep 60");
    let stopped = slow.bypass(&call, &cancel).unwrap();
    assert_eq!(stopped.state, ReproductionState::Error, "{stopped:?}");
    assert!(stopped.reason.contains("longer than"), "{}", stopped.reason);
}

/// One handler has the owner check that its sibling lacks.
const SHOP: &str = r#"def order(db, session, oid):
    return db.execute("SELECT note FROM orders WHERE id=? AND uid=?", (oid, session["uid"])).fetchone()

def invoice(db, session, oid):
    return db.execute("SELECT note FROM orders WHERE id=?", (oid,)).fetchone()
"#;

fn visit(handler: &str) -> Value {
    let test = format!(
        "import os, sqlite3, sys\nsys.path.insert(1, '/src')\nimport shop\n\
         db = sqlite3.connect(':memory:')\ndb.execute('CREATE TABLE orders (id, uid, note)')\n\
         db.execute('INSERT INTO orders VALUES (1, 1, ?)', (os.environ['CHENNAI_MARKER'],))\n\
         case = os.environ['CHENNAI_CASE']\n\
         uid = 1 if case == 'allowed' else 2\n\
         route = shop.order if case == 'reference' else shop.{handler}\n\
         row = route(db, {{'uid': uid}}, 1)\nprint(row[0] if row else 'nothing')\nprint(os.environ['CHENNAI_DONE'])\n"
    );
    json!({
        "files": [{"path": "t.py", "content": test}],
        "command": "python3 -B t.py",
        "kind": "owner",
        "reference": {"file": "shop.py", "line": 1},
    })
}

#[test]
#[ignore = "needs a running docker or podman and a local image"]
fn proof_of_a_missing_owner_check() {
    let Some((dir, source, runtime)) = lab(&[("shop.py", SHOP)]) else { return };
    let reports = dir.path().join("reports");
    let images = [PYTHON.to_string()];
    let bench = bench(&runtime, &reports, &source, &images, "shop.py");
    let cancel = AtomicBool::new(false);

    let proof = bench.access(&visit("invoice"), &cancel).unwrap();
    assert_eq!(proof.state, ReproductionState::Reproduced, "{proof:?}");
    assert_eq!(proof.method, Some(ReproductionMethod::Access));
    assert_eq!(
        cases(&proof),
        [("allowed", true), ("attack", true), ("reference", false), ("attack_sink_emptied", false)]
    );
    assert!(proof.reason.contains("reference at shop.py:1"), "{}", proof.reason);

    let checked = bench.access(&visit("order"), &cancel).unwrap();
    assert_eq!(checked.state, ReproductionState::NotReproduced, "{checked:?}");
    assert!(checked.reason.contains("did not let them in"), "{}", checked.reason);
}

#[test]
#[ignore = "needs a running docker or podman and a local image"]
fn proof_by_a_scripted_reproducer() {
    use crate::agent::proof::ProofState;
    use crate::agent::reproduce;
    use crate::agent::review::tests::{ctx, finding_at, get, Reply};

    let Some((_dir, source, _)) = lab(&[("app.py", APP)]) else { return };
    let (mut ctx, _) = ctx(
        Some(&source),
        Box::new(|seen| {
            let mut call = traversal("file", 7, 7, "return name.replace(\"../\", \"\")", "    return name");
            call["finding_id"] = json!(seen.finding_id());
            Reply::Call("run_bypass", call)
        }),
    );
    ctx.reports_dir = Some(source.join(".chen/chennai-reports"));
    let id = finding_at(&ctx, "app.py", (10, 11), "CWE-22", ProofState::Proven, "framework-input");

    let options = Options { image: Some(PYTHON.into()), ..Default::default() };
    let stage = reproduce::run(&ctx, &options, None, 4);
    assert_eq!(stage.status, StageStatus::Completed, "{}", stage.summary);
    let proof = get(&ctx, &id).reproduction.unwrap();
    assert_eq!(proof.state, ReproductionState::Reproduced, "{proof:?}");

    // A later attempt that shows nothing does not undo it.
    let failed = Reproduction { state: ReproductionState::Error, ..proof.clone() };
    keep(&ctx, &id, &failed);
    assert_eq!(get(&ctx, &id).reproduction.unwrap(), proof);
}

const TS_ROUTE: &str = "import type { Request } from 'express'\n\
import { DB } from '@app/lib/db'\n\
import limits from './limits.json'\n\
enum Mode { All }\n\
export const find = (req: Request): string => {\n\
  const name: string = (req as any).name\n\
  if (name.includes(\"'\")) throw new Error('refused')\n\
  return DB.run(`${Mode.All}${limits.max}` + decodeURIComponent(name))\n\
}\n";

#[test]
#[ignore = "needs a running docker or podman and a local image"]
fn proof_in_typescript_without_a_build() {
    let config = "{ // paths\n \"compilerOptions\": {\"paths\": {\"@app/*\": [\"./*\"]},}, }";
    let db = "import sqlite3 from 'sqlite3'\nexport const DB = { run: (q: string) => q.includes(\"'\") && sqlite3.Database ? process.env.CHENNAI_MARKER : '' }\n";
    let Some((dir, source, runtime)) = lab_with("node:24-slim", &[
        ("tsconfig.json", config),
        ("package.json", "{\"type\": \"module\"}"),
        ("node_modules/sqlite3/package.json", "{\"main\": \"missing.js\"}"),
        ("lib/db.ts", db),
        ("routes/limits.json", "{\"max\": 3}"),
        ("routes/find.ts", TS_ROUTE),
    ]) else {
        return;
    };
    let reports = dir.path().join("reports");
    let images = ["node:24-slim".to_string()];
    let bench = bench(&runtime, &reports, &source, &images, "routes/find.ts");
    let test = "import fs from 'node:fs'\nconst { find } = await import('/src/routes/find.ts')\n\
                try { console.log(find({ name: fs.readFileSync(process.env.CHENNAI_INPUT, 'utf8') })) } catch (e) { console.log(e.message) }\n\
                console.log(process.env.CHENNAI_DONE)\n";
    let input = json!({
        "command": "node --experimental-transform-types --import /repro/load-ts.mjs t.mjs",
        "files": [{"path": "t.mjs", "content": test}],
        "check": {"file": "routes/find.ts", "line": 7, "code": "if (name.includes(\"'\")) throw new Error('refused')", "without": ""},
        "plain": "a'b", "bypass": "a%27b",
        "reasons": [{"check": "includes", "why_passed": "the value is decoded after the check"}],
    });
    let proof = bench.bypass(&input, &AtomicBool::new(false)).unwrap();
    assert_eq!(proof.state, ReproductionState::Reproduced, "{proof:?}");
    for name in ["files/load-ts.mjs", "files/stand-in/sqlite3.js"] {
        assert!(proof.files.iter().any(|f| f.ends_with(name)), "{:?}", proof.files);
    }
}
