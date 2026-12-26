//! Projects that cannot be written, and work folders: the commands and the MCP server keep what they
//! make outside of the project, with analyzers, atom, cdxgen and an engine of a few lines.
#![cfg(unix)]

use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

#[path = "common/program.rs"]
mod program;

/// Reports the flows of a fixture, after it has used the build cache and the temp folder as Go does.
const GOLEM: &str = r#"#!/bin/sh
case "$2" in --help) exit 0 ;; esac
[ -n "$FAIL_GOLEM" ] && { echo "made up" >&2; exit 1; }
while [ $# -gt 0 ]; do
    case "$1" in --dir) src=$2 ;; --out) out=$2 ;; esac
    shift
done
cache=${GOCACHE:-$HOME/.cache/go-build}
mkdir -p "$cache" 2>/dev/null && : > "$cache/used" || { echo "failed to initialize build cache" >&2; exit 1; }
: > "${TMPDIR:-/tmp}/golem-scratch" || { echo "no temp folder" >&2; exit 1; }
echo "$cache" > "$TOOLS/gocache"
sed "s#/src/go#$src#g" "$TOOLS/report" > "$out"
"#;

/// Keeps a parse in the folder that it is given for that, and says whether there was one before.
const ATOM: &str = r#"#!/bin/sh
echo "$@" >> "$TOOLS/atom-runs"
if [ -n "$CHEN_ASTGEN_OUT" ]; then
    [ -e "$CHEN_ASTGEN_OUT/a.json" ] && echo old >> "$TOOLS/parses" || echo new >> "$TOOLS/parses"
    : > "$CHEN_ASTGEN_OUT/a.json"
fi
while [ $# -gt 0 ]; do
    [ "$1" = --output ] && out=$2
    [ "$1" = -o ] && out=$2
    shift
done
[ -n "$out" ] && echo 'H:2,made up' > "$out"
exit 0
"#;

/// Writes to the atom that it opened, as the engine does when it closes it.
const ENGINE: &str = r#"#!/bin/sh
atom=
while IFS= read -r line; do
  case "$line" in
    *'"cmd":"open"'*) atom=$(echo "$line" | sed 's/.*"path":"\([^"]*\)".*/\1/'); echo '{"ok":true,"data":{}}' ;;
    *'"cmd":"summary"'*) echo '{"ok":true,"data":{"language":"PYTHON","version":"1","rows":[]}}' ;;
    *'"cmd":"flows"'*) echo '{"ok":true,"data":{"total":0,"flows":[]}}' ;;
    *) echo '{"ok":true,"data":{"total":0,"rows":[]}}' ;;
  esac
done
[ -n "$atom" ] && echo changed >> "$atom" 2>/dev/null
exit 0
"#;

const UNSAFE: &str = "package main\n\nimport (\n\t\"net/http\"\n\t\"os/exec\"\n)\n\nfunc main() {}\n\n\n\nfunc handler(w http.ResponseWriter, r *http.Request) {\n\tname := r.URL.Query().Get(\"name\")\n\n\texec.Command(\"sh\", name).Run()\n}\n";

/// A home folder, the programs and a project. The project can be written again when this is dropped.
struct World {
    _dir: tempfile::TempDir,
    root: PathBuf,
    project: PathBuf,
}

impl World {
    fn new(files: &[(&str, &str)]) -> World {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        for folder in ["home", "tools", "temp", "project"] {
            std::fs::create_dir(root.join(folder)).unwrap();
        }
        for (name, content) in [("golem", GOLEM), ("atom", ATOM), ("engine", ENGINE)] {
            program::write(root.join("tools").join(name), content);
        }
        std::fs::write(root.join("tools/report"), include_str!("../src/golem/fixtures/report-4.6.0.json")).unwrap();
        let project = root.join("project");
        for (name, content) in files {
            let path = project.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }
        World { _dir: dir, root, project }
    }

    fn go() -> World {
        World::new(&[("go.mod", "module m\n"), ("main.go", UNSAFE)])
    }

    fn at(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    fn lock(&self, folder: &Path) {
        set_mode(folder, 0o555);
    }

    fn command(&self, program: &str) -> Command {
        let mut command = Command::new(program);
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.at("home"))
            .env("TMPDIR", self.at("temp"))
            .env("TOOLS", self.at("tools"))
            .env("GOLEM_CMD", self.at("tools/golem"))
            .env("ATOM_CMD", self.at("tools/atom"))
            .env("CHENNAI_ENGINE", self.at("tools/engine"))
            .env("CHENNAI_SANDBOX", "off")
            .env("CHENNAI_CACHE_DIR", self.at("home/cache"));
        command
    }

    fn chennai(&self) -> Command {
        self.command(env!("CARGO_BIN_EXE_chennai"))
    }

    fn run(&self, arguments: &[&str]) -> Output {
        self.chennai().args(arguments).output().unwrap()
    }

    /// The project as it is: each file and folder with its content.
    fn snapshot(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut found = BTreeMap::new();
        let mut pending = vec![self.project.clone()];
        while let Some(folder) = pending.pop() {
            for entry in std::fs::read_dir(folder).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    pending.push(path.clone());
                    found.insert(path, Vec::new());
                } else {
                    let content = std::fs::read(&path).unwrap();
                    found.insert(path, content);
                }
            }
        }
        found
    }

    /// Make every folder of the project unwritable.
    fn read_only(&self) {
        let folders = self.snapshot().into_keys().filter(|p| p.is_dir());
        for folder in folders.chain([self.project.clone()]) {
            set_mode(&folder, 0o555);
        }
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let mut pending = vec![self.root.clone()];
        while let Some(folder) = pending.pop() {
            set_mode(&folder, 0o755);
            for entry in std::fs::read_dir(&folder).into_iter().flatten().flatten() {
                if entry.file_type().is_ok_and(|t| t.is_dir()) {
                    pending.push(entry.path());
                }
            }
        }
    }
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn said(output: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr))
}

/// How many asserted findings the document of a scan has.
fn asserted(output: &Output) -> usize {
    let document: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| panic!("{}", said(output)));
    document["findings"].as_array().unwrap().iter().filter(|f| f["asserted"] == true).count()
}

/// The one state root below `folder`.
fn only_state_in(folder: &Path) -> PathBuf {
    let found: Vec<PathBuf> = std::fs::read_dir(folder)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.join("chennai-project.json").is_file())
        .collect();
    assert_eq!(found.len(), 1, "{found:?}");
    found[0].clone()
}

#[test]
fn the_mcp_server_opens_and_scans_a_read_only_project_with_a_work_folder() {
    let world = World::go();
    world.read_only();
    let before = world.snapshot();
    let work = world.at("work");
    let call = |id: u32, name: &str| {
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
               "params": {"name": name, "arguments": {"path": world.project}}})
    };
    let messages = [
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
               "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}),
        call(2, "open_project"),
        call(3, "scan"),
    ];
    let mut child = world
        .chennai()
        .args(["mcp", "--allow-analysis", "--work-dir"])
        .arg(&work)
        .arg("--allow-dir")
        .arg(&world.project)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    for message in &messages {
        writeln!(input, "{message}").unwrap();
    }
    drop(input);
    let output = child.wait_with_output().unwrap();
    let answers = String::from_utf8_lossy(&output.stdout);
    let answers: Vec<Value> = answers.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
    for id in [2, 3] {
        let answer = answers.iter().find(|a| a["id"] == id).unwrap_or_else(|| panic!("{}", said(&output)));
        assert_eq!(answer["result"]["isError"].as_bool(), Some(false), "{answer}");
    }
    assert!(only_state_in(&work).join("chennai-reports/golem-report.json").is_file());
    assert_eq!(world.snapshot(), before);
}

#[test]
fn every_command_keeps_what_it_makes_below_the_work_folder() {
    let world = World::go();
    // A writable project is left as it is too.
    let before = world.snapshot();
    let work = world.at("work");
    let project = world.project.to_str().unwrap();
    let dir = work.to_str().unwrap();
    let scan = world.run(&["scan", project, "--json", "--work-dir", dir]);
    assert!(scan.status.success() && asserted(&scan) > 0, "{}", said(&scan));
    let document: Value = serde_json::from_slice(&scan.stdout).unwrap();
    let id = document["findings"][0]["id"].as_str().unwrap();

    let accept = world.run(&[
        "triage", "accept", id, "--reason", "a test", "--path", project, "--work-dir", dir,
    ]);
    assert!(accept.status.success(), "{}", said(&accept));
    let state = only_state_in(&work);
    assert!(state.join("triage.json").is_file());

    // The environment names the folder too, and the folder of the state stands for the project.
    let listed = world.chennai().args(["session", "list", project]).env("CHENNAI_WORK_DIR", &work).output().unwrap();
    assert!(said(&listed).contains("triage.json"), "{}", said(&listed));
    let explained = world.run(&["explain", id, "--path", project, "--work-dir", dir]);
    assert!(explained.status.success(), "{}", said(&explained));
    assert_eq!(world.snapshot(), before);
}

#[test]
fn the_config_file_names_a_work_folder_and_one_inside_the_project_is_refused() {
    let world = World::go();
    let before = world.snapshot();
    let config = world.at("home/.config/chennai");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(config.join("config.toml"), "work_dir = \"~/work\"\n").unwrap();
    let project = world.project.to_str().unwrap();
    let scan = world.run(&["scan", project, "--json"]);
    assert!(scan.status.success(), "{}", said(&scan));
    only_state_in(&world.at("home/work"));

    let inside = world.project.join("out");
    let refused = world.run(&["scan", project, "--work-dir", inside.to_str().unwrap()]);
    assert_eq!(refused.status.code(), Some(2));
    assert!(said(&refused).contains("is inside the project"), "{}", said(&refused));
    assert_eq!(world.snapshot(), before);
}

#[test]
fn a_read_only_project_is_scanned_without_options_and_says_where_the_reports_are() {
    let world = World::go();
    world.read_only();
    let before = world.snapshot();
    let scan = world.run(&["scan", world.project.to_str().unwrap(), "--json"]);
    assert!(scan.status.success() && asserted(&scan) > 0, "{}", said(&scan));
    assert!(said(&scan).contains("cannot be written, so chennai keeps what it makes for it in"), "{}", said(&scan));
    only_state_in(&world.at("home/cache/projects"));
    assert_eq!(world.snapshot(), before);
}

#[test]
fn a_bom_in_a_separate_reports_folder_is_passed_to_atom_and_a_changed_one_makes_a_new_atom() {
    let world = World::new(&[("app.py", "import os\n")]);
    let reports = world.at("reports");
    std::fs::create_dir(&reports).unwrap();
    let bom = reports.join("sbom-py-build.cdx.json");
    let project = world.project.to_str().unwrap();
    let scan = || {
        let output = world.run(&["scan", project, "--reports-dir", reports.to_str().unwrap()]);
        assert!(output.status.success(), "{}", said(&output));
        let runs = std::fs::read_to_string(world.at("tools/atom-runs")).unwrap_or_default();
        runs.lines().filter(|l| l.contains("--bom-file")).filter(|l| l.contains(bom.to_str().unwrap())).count()
    };
    std::fs::write(&bom, r#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}"#).unwrap();
    assert_eq!(scan(), 1);
    assert_eq!(scan(), 1, "the atom is used again");
    std::fs::write(&bom, r#"{"bomFormat":"CycloneDX","specVersion":"1.6","version":2,"components":[]}"#).unwrap();
    assert_eq!(scan(), 2);
}

#[test]
fn go_is_given_a_build_cache_when_the_home_folder_cannot_be_written() {
    let world = World::go();
    world.lock(&world.at("home"));
    let scan = world.run(&["scan", world.project.to_str().unwrap(), "--json"]);
    assert!(scan.status.success() && asserted(&scan) > 0, "{}", said(&scan));
    let cache = std::fs::read_to_string(world.at("tools/gocache")).unwrap();
    assert!(Path::new(cache.trim()).starts_with(world.project.join(".chen")), "{cache}");
}

#[test]
fn a_temp_folder_that_cannot_be_written_stops_nothing() {
    let world = World::go();
    world.lock(&world.at("temp"));
    let scan = world.run(&["scan", world.project.to_str().unwrap(), "--json"]);
    assert!(scan.status.success() && asserted(&scan) > 0, "{}", said(&scan));
}

#[test]
fn an_atom_in_a_project_that_is_not_to_be_written_is_opened_as_a_copy() {
    let world = World::new(&[("app.py", "import os\n"), ("app.atom", "H:2,made up")]);
    let before = world.snapshot();
    let scan = world.run(&[
        "scan", world.project.join("app.atom").to_str().unwrap(), "--work-dir", world.at("work").to_str().unwrap(),
    ]);
    assert!(scan.status.success(), "{}", said(&scan));
    assert_eq!(world.snapshot(), before);
}

#[test]
fn the_status_is_2_when_an_analyzer_failed_and_nothing_of_its_language_was_analyzed() {
    let world = World::new(&[("go.mod", "module m\n"), ("main.go", UNSAFE), ("tools/a.py", "import os\n")]);
    let work = world.at("work");
    let output = world
        .chennai()
        .args(["scan", world.project.to_str().unwrap(), "--json", "--work-dir", work.to_str().unwrap()])
        .env("FAIL_GOLEM", "1")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{}", said(&output));
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    let left_out = document["coverage"]["not_assessed"].to_string();
    assert!(left_out.contains("The code in Go was not analyzed") || left_out.contains("golem"), "{left_out}");
    assert!(only_state_in(&work).join("chennai-reports/report.json").is_file(), "the report is written");
}

#[test]
fn a_changed_project_is_parsed_again() {
    let world = World::new(&[("package.json", "{\"name\":\"m\"}"), ("a.js", "module.exports = 1;\n")]);
    let work = world.at("work");
    let scan = || {
        let arguments = ["scan", world.project.to_str().unwrap(), "--work-dir", work.to_str().unwrap()];
        world.chennai().args(arguments).output().unwrap()
    };
    let first = scan();
    std::fs::write(world.project.join("a.js"), "module.exports = 2;\n").unwrap();
    scan();
    let parses = std::fs::read_to_string(world.at("tools/parses")).unwrap_or_else(|_| panic!("{}", said(&first)));
    assert!(parses.lines().count() > 1 && parses.lines().all(|p| p == "new"), "{parses}");
}

/// Writes what Cargo would where it is told to: a build, the lock file, and what rusi makes in a
/// `target` that it can write.
const RUSI: &str = r#"#!/bin/sh
case "$*" in *--help*) echo ; exit 0 ;; esac
echo "$@" >> "$TOOLS/rusi-runs"
command=$1
while [ $# -gt 0 ]; do
    case "$1" in --dir) dir=$2 ;; --out) out=$2 ;; esac
    shift
done
if [ -n "$CARGO_TARGET_DIR" ]; then
    mkdir -p "$CARGO_TARGET_DIR" && : > "$CARGO_TARGET_DIR/built"
    echo "$CARGO_TARGET_DIR" >> "$TOOLS/targets"
fi
echo "$CARGO_RESOLVER_LOCKFILE_PATH" >> "$TOOLS/locks"
echo made > "${CARGO_RESOLVER_LOCKFILE_PATH:-$dir/Cargo.lock}"
[ "$command" = memory-safety ] && mkdir -p "$dir/target/rusi-embedded" 2>/dev/null
if [ -n "$out" ]; then echo '{}' > "$out"; fi
"#;

#[test]
fn a_crate_that_is_not_to_be_written_gets_no_lock_file_and_builds_elsewhere() {
    let world = World::new(&[
        ("Cargo.toml", "[package]\nname = \"m\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
        ("src/main.rs", "fn main() {}\n"),
    ]);
    program::write(world.at("tools/rusi"), RUSI);
    let before = world.snapshot();
    let work = world.at("work");
    let output = world
        .chennai()
        .args(["scan", world.project.to_str().unwrap(), "--allow-build", "--work-dir", work.to_str().unwrap()])
        .env("RUSI_CMD", world.at("tools/rusi"))
        .output()
        .unwrap();
    let targets = std::fs::read_to_string(world.at("tools/targets")).unwrap_or_else(|_| panic!("{}", said(&output)));
    assert!(targets.lines().all(|t| Path::new(t).starts_with(&work)), "{targets}");
    let locks = std::fs::read_to_string(world.at("tools/locks")).unwrap();
    assert!(locks.lines().all(|l| Path::new(l).starts_with(&work) && !Path::new(l).exists()), "{locks}");
    assert_eq!(world.snapshot(), before);
}
