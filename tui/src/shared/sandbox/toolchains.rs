//! The test command of a patch, run as `chennai patch` runs it, with and without the sandbox.
//!
//! These tests need safer-exec-rt, named by `SAFER_EXEC_RT_CMD`, and the toolchains of the projects:
//! `cargo test toolchains -- --ignored --nocapture`.

use super::{Mode, configure};
use crate::shared::programs::RealPath;
use crate::shared::run;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

const CASE: &str = "CHN_TOOLCHAIN_CASE";

struct Case {
    name: &'static str,
    command: &'static str,
    /// A file whose change makes the tests fail.
    breaks: (&'static str, &'static str, &'static str),
    files: &'static [(&'static str, &'static str)],
}

const CASES: &[Case] = &[
    Case {
        name: "go",
        command: "go test ./...",
        breaks: ("a.go", "a + b", "a - b"),
        files: &[
            ("go.mod", "module a\n\ngo 1.22\n"),
            ("a.go", "package a\n\nfunc Add(a, b int) int { return a + b }\n"),
            ("a_test.go", "package a\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tif Add(1, 2) != 3 {\n\t\tt.Fatal(Add(1, 2))\n\t}\n}\n"),
        ],
    },
    Case {
        name: "node",
        command: "npm test",
        breaks: ("add.js", "a + b", "a - b"),
        files: &[
            ("package.json", "{\"name\":\"a\",\"version\":\"1.0.0\",\"scripts\":{\"test\":\"node --test\"}}\n"),
            ("add.js", "exports.add = (a, b) => a + b;\n"),
            ("add.test.js", "const test = require('node:test');\nconst assert = require('node:assert');\ntest('add', () => assert.equal(require('./add').add(1, 2), 3));\n"),
        ],
    },
    Case {
        name: "python",
        command: "python3 -m unittest -v",
        breaks: ("add.py", "a + b", "a - b"),
        files: &[
            ("add.py", "def add(a, b):\n    return a + b\n"),
            ("test_add.py", "import tempfile, unittest\nfrom add import add\n\nclass A(unittest.TestCase):\n    def test(self):\n        with tempfile.TemporaryDirectory():\n            self.assertEqual(add(1, 2), 3)\n"),
        ],
    },
    Case {
        name: "rust",
        command: "cargo test --offline",
        breaks: ("src/lib.rs", "a + b", "a - b"),
        files: &[
            ("Cargo.toml", "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nitoa = \"1\"\n"),
            ("src/lib.rs", "pub fn add(a: i32, b: i32) -> String {\n    itoa::Buffer::new().format(a + b).to_string()\n}\n\n#[test]\nfn adds() {\n    assert_eq!(add(1, 2), \"3\");\n}\n"),
        ],
    },
];

fn write(folder: &Path, case: &Case, broken: bool) {
    for (file, text) in case.files {
        let path = folder.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let (changed, from, to) = case.breaks;
        let text = if broken && *file == changed { text.replace(from, to) } else { text.to_string() };
        std::fs::write(path, text).unwrap();
    }
}

#[test]
#[ignore = "started by the test of toolchains"]
fn one_test_command_is_run_for_the_toolchain_test() {
    let Ok(name) = std::env::var(CASE) else { return };
    let case = CASES.iter().find(|c| c.name == name).expect("a case");
    let broken = std::env::var_os("CHN_TOOLCHAIN_BROKEN").is_some();
    let mode = if std::env::var("CHENNAI_SANDBOX").as_deref() == Ok("off") { Mode::Off } else { Mode::Require };
    configure(Some(mode)).unwrap();
    let home = std::env::home_dir().unwrap();
    // A project lies below the home folder, and its copies in the folder of the run.
    let project = tempfile::Builder::new().prefix("chn-e-t-").tempdir_in(home).unwrap();
    write(project.path(), case, false);
    run::about(project.path());
    super::ready().unwrap();
    let folder = run::temp_dir("patch").unwrap();
    // As `chennai patch` does: the folder without links.
    let work = folder.path().real_path().unwrap();
    write(&work.join("copy"), case, broken);
    let cancel = AtomicBool::new(false);
    // Python is installed as `python` on Windows.
    let command = match cfg!(windows) {
        true => case.command.replace("python3 ", "python "),
        false => case.command.to_string(),
    };
    let result =
        crate::agent::patch::run_tests(&work, "copy", &command, Duration::from_secs(300), &cancel);
    println!("RESULT {}", result.map_or_else(|e| format!("failed: {e}"), |()| "passed".into()));
    drop(folder);
    run::end_all();
}

#[test]
#[ignore = "needs safer-exec-rt and the toolchains"]
fn the_tests_of_a_project_give_the_same_result_in_the_sandbox() {
    if std::env::var_os(super::rt::VARIABLE).is_none() {
        eprintln!("skipped: {} is not set", super::rt::VARIABLE);
        return;
    }
    let mut wrong = Vec::new();
    for case in CASES {
        for broken in [false, true] {
            for mode in ["off", "require"] {
                let mut command = Command::new(std::env::current_exe().unwrap());
                command
                    .args(["--ignored", "--exact", "shared::sandbox::toolchains::one_test_command_is_run_for_the_toolchain_test", "--nocapture"])
                    .env(CASE, case.name)
                    .env("CHENNAI_SANDBOX", mode);
                if broken {
                    command.env("CHN_TOOLCHAIN_BROKEN", "1");
                }
                let start = std::time::Instant::now();
                let output = command.output().unwrap();
                let said = String::from_utf8_lossy(&output.stdout);
                let result = said.lines().find_map(|l| l.split_once("RESULT ").map(|r| r.1.to_string()));
                let result = result.unwrap_or_else(|| format!("no result: {}", String::from_utf8_lossy(&output.stderr)));
                eprintln!("{} broken={broken} {mode} {:.1}s: {result:.600}", case.name, start.elapsed().as_secs_f32());
                // The compiler of Rust cannot find the linker of Visual Studio in a Windows container,
                // so these tests fail there whatever the code does.
                let linker = cfg!(windows) && case.name == "rust" && mode == "require";
                if linker && !result.contains("link.exe") || !linker && (result == "passed") == broken {
                    wrong.push(format!("{} broken={broken} {mode}: {result}", case.name));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
