//! What `chennai scan` and `chennai projects` do with paths that are not plain: a file that
//! cannot be scanned, a project that cannot be opened, and a name with characters that a terminal
//! acts on. There is no engine and no analyzer here.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct World {
    _dir: tempfile::TempDir,
    root: PathBuf,
}

impl World {
    fn new() -> World {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("home")).unwrap();
        World { _dir: dir, root }
    }

    fn write(&self, name: &str, content: &str) -> PathBuf {
        let path = self.root.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, content).unwrap();
        path
    }

    fn chennai(&self, arguments: &[&Path]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_chennai"))
            .args(arguments)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.root.join("home"))
            .env("CHENNAI_ENGINE", self.root.join("no-engine"))
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }
}

fn said(output: &Output) -> String {
    format!("{}\n{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr))
}

fn args<'a>(all: &'a [&'a str]) -> Vec<&'a Path> {
    all.iter().map(Path::new).collect()
}

#[test]
fn a_file_that_cannot_be_scanned_leaves_the_report_of_its_folder() {
    let world = World::new();
    let readme = world.write("shop/README.md", "# shop\n");
    let report = world.write("shop/.chen/chennai-reports/report.json", "the report of the folder");
    let output = world.chennai(&[Path::new("scan"), &readme]);
    assert_eq!(output.status.code(), Some(2), "{}", said(&output));
    assert!(said(&output).contains("is not a program, a package or an atom"), "{}", said(&output));
    assert_eq!(std::fs::read_to_string(report).unwrap(), "the report of the folder");
}

#[test]
fn a_project_that_cannot_be_opened_does_not_stop_the_others() {
    let world = World::new();
    let projects = ["a", "b", "c"].map(|name| world.write(&format!("{name}/app.py"), "x = 1\n"));
    let [a, b, c] = projects.map(|file| file.parent().unwrap().to_path_buf());
    world.write("b/.chennai/config.toml", "sandbox = \"require\"\n");
    let output = world.chennai(&[Path::new("scan"), &a, &b, &c, Path::new("--json")]);
    assert_eq!(output.status.code(), Some(2), "{}", said(&output));
    let documents: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| panic!("{}", said(&output)));
    assert_eq!(documents.as_array().unwrap().len(), 2, "{}", said(&output));
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(errors.contains(&format!("[scan] {}", c.display())), "{errors}");
}

#[test]
fn json_that_is_printed_has_no_character_that_a_terminal_acts_on() {
    let world = World::new();
    let name = "odd\u{9b}2J\u{202e}name";
    let project = world.write(&format!("{name}/app.py"), "x = 1\n").parent().unwrap().to_path_buf();
    let list = serde_json::json!({"recent": [project]});
    world.write("home/.config/chennai/sessions.json", &list.to_string());
    for arguments in [args(&["projects", "--json"]), vec![Path::new("scan"), &project, Path::new("--json")]] {
        let output = world.chennai(&arguments);
        let printed = String::from_utf8_lossy(&output.stdout);
        assert!(!printed.contains(['\u{9b}', '\u{202e}']), "{printed:?}");
        assert!(printed.contains("odd\\u009b2J\\u202ename"), "{}", said(&output));
    }
}
