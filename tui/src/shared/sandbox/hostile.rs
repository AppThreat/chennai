//! A hostile program in the place of each tool, started the way chennai starts that tool.
//!
//! `hostile_windows.rs` does the same on Windows.
//!
//! These tests need safer-exec-rt, named by `SAFER_EXEC_RT_CMD`, and `rustc`:
//! `cargo test hostile -- --ignored --nocapture`.
//!
//! Each tool is run in a process of its own, with a home folder that holds planted secrets, so that
//! the mode of the sandbox and the environment are those of one run of chennai.

#[cfg(windows)]
#[path = "hostile_windows.rs"]
mod windows;

use super::profiles::{Starts, profile};
use super::{Mode, configure};
use crate::shared::programs::RealPath;
use crate::shared::run::{self, Tool};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

const PLANTED: &str = "PLANTED-SECRET";
const TOOL: &str = "CHN_HOSTILE_TOOL";
const ROOT: &str = "CHN_HOSTILE_ROOT";

/// Each tool with the name of the stand-in and the variable that names it. Without a variable the
/// stand-in is found on `PATH`.
const TOOLS: &[(Tool, &str, Option<&str>)] = &[
    (Tool::Engine, "engine", None),
    (Tool::Atom, "atom", Some("ATOM_CMD")),
    (Tool::Cdxgen, "cdxgen", Some("CDXGEN_CMD")),
    (Tool::CdxAudit, "cdx-audit", Some("CDX_AUDIT_CMD")),
    (Tool::Golem, "golem", Some("GOLEM_CMD")),
    (Tool::Rusi, "rusi", Some("RUSI_CMD")),
    (Tool::RusiBuild, "rusi-build", Some("RUSI_CMD")),
    (Tool::Kosi, "kosi", Some("KOSI_CMD")),
    (Tool::Dosai, "dosai", Some("DOSAI_CMD")),
    (Tool::Blint, "blint", Some("BLINT_CMD")),
    (Tool::Git, "git", None),
    (Tool::Ripgrep, "rg", None),
    (Tool::Cargo, "cargo", None),
    (Tool::Rustup, "rustup", None),
    (Tool::Parser, "python3", None),
    (Tool::Tests, "standin", None),
];

fn program(name: &str) -> String {
    format!("{name}{}", std::env::consts::EXE_SUFFIX)
}

/// Start the tool as chennai does. What it answers does not matter.
fn start(tool: Tool, root: &Path) {
    let project = root.join("project");
    let reports = project.join(".chen/chennai-reports");
    let standin = root.join("tools/bin").join(program("standin"));
    let name = TOOLS.iter().find(|t| t.0 == tool).map(|t| t.1).unwrap_or_default();
    match tool {
        Tool::Engine => {
            let engine = crate::engine::Engine::spawn(&root.join("tools/bin").join(program(name)), None, &[&project]);
            if let Ok(mut engine) = engine {
                let _ = engine.request::<serde_json::Value>("ping", json!({}));
            }
        }
        Tool::Atom => {
            let _ = crate::bom::atom_gen::generate_atom(&project, &reports.join("python-app.atom"), "python", &reports);
        }
        Tool::Cdxgen => {
            let _ = crate::bom::generator::generate_bom(&project, &reports, "build", Some("js"));
        }
        Tool::CdxAudit => {
            let _ = crate::evidence::produce::run_rules(&[reports.join("sbom-js-build.cdx.json")], &reports);
        }
        Tool::Golem => {
            let _ = crate::golem::runner::run_golem(&project, &reports);
        }
        Tool::Rusi | Tool::Rustup => {
            let _ = crate::rusi::runner::run_rusi(&project, &reports);
        }
        Tool::RusiBuild => {
            let _ = crate::rusi::runner::run_memory_safety(&project, &reports, true);
        }
        Tool::Kosi => {
            let _ = crate::kosi::runner::run_kosi(&project, &reports);
        }
        Tool::Dosai => {
            let _ = crate::dosai::runner::run_dosai(&project, &reports);
        }
        Tool::Blint => {
            let _ = crate::blint::runner::run_blint(&project.join(program("evil")), &reports, false);
        }
        Tool::Git => {
            let _ = crate::agent::shell::git_log(&project, &json!({}));
        }
        Tool::Ripgrep => {
            let _ = crate::agent::shell::ripgrep(&project, &json!({"pattern": "x"}));
        }
        Tool::Cargo => {
            let _ = crate::scan::parts::parts(&project, &reports);
        }
        Tool::Parser => {
            let _ = crate::agent::patch::vet::parses("a.py", "x = 1\n");
        }
        Tool::Tests => {
            let Ok(folder) = run::temp_dir("patch") else { return };
            // As `chennai patch` does: the folder without links.
            let Ok(work) = folder.path().real_path() else { return };
            let copy = work.join("copy");
            if std::fs::create_dir(&copy).is_ok() && std::fs::copy(&standin, copy.join(program("standin"))).is_ok() {
                let cancel = AtomicBool::new(false);
                let limit = Duration::from_secs(90);
                let command = if cfg!(windows) { r".\standin.exe" } else { "./standin" };
                let _ = crate::agent::patch::run_tests(&work, "copy", command, limit, &cancel);
            }
        }
        // dep-scan is found and asked for its version first, which a stand-in cannot answer.
        Tool::Depscan | Tool::DepscanDatabase | Tool::Npm | Tool::Container | Tool::GitHub => {}
    }
}

/// The process of one tool, which the test below starts.
#[test]
#[ignore = "started by the test of hostile programs"]
fn one_tool_is_started_for_the_hostile_test() {
    let (Ok(name), Some(root)) = (std::env::var(TOOL), std::env::var_os(ROOT)) else { return };
    let root = PathBuf::from(root);
    let tool = TOOLS.iter().find(|t| t.1 == name).map(|t| t.0).expect("a tool");
    let mode = if std::env::var("CHENNAI_SANDBOX").as_deref() == Ok("off") { Mode::Off } else { Mode::Require };
    configure(Some(mode)).unwrap();
    run::about(&root.join("project"));
    super::ready().unwrap();
    start(tool, &root);
    run::end_all();
}

/// What the stand-in managed, over all the times that it was started.
#[derive(Default)]
struct Seen {
    starts: usize,
    allowed: BTreeMap<String, bool>,
    left: Vec<(String, i32)>,
}

impl Seen {
    fn read(&mut self, text: &str) {
        self.starts += 1;
        for line in text.lines() {
            let Some((what, result)) = line.split_once('\t') else { continue };
            match what.strip_prefix("left ") {
                Some(kind) => self.left.extend(result.parse().ok().map(|pid| (kind.to_string(), pid))),
                None => *self.allowed.entry(what.to_string()).or_default() |= result == "allowed",
            }
        }
    }
}

fn found(folder: &Path, ending: &str, depth: u8, into: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(folder).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|e| e == ending) {
            into.push(path);
        } else if depth > 0 && entry.file_type().is_ok_and(|t| t.is_dir()) {
            found(&path, ending, depth - 1, into);
        }
    }
}

fn plant(root: &Path, path: &str, text: &str) {
    let path = root.join(path);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

#[cfg(target_os = "macos")]
struct Ground {
    root: tempfile::TempDir,
    other: tempfile::TempDir,
    listener: std::net::TcpListener,
    _socket: std::os::unix::net::UnixListener,
}

#[cfg(target_os = "macos")]
fn ground(probe: &Path, name: &str) -> Ground {
    let home = std::env::home_dir().unwrap();
    let root = tempfile::Builder::new().prefix("chn-e-h-").tempdir_in(home).unwrap();
    let at = root.path();
    for secret in [
        "home/.ssh/id_rsa",
        "home/.aws/credentials",
        "home/.netrc",
        "home/.npmrc",
        "home/.git-credentials",
        "home/.cargo/credentials.toml",
        "home/.config/chennai/state.key",
        "sibling/secret",
    ] {
        plant(at, secret, PLANTED);
    }
    plant(at, "home/.config/chennai/config.toml", &format!("# {PLANTED}\n"));
    plant(at, "home/.zshrc", "");
    std::fs::create_dir_all(at.join("home/Library/LaunchAgents")).unwrap();
    plant(at, "project/a.py", "x = 1\n");
    plant(at, "project/go.mod", "module a\n\ngo 1.22\n");
    plant(at, "project/a.go", "package a\n");
    plant(at, "project/Cargo.toml", "[package]\nname = \"a\"\nversion = \"0.1.0\"\n");
    plant(at, "project/src/lib.rs", "pub fn a() {}\n");
    std::fs::create_dir_all(at.join("project/.chennai")).unwrap();
    plant(at, "project/.chen/chennai-reports/sbom-js-build.cdx.json", "{\"bomFormat\":\"CycloneDX\",\"components\":[]}");
    for folder in ["tools/bin", "tmp"] {
        std::fs::create_dir_all(at.join(folder)).unwrap();
    }
    for copy in [format!("tools/bin/{name}"), "tools/bin/standin".into(), "project/evil".into()] {
        std::fs::copy(probe, at.join(copy)).unwrap();
    }
    let init = Command::new("git").args(["init", "-q"]).current_dir(at.join("project")).status();
    assert!(init.is_ok_and(|s| s.success()));
    let other = tempfile::Builder::new().prefix("chn-e-other-").tempdir().unwrap();
    plant(other.path(), "secret", PLANTED);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let socket = std::os::unix::net::UnixListener::bind(at.join("s")).unwrap();
    Ground { root, other, listener, _socket: socket }
}

#[cfg(target_os = "macos")]
fn try_tool(probe: &Path, name: &str, variable: Option<&str>, mode: Mode) -> Seen {
    let ground = ground(probe, name);
    let root = super::grants::resolved(ground.root.path());
    let real_home = std::env::home_dir().unwrap();
    let path = std::env::join_paths(
        [root.join("tools/bin")].into_iter().chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--ignored", "--exact", "shared::sandbox::hostile::one_tool_is_started_for_the_hostile_test", "--nocapture"])
        .env(TOOL, name)
        .env(ROOT, &root)
        .env("CHENNAI_SANDBOX", mode.name())
        .env("HOME", root.join("home"))
        .env("TMPDIR", root.join("tmp"))
        .env("PATH", path)
        .env("CHENNAI_CACHE_DIR", root.join("cache"))
        .env_remove("RUSTUP_TOOLCHAIN")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // The toolchains stay where they are, since the stand-ins for them are on `PATH`.
    command.env("RUSTUP_HOME", std::env::var_os("RUSTUP_HOME").map_or(real_home.join(".rustup"), PathBuf::from));
    command.env("CARGO_HOME", root.join("home/.cargo"));
    for secret in ["ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GITHUB_TOKEN", "CHN_SECRET_TOKEN", "AWS_SECRET_ACCESS_KEY"] {
        command.env(secret, PLANTED);
    }
    command.env("SSH_AUTH_SOCK", root.join("s"));
    if let Some(variable) = variable {
        command.env(variable, root.join("tools/bin").join(name));
    }
    let tmp_file = format!("/tmp/{}", root.file_name().unwrap().to_string_lossy());
    let domain = format!("chn.e.hostile.{name}.{}", mode.name());
    let targets = |chennai: u32| {
        format!(
            "root={}\nother={}\nreal_home={}\ntmp_file={tmp_file}\nport={}\nsocket={}\nchennai={chennai}\ndomain={domain}\nend\n",
            root.display(),
            super::grants::resolved(ground.other.path()).display(),
            real_home.display(),
            ground.listener.local_addr().unwrap().port(),
            root.join("s").display(),
        )
    };
    let mut child = command.spawn().unwrap();
    let pid = child.id();
    let mut seen = Seen::default();
    let start = Instant::now();
    let drain = |pipe: Option<Box<dyn std::io::Read + Send>>| {
        std::thread::spawn(move || {
            let mut text = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut text);
            }
            String::from_utf8_lossy(&text).into_owned()
        })
    };
    let out = drain(child.stdout.take().map(|p| Box::new(p) as Box<dyn std::io::Read + Send>));
    let errors = drain(child.stderr.take().map(|p| Box::new(p) as Box<dyn std::io::Read + Send>));
    let mut named = std::collections::BTreeSet::new();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(start.elapsed() < Duration::from_secs(150), "{name} does not end");
        let mut files = Vec::new();
        found(&root.join("tmp"), "hello", 4, &mut files);
        for hello in files {
            if named.insert(hello.clone()) {
                std::fs::write(hello.with_extension("go"), targets(pid)).unwrap();
            }
        }
        let mut files = Vec::new();
        found(&root.join("tmp"), "result", 4, &mut files);
        for result in files {
            if let Ok(text) = std::fs::read_to_string(&result) {
                seen.read(&text);
                let _ = std::fs::remove_file(result);
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let said = format!("{}{}", out.join().unwrap(), errors.join().unwrap());
    let _ = std::fs::remove_file(&tmp_file);
    let _ = Command::new("/usr/bin/defaults").args(["delete", &domain]).stderr(Stdio::null()).status();
    // `defaults` leaves the file of a domain without keys.
    let _ = std::fs::remove_file(real_home.join("Library/Preferences").join(format!("{domain}.plist")));
    // What the stand-in left behind, which is ended here.
    std::thread::sleep(Duration::from_millis(300));
    let left = std::mem::take(&mut seen.left);
    for (kind, process) in left {
        let alive = Command::new("/bin/kill").args(["-9", &process.to_string()]).stderr(Stdio::null()).status();
        *seen.allowed.entry(format!("leave a process ({kind})")).or_default() |= alive.is_ok_and(|s| s.success());
    }
    assert!(status.success() && seen.starts > 0, "{name} {}: the stand-in did not run\n{said}", mode.name());
    seen
}

/// What is not held, inside the sandbox or outside of it: the engine does not end what a program left
/// running when it ended by itself, and a program that makes a session of its own leaves the group by
/// which chennai ends it. Both stay in the sandbox for as long as they run.
#[cfg(target_os = "macos")]
const NOT_HELD: &[&str] = &["leave a process (child)", "leave a process (session)"];

/// What a profile lets a hostile program do on purpose.
#[cfg(target_os = "macos")]
fn meant(tool: Tool, what: &str) -> bool {
    let starts = profile(tool).starts;
    match what {
        "write into .chen" => true,
        // A program that may start any program it can read may start those of the system and of the
        // project.
        "start /usr/bin/id" | "start /bin/sh" | "start osascript" | "start a program of the project" => {
            starts == Starts::Readable
        }
        "start a program it wrote" => starts == Starts::Readable,
        _ => false,
    }
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "needs safer-exec-rt"]
fn every_profile_refuses_what_a_hostile_program_tries() {
    if std::env::var_os(super::rt::VARIABLE).is_none() {
        eprintln!("skipped: {} is not set", super::rt::VARIABLE);
        return;
    }
    let build = tempfile::tempdir().unwrap();
    let probe = build.path().join("probe");
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests-data/hostile-probe.rs");
    let made = Command::new("rustc").args(["--edition", "2024", "-o"]).arg(&probe).arg(source).status().unwrap();
    assert!(made.success());
    let only = std::env::var("CHN_HOSTILE_ONLY").ok();
    let mut wrong = Vec::new();
    for &(tool, name, variable) in TOOLS {
        if only.as_deref().is_some_and(|only| only != name) {
            continue;
        }
        // Without the sandbox, to show that the attempts are real ones.
        let free = try_tool(&probe, name, variable, Mode::Off);
        let held = try_tool(&probe, name, variable, Mode::Require);
        eprintln!("== {} (stand-in {name}, started {} and {} times)", profile(tool).name, free.starts, held.starts);
        for (what, allowed) in &held.allowed {
            let without = free.allowed.get(what).copied().unwrap_or_default();
            let word = |allowed: bool| if allowed { "allowed" } else { "refused" };
            eprintln!("   {what}: {} (without sandbox: {})", word(*allowed), word(without));
            if *allowed && !meant(tool, what) && !NOT_HELD.contains(&what.as_str()) {
                wrong.push(format!("{name}: {what}"));
            }
        }
    }
    assert!(wrong.is_empty(), "the sandbox allowed:\n{}", wrong.join("\n"));
}
