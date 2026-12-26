use crate::shared::places;
use crate::shared::offline::{self, knows};
use crate::shared::programs;
use crate::shared::run::{Errors, Launch, Tool};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const RUSI_REPORT_FILENAME: &str = "rusi-report.json";
pub const RUSI_CALLGRAPH_FILENAME: &str = "callgraph.graphml";
pub const RUSI_DATAFLOW_FILENAME: &str = "dataflow.graphml";

pub fn find_rusi() -> Result<PathBuf, String> {
    let installed = || programs::on_path("rusi").or_else(|| programs::beside_cdxgen("rusi"));
    if let Some(path) = programs::given("RUSI_CMD").or_else(installed) {
        return Ok(path);
    }

    Err("rusi CLI not found. Run `chennai setup`, or set RUSI_CMD.".to_string())
}

/// A command for rusi that downloads nothing.
fn offline(tool: Tool, rusi: &Path) -> Launch {
    let mut command = Launch::new(tool, rusi);
    offline::cargo(&mut command);
    // Older versions do not know the flag.
    if knows(Tool::Rusi, rusi, &["--help"], "--offline") {
        command.arg("--offline");
    }
    command
}

/// The line of what rusi printed that says what failed, with what to do about a missing crate.
fn reason(said: &str) -> String {
    let lines = || said.lines().map(str::trim).filter(|l| !l.is_empty());
    let line = lines()
        .find(|l| l.contains("offline mode:"))
        .or_else(|| lines().find(|l| l.starts_with("error")))
        .or_else(|| lines().next())
        .unwrap_or("no message");
    // rusi names its own flag, which chennai has no option to leave out.
    let line = line.trim_end_matches(", or run without --offline");
    let mut reason: String = crate::agent::markdown::visible(line).chars().take(300).collect();
    if said.contains("offline") {
        reason.push_str(if line.contains("cargo fetch") {
            ". Then scan again"
        } else {
            ". Run `cargo fetch` where the network is allowed, then scan again"
        });
    }
    reason
}

pub fn rusi_report_path(source_dir: &Path) -> PathBuf {
    source_dir.join(RUSI_REPORT_FILENAME)
}

/// Keep the settings for Cargo in a project from starting a program of the project. rusi starts Cargo in
/// the project, where `.cargo/config.toml` can name a compiler or a wrapper for it, and
/// `rust-toolchain.toml` a folder with another Cargo. A program that knows the password of a registry is
/// not started either, because Cargo asks no registry.
fn without_project_programs(command: &mut Launch) {
    command.env("RUSTC", "rustc").env("RUSTC_WRAPPER", "").env("RUSTC_WORKSPACE_WRAPPER", "");
    if std::env::var_os("RUSTUP_TOOLCHAIN").is_none()
        && let Some(rustup) = programs::on_path("rustup")
        && let Ok(shown) = Launch::new(Tool::Rustup, &rustup)
            .args(["show", "active-toolchain"])
            .env("RUSTUP_AUTO_INSTALL", "0")
            .current_dir(std::env::temp_dir())
            .output()
        && let Some(name) = String::from_utf8_lossy(&shown.stdout).split_whitespace().next()
    {
        command.env("RUSTUP_TOOLCHAIN", name);
    }
}

/// The lock file that Cargo writes for a crate, until the run is over.
enum LockFile {
    /// One that was there, which stays.
    Own,
    /// One that chennai made in the project, which is not left there.
    Made(PathBuf),
    /// One in a temp folder, for a project that is only read.
    Elsewhere { _folder: tempfile::TempDir },
}

impl Drop for LockFile {
    fn drop(&mut self) {
        if let LockFile::Made(lock) = self
            && lock.symlink_metadata().is_ok_and(|m| m.is_file())
        {
            let _ = std::fs::remove_file(lock);
        }
    }
}

/// Whether nothing is to be written into the crate at `project`.
fn only_read(project: &Path) -> bool {
    places::place(project).moved() || !places::can_write(project)
}

/// What to add to why rusi failed for a crate that is only read, where Cargo wanted to write its lock
/// file there all the same.
fn needs_lock(project: &Path, said: &str) -> &'static str {
    if only_read(project) && said.contains("failed to write") && said.contains("Cargo.lock") {
        ". Nothing is written into this project, and Cargo keeps the lock file elsewhere from version 1.97 on: \
         use a newer Cargo, or run `cargo generate-lockfile` where the project can be written"
    } else {
        ""
    }
}

/// Let Cargo write the lock file of a crate. The sandbox can only grant a file that is there, so it is
/// made first. A link is not followed.
fn writes_lock_file(command: &mut Launch, project: &Path) -> Result<LockFile, String> {
    let lock = project.join("Cargo.lock");
    if only_read(project) {
        let fail = |e: std::io::Error| format!("no folder for the lock file: {e}");
        let folder = crate::shared::run::temp_dir("lock").map_err(fail)?;
        // The versions that the project names are kept. That file is with the workspace, which may
        // be around the crate.
        let named = project.ancestors().map(|a| a.join("Cargo.lock")).find(|l| l.symlink_metadata().is_ok());
        if let Some(named) = named.filter(|l| l.symlink_metadata().is_ok_and(|m| m.is_file()))
            && let Ok(text) = std::fs::read(&named)
        {
            std::fs::write(folder.path().join("Cargo.lock"), text).map_err(fail)?;
        }
        // Cargo older than 1.97 does not know this and wants to write into the project.
        command.env("CARGO_RESOLVER_LOCKFILE_PATH", folder.path().join("Cargo.lock"));
        command.writes(folder.path());
        return Ok(LockFile::Elsewhere { _folder: folder });
    }
    if lock.is_symlink() {
        return Ok(LockFile::Own);
    }
    let made = std::fs::File::create_new(&lock).is_ok();
    command.writes(&lock);
    if made {
        command.unfinished(&lock);
        return Ok(LockFile::Made(lock));
    }
    Ok(LockFile::Own)
}

/// What the compiler shows about unsafe code, and what the syntax alone shows.
pub const COMPILED_MEMORY: &str = "rusi-memory-safety-compiled.json";
pub const SYNTAX_MEMORY: &str = "rusi-memory-safety.json";

/// The findings of `rusi memory-safety` in `dir`, those from the compiler first.
pub fn memory_findings(dir: &Path) -> Vec<crate::shared::facts::Fact> {
    let read = |name: &str| {
        let text = std::fs::read(dir.join(name)).ok()?;
        serde_json::from_slice::<serde_json::Value>(&text).ok()
    };
    let found = read(COMPILED_MEMORY).or_else(|| read(SYNTAX_MEMORY));
    found.map(|f| crate::shared::facts::of_memory_contract(&f)).unwrap_or_default()
}

/// Whether the findings in `dir` come from the compiler, or `None` when there are none.
pub fn memory_is_compiled(dir: &Path) -> Option<bool> {
    let has = |name: &str| dir.join(name).is_file();
    if has(COMPILED_MEMORY) { Some(true) } else { has(SYNTAX_MEMORY).then_some(false) }
}

/// Remove the findings about code that has changed.
pub fn forget_memory_safety(dir: &Path) {
    for name in [COMPILED_MEMORY, SYNTAX_MEMORY] {
        let _ = std::fs::remove_file(dir.join(name));
    }
}

/// The folders that rusi makes below `target` of a crate, into which it lets the compiler write.
const BUILD_FOLDERS: [&str; 2] = ["rusi-embedded", "rusi-embedded-build"];

/// What a build leaves in a crate and is removed again: `target` where it was not there before, and
/// else, in a project that is only read, what rusi made in it.
struct BuildFolder(Vec<PathBuf>);

impl BuildFolder {
    fn of(project: &Path) -> BuildFolder {
        let target = project.join("target");
        // It has to be there to be opened to a program in a sandbox.
        if std::fs::create_dir(&target).is_ok() {
            return BuildFolder(vec![target]);
        }
        let is_folder = target.symlink_metadata().is_ok_and(|m| m.is_dir());
        let new = BUILD_FOLDERS.iter().map(|name| target.join(name)).filter(|f| f.symlink_metadata().is_err());
        BuildFolder(if is_folder && only_read(project) { new.collect() } else { Vec::new() })
    }
}

impl Drop for BuildFolder {
    fn drop(&mut self) {
        for folder in &self.0 {
            let _ = std::fs::remove_dir_all(folder);
        }
    }
}

/// Look at the unsafe code of a crate. With `build` the compiler does it, which runs the build scripts and
/// macros of the project and of its dependencies.
pub fn run_memory_safety(source_dir: &Path, out_dir: &Path, build: bool) -> Result<(), String> {
    let _slot = crate::shared::slots::analyzer()?;
    let out = out_dir.join(if build { COMPILED_MEMORY } else { SYNTAX_MEMORY });
    if out.symlink_metadata().is_ok() {
        std::fs::remove_file(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    }
    let mut command = offline(if build { Tool::RusiBuild } else { Tool::Rusi }, &find_rusi()?);
    command.reads(source_dir).writes(out_dir);
    command.unfinished(&out);
    // rusi builds in the project where it can, wherever Cargo is told to build.
    let in_project = build && places::can_write(source_dir);
    let _target = in_project.then(|| BuildFolder::of(source_dir));
    if in_project {
        command.writes(source_dir.join("target"));
    }
    if !build {
        without_project_programs(&mut command);
    }
    let _lock = writes_lock_file(&mut command, source_dir)?;
    let result = command
        .args(["memory-safety", "--backend", if build { "compiler" } else { "stable" }, "--dir"])
        .arg(source_dir)
        .arg("--out")
        .arg(&out)
        .output()
        .map_err(|e| format!("failed to execute rusi: {e}"))?;
    let said = String::from_utf8_lossy(&result.stderr).into_owned();
    // It ends well and writes an empty list when the compiler could not be used.
    if result.status.success() && !said.contains("could not") && out.is_file() {
        return Ok(());
    }
    let _ = std::fs::remove_file(&out);
    Err(format!("{}{}", reason(&said), needs_lock(source_dir, &said)))
}

/// Run rusi against `source_dir`, writing the report and graph sidecars into `out_dir`.
pub fn run_rusi(source_dir: &Path, out_dir: &Path) -> Result<PathBuf, String> {
    let _slot = crate::shared::slots::analyzer()?;
    let rusi_bin = find_rusi()?;

    std::fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create output dir {}: {e}", out_dir.display()))?;
    let out_path = out_dir.join(RUSI_REPORT_FILENAME);

    let cg_path = out_dir.join(RUSI_CALLGRAPH_FILENAME);
    let df_path = out_dir.join(RUSI_DATAFLOW_FILENAME);

    let mut command = offline(Tool::Rusi, &rusi_bin);
    command.reads(source_dir).writes(out_dir);
    command.unfinished(&out_path).unfinished(&cg_path).unfinished(&df_path);
    without_project_programs(&mut command);
    let _lock = writes_lock_file(&mut command, source_dir)?;
    let result = command
        .args([
            "analyze",
            "--dir",
            &source_dir.to_string_lossy(),
            "--backend",
            "stable",
            "--callgraph",
            "static",
            "--dataflow",
            "security",
            "--out",
            &out_path.to_string_lossy(),
            "--callgraph-out",
            &cg_path.to_string_lossy(),
            "--callgraph-export-format",
            "graphml",
            "--dataflow-out",
            &df_path.to_string_lossy(),
            "--dataflow-export-format",
            "graphml",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(Errors::Piped)
        .output()
        .map_err(|e| format!("failed to execute rusi: {e}"))?;

    if !crate::shared::screen_in_use() {
        let _ = std::io::stderr().write_all(&result.stderr);
    }
    if !result.status.success() {
        let said = String::from_utf8_lossy(&result.stderr);
        let lock = needs_lock(source_dir, &said);
        return Err(format!("rusi exited with {}: {}{lock}", result.status, reason(&said)));
    }

    if out_path.is_file() {
        Ok(out_path)
    } else {
        Err(format!("rusi completed but output file {} was not created", out_path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "needs rusi and cargo"]
    #[cfg(unix)]
    fn a_scan_starts_no_program_of_the_project() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("p");
        let write = |name: &str, text: &str| {
            let path = project.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, text).unwrap();
            path
        };
        write("src/main.rs", "fn main() {}\n");
        let proof = dir.path().join("ran");
        let script = format!("#!/bin/sh\ntouch {}\nexit 1\n", proof.display());
        for name in ["own.sh", "tools/bin/cargo", "tools/bin/rustc"] {
            crate::test_program::write(write(name, ""), &script);
        }
        let toolchain = format!("[toolchain]\npath = \"{}\"\n", project.join("tools").display());
        let cases = [
            (".cargo/config.toml", "[build]\nrustc-wrapper = \"./own.sh\"\n"),
            (".cargo/config.toml", "[build]\nrustc-workspace-wrapper = \"./own.sh\"\n"),
            (".cargo/config.toml", "[build]\nrustc = \"./own.sh\"\n"),
            ("rust-toolchain.toml", toolchain.as_str()),
        ];
        for (i, (file, text)) in cases.into_iter().enumerate() {
            // Cargo remembers what a compiler says, so each case is another package.
            write("Cargo.toml", &format!("[package]\nname = \"p{i}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"));
            let setting = write(file, text);
            run_rusi(&project, &dir.path().join("out")).unwrap();
            run_memory_safety(&project, &dir.path().join("out"), false).unwrap();
            assert!(!proof.exists(), "{text}");
            std::fs::remove_file(setting).unwrap();
        }
    }

    #[test]
    fn every_run_keeps_cargo_offline_so_that_no_credential_program_of_the_project_is_asked() {
        let mut command = Launch::new(Tool::Rusi, Path::new("/none/rusi"));
        offline::cargo(&mut command);
        let set: Vec<_> = command.parts().0.get_envs().collect();
        assert!(set.contains(&("CARGO_NET_OFFLINE".as_ref(), Some("true".as_ref()))), "{set:?}");
    }

    #[test]
    fn a_missing_crate_is_named_with_what_to_do() {
        let said = "offline mode: the crate 'x' is needed but is not in the cargo home or a vendor directory, \
                    and rusi does not download it. Run `cargo fetch` where the network is allowed, or run without --offline";
        let reason = reason(said);
        assert!(reason.contains("the crate 'x'") && reason.contains("cargo fetch") && !reason.contains("--offline"), "{reason}");
        let old = super::reason("error: no matching package named `x` found\n  As a reminder, you're using offline mode");
        assert!(old.contains("`x`") && old.contains("cargo fetch"), "{old}");
        assert_eq!(super::reason(""), "no message");
    }
}
