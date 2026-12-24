use crate::shared::programs;
use crate::shared::run::{Launch, Tool};
use std::path::{Path, PathBuf};

pub const RUSI_REPORT_FILENAME: &str = "rusi-report.json";
pub const RUSI_CALLGRAPH_FILENAME: &str = "callgraph.graphml";
pub const RUSI_DATAFLOW_FILENAME: &str = "dataflow.graphml";

pub fn find_rusi() -> Result<PathBuf, String> {
    if let Some(path) = programs::given("RUSI_CMD").or_else(|| programs::on_path("rusi")) {
        return Ok(path);
    }

    Err("rusi CLI not found. Set RUSI_CMD or install cdxgen-plugins-bin which bundles rusi.".to_string())
}

pub fn rusi_report_path(source_dir: &Path) -> PathBuf {
    source_dir.join(RUSI_REPORT_FILENAME)
}

#[allow(dead_code)]
pub fn rusi_callgraph_path(source_dir: &Path) -> PathBuf {
    source_dir.join(RUSI_CALLGRAPH_FILENAME)
}

#[allow(dead_code)]
pub fn rusi_dataflow_path(source_dir: &Path) -> PathBuf {
    source_dir.join(RUSI_DATAFLOW_FILENAME)
}

/// Keep the settings for Cargo in a project from starting a program of the project. rusi starts Cargo in
/// the project, where `.cargo/config.toml` can name a compiler or a wrapper for it, and
/// `rust-toolchain.toml` a folder with another Cargo.
fn without_project_programs(command: &mut Launch, project: &Path) {
    command.env("RUSTC", "rustc").env("RUSTC_WRAPPER", "").env("RUSTC_WORKSPACE_WRAPPER", "");
    if std::env::var_os("RUSTUP_TOOLCHAIN").is_none()
        && let Some(rustup) = programs::on_path("rustup")
        && let Ok(shown) = Launch::new(Tool::Rustup, &rustup).args(["show", "active-toolchain"]).current_dir(std::env::temp_dir()).output()
        && let Some(name) = String::from_utf8_lossy(&shown.stdout).split_whitespace().next()
    {
        command.env("RUSTUP_TOOLCHAIN", name);
    }
    // A registry can have a program that knows its password. Offline, Cargo asks no registry.
    if names_a_credential_program(project) {
        command.env("CARGO_NET_OFFLINE", "true");
    }
}

fn names_a_credential_program(project: &Path) -> bool {
    let home = std::env::home_dir();
    let project = project.canonicalize().unwrap_or_else(|_| project.to_path_buf());
    let folders = project.ancestors().take_while(|dir| home.as_deref() != Some(dir));
    folders.flat_map(|dir| ["config.toml", "config"].map(|name| dir.join(".cargo").join(name))).any(|file| {
        // One file can include another one.
        file.symlink_metadata().is_ok()
            && std::fs::read_to_string(&file).map_or(true, |text| text.contains("credential") || text.contains("include"))
    })
}

/// The lock file that Cargo writes for a crate that has none, which is not left in the project.
struct LockFile(Option<PathBuf>);

impl Drop for LockFile {
    fn drop(&mut self) {
        if let Some(lock) = &self.0
            && lock.symlink_metadata().is_ok_and(|m| m.is_file())
        {
            let _ = std::fs::remove_file(lock);
        }
    }
}

/// Let Cargo write the lock file of a crate. safer-exec can only grant a file that is there, so it is
/// made first. A link is not followed.
fn writes_lock_file(command: &mut Launch, project: &Path) -> LockFile {
    let lock = project.join("Cargo.lock");
    if lock.is_symlink() {
        return LockFile(None);
    }
    let made = std::fs::File::create_new(&lock).is_ok();
    command.writes(&lock);
    if made {
        command.unfinished(&lock);
    }
    LockFile(made.then_some(lock))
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

/// The `target` folder of a crate, into which rusi lets the compiler write. One that was not there before
/// is removed again.
struct BuildFolder(Option<PathBuf>);

impl BuildFolder {
    fn of(project: &Path) -> BuildFolder {
        let target = project.join("target");
        // It has to be there to be opened to a program in a sandbox.
        BuildFolder(std::fs::create_dir(&target).is_ok().then_some(target))
    }
}

impl Drop for BuildFolder {
    fn drop(&mut self) {
        if let Some(target) = &self.0 {
            let _ = std::fs::remove_dir_all(target);
        }
    }
}

/// Look at the unsafe code of a crate. With `build` the compiler does it, which runs the build scripts and
/// macros of the project and of its dependencies.
pub fn run_memory_safety(source_dir: &Path, out_dir: &Path, build: bool) -> Result<(), String> {
    let out = out_dir.join(if build { COMPILED_MEMORY } else { SYNTAX_MEMORY });
    if out.symlink_metadata().is_ok() {
        std::fs::remove_file(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    }
    let mut command = Launch::new(if build { Tool::RusiBuild } else { Tool::Rusi }, &find_rusi()?);
    command.reads(source_dir).writes(out_dir);
    command.unfinished(&out);
    let _target = build.then(|| BuildFolder::of(source_dir));
    if build {
        command.writes(source_dir.join("target"));
    } else {
        without_project_programs(&mut command, source_dir);
    }
    let _lock = writes_lock_file(&mut command, source_dir);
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
    let lines: Vec<&str> = said.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let error = lines.iter().find(|l| l.starts_with("error")).or(lines.first()).unwrap_or(&"no message");
    Err(crate::agent::markdown::visible(error).chars().take(300).collect())
}

/// Run rusi against `source_dir`, writing the report and graph sidecars into `out_dir`.
pub fn run_rusi(source_dir: &Path, out_dir: &Path) -> Result<PathBuf, String> {
    let rusi_bin = find_rusi()?;

    std::fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create output dir {}: {e}", out_dir.display()))?;
    let out_path = out_dir.join(RUSI_REPORT_FILENAME);

    let cg_path = out_dir.join(RUSI_CALLGRAPH_FILENAME);
    let df_path = out_dir.join(RUSI_DATAFLOW_FILENAME);

    let mut command = Launch::new(Tool::Rusi, &rusi_bin);
    command.reads(source_dir).writes(out_dir);
    command.unfinished(&out_path).unfinished(&cg_path).unfinished(&df_path);
    without_project_programs(&mut command, source_dir);
    let _lock = writes_lock_file(&mut command, source_dir);
    let status = command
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
        .stderr(crate::shared::messages())
        .status()
        .map_err(|e| format!("failed to execute rusi: {e}"))?;

    if !status.success() {
        return Err(format!("rusi exited with {status}"));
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
        use std::os::unix::fs::PermissionsExt;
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
            std::fs::set_permissions(write(name, &script), std::fs::Permissions::from_mode(0o755)).unwrap();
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
    fn a_credential_program_is_noticed() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".cargo")).unwrap();
        let config = dir.path().join(".cargo/config.toml");
        std::fs::write(&config, "[net]\nretry = 1\n").unwrap();
        assert!(!names_a_credential_program(dir.path()));
        std::fs::write(&config, "[registries.x]\ncredential-provider = [\"./own.sh\"]\n").unwrap();
        assert!(names_a_credential_program(&dir.path().join("crates")) || names_a_credential_program(dir.path()));
    }
}
