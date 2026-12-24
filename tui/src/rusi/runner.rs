use crate::shared::programs;
use std::path::{Path, PathBuf};
use std::process::Command;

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

/// What the compiler shows about unsafe code, and what the syntax alone shows.
const COMPILED_MEMORY: &str = "rusi-memory-safety-compiled.json";
const SYNTAX_MEMORY: &str = "rusi-memory-safety.json";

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

/// Look at the unsafe code of a crate. With `build` the compiler does it, which runs the build scripts and
/// macros of the project and of its dependencies.
pub fn run_memory_safety(source_dir: &Path, out_dir: &Path, build: bool) -> Result<(), String> {
    let out = out_dir.join(if build { COMPILED_MEMORY } else { SYNTAX_MEMORY });
    if out.symlink_metadata().is_ok() {
        std::fs::remove_file(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    }
    let result = Command::new(find_rusi()?)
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

    let status = Command::new(&rusi_bin)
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

