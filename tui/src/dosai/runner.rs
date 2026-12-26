use crate::shared::programs;
use crate::shared::run::{Errors, Launch, Tool};
use std::path::{Path, PathBuf};

pub const DOSAI_DATAFLOWS_FILENAME: &str = "dosai-dataflows.json";
pub const DOSAI_METHODS_FILENAME: &str = "dosai-methods.json";
pub const DOSAI_CRYPTO_FILENAME: &str = "dosai-crypto.json";
/// Sources and sinks beside those of dosai. A call into a framework that was not restored does not bind,
/// so dosai knows it by its code only.
const PATTERNS: &str = include_str!("patterns.json");

/// Locate the `dosai` binary. Checks, in order:
/// 1. `DOSAI_CMD` environment variable
/// 2. `dosai` on PATH
/// 3. The plugins of cdxgen
pub fn find_dosai() -> Result<PathBuf, String> {
    let installed = || programs::on_path("dosai").or_else(|| programs::beside_cdxgen("dosai"));
    if let Some(path) = programs::given("DOSAI_CMD").or_else(installed) {
        return Ok(path);
    }

    Err("dosai CLI not found. Run `chennai setup`, or set DOSAI_CMD to a full release from https://github.com/owasp-dep-scan/dosai/releases".to_string())
}

/// Path to the dosai dataflows JSON report inside `source_dir`.
#[cfg(test)]
pub fn dosai_dataflows_path(source_dir: &Path) -> PathBuf {
    source_dir.join(DOSAI_DATAFLOWS_FILENAME)
}

/// Path to the dosai methods JSON report inside `source_dir`.
#[cfg(test)]
pub fn dosai_methods_path(source_dir: &Path) -> PathBuf {
    source_dir.join(DOSAI_METHODS_FILENAME)
}

/// Path to the dosai crypto JSON report inside `source_dir`.
#[cfg(test)]
pub fn dosai_crypto_path(source_dir: &Path) -> PathBuf {
    source_dir.join(DOSAI_CRYPTO_FILENAME)
}

/// Run dosai analysis on `source_dir`.
///
/// The `dataflows` subcommand is **required** — it produces the primary report.
/// The `methods` and `crypto` subcommands are **best-effort**: `dosai methods` can
/// abort when it cannot load an input's assemblies (e.g. a missing ASP.NET shared
/// framework), and that must not prevent the data-flow analysis from being used.
///
/// Invokes:
/// - `dosai dataflows --path <src> --pattern-packs all --patterns <file> --o <dataflows.json>` (required)
/// - `dosai methods --path <src> --o <methods.json>` (best-effort)
/// - `dosai crypto --path <src> --format dosai --o <crypto.json>` (best-effort)
///
/// Returns the list of output file paths that were successfully generated, with the
/// dataflows report guaranteed to be first.
pub fn run_dosai(source_dir: &Path, out_dir: &Path) -> Result<Vec<PathBuf>, String> {
    let _slot = crate::shared::slots::analyzer()?;
    let dosai_bin = find_dosai()?;

    std::fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create output dir {}: {e}", out_dir.display()))?;

    let df_path = out_dir.join(DOSAI_DATAFLOWS_FILENAME);
    let methods_path = out_dir.join(DOSAI_METHODS_FILENAME);
    let crypto_path = out_dir.join(DOSAI_CRYPTO_FILENAME);

    let mut outputs = Vec::new();

    // The patterns are written outside of the project, which could have put a link in their place.
    let work = crate::shared::run::temp_dir("dosai").map_err(|e| e.to_string())?;
    let patterns = work.path().join("patterns.json");
    std::fs::write(&patterns, PATTERNS).map_err(|e| format!("{}: {e}", patterns.display()))?;

    // 1. Dataflows (required).
    let (status, complaint) = Launch::new(Tool::Dosai, &dosai_bin)
        .reads(source_dir)
        .reads(work.path())
        .writes(out_dir)
        .unfinished(&df_path)
        .args([
            "dataflows",
            "--path",
            &source_dir.to_string_lossy(),
            "--pattern-packs",
            "all",
            "--patterns",
            &patterns.to_string_lossy(),
            "--o",
            &df_path.to_string_lossy(),
        ])
        .stdout(std::process::Stdio::null())
        .stderr(crate::shared::messages())
        .status_and_complaint()
        .map_err(|e| format!("failed to execute dosai dataflows: {e}"))?;

    if !status.success() {
        let why = complaint.map(|c| format!(": {c}")).unwrap_or_default();
        return Err(format!("dosai dataflows exited with {status}{why}"));
    }
    if !df_path.is_file() {
        return Err(format!(
            "dosai dataflows completed but output file {} was not created",
            df_path.display()
        ));
    }
    outputs.push(df_path);

    // 2. Methods (best-effort — failure is tolerated and logged).
    run_optional(&dosai_bin, source_dir, &["methods", "--path", &source_dir.to_string_lossy(), "--o", &methods_path.to_string_lossy()], &methods_path, "methods", &mut outputs);

    // 3. Crypto (best-effort).
    run_optional(&dosai_bin, source_dir, &["crypto", "--path", &source_dir.to_string_lossy(), "--format", "dosai", "--o", &crypto_path.to_string_lossy()], &crypto_path, "crypto", &mut outputs);

    Ok(outputs)
}

/// Run a best-effort dosai subcommand: if it exits non-zero or writes no file, log a
/// warning and continue. Successful outputs are appended to `outputs`.
fn run_optional(bin: &Path, source_dir: &Path, args: &[&str], out_path: &Path, label: &str, outputs: &mut Vec<PathBuf>) {
    match Launch::new(Tool::Dosai, bin)
        .reads(source_dir)
        .writes(out_path.parent().unwrap_or(Path::new(".")))
        .unfinished(out_path)
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(Errors::Null)
        .status()
    {
        Ok(status) if status.success() && out_path.is_file() => {
            outputs.push(out_path.to_path_buf());
        }
        Ok(status) => {
            crate::shared::remark(&format!("dosai {label} did not produce usable output (exit {status}); continuing with dataflows only."));
        }
        Err(e) => {
            crate::shared::remark(&format!("dosai {label} could not be executed ({e}); continuing with dataflows only."));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_find_dosai_error_message() {
        let result = find_dosai();
        if let Err(msg) = result {
            assert!(msg.contains("dosai"))
        }
    }

    #[test]
    fn the_patterns_are_json_with_sources_and_sinks() {
        let patterns: serde_json::Value = serde_json::from_str(PATTERNS).unwrap();
        for key in ["Sources", "Sinks"] {
            assert!(patterns[key].as_array().unwrap().iter().all(|p| p["Category"].is_string()), "{key}");
        }
    }

    #[test]
    fn test_dosai_report_paths() {
        let dir = Path::new("/tmp/test-project");
        assert_eq!(dosai_dataflows_path(dir), dir.join("dosai-dataflows.json"));
        assert_eq!(dosai_methods_path(dir), dir.join("dosai-methods.json"));
        assert_eq!(dosai_crypto_path(dir), dir.join("dosai-crypto.json"));
    }
}
