//! Running the rules of `cdx-audit` on saved BOMs. The tool reads the files and makes no requests.

use crate::shared::programs;
use crate::shared::run::{self, Errors, Launch, Tool};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

pub const AUDIT_FILE: &str = "chennai.cdx-audit.json";
/// The BOM that chennai makes with the AI type of cdxgen.
pub const AI_BOM: &str = "sbom-ai.cdx.json";
pub const PQC_FILE: &str = "chennai.cdx-audit-pqc.json";
const TIME_LIMIT: Duration = Duration::from_secs(120);

/// Audit `boms` and write the results to `reports`. Results of an earlier run are replaced, so that
/// none outlives the BOM it is about. The error says why there are no results.
pub fn run_rules(boms: &[PathBuf], reports: &Path) -> Result<(), String> {
    for name in [AUDIT_FILE, PQC_FILE] {
        let _ = std::fs::remove_file(reports.join(name));
    }
    if boms.is_empty() {
        return Err("there is no BOM to audit".into());
    }
    let command = programs::given("CDX_AUDIT_CMD")
        .or_else(|| programs::on_path("cdx-audit"))
        .ok_or("cdx-audit was not found; it comes with cdxgen")?;
    let gather = run::temp_dir("audit").map_err(|e| e.to_string())?;
    for (index, bom) in boms.iter().enumerate() {
        std::fs::copy(bom, gather.path().join(format!("{index}.cdx.json"))).map_err(|e| e.to_string())?;
    }
    // The post-quantum rules are off unless they are asked for, and then only they run.
    for (name, categories) in [(AUDIT_FILE, None), (PQC_FILE, Some("cbom-pqc"))] {
        let mut child = Launch::new(Tool::CdxAudit, &command);
        child
            .reads(gather.path())
            .writes(reports)
            .arg("--bom-dir")
            .arg(gather.path())
            .args(["--direct-bom-audit", "--offline", "--no-ai-provenance", "--report", "json"])
            .arg("--report-file")
            .arg(reports.join(name))
            .unfinished(reports.join(name))
            .current_dir(gather.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Errors::Null);
        if let Some(categories) = categories {
            child.args(["--categories", categories]);
        }
        let mut child = child.spawn().map_err(|e| format!("cdx-audit did not start: {e}"))?;
        let started = Instant::now();
        loop {
            match child.try_wait() {
                // Exit code 3 says that there are findings. The report itself is checked on reading.
                Ok(Some(_)) => break,
                Ok(None) if started.elapsed() < TIME_LIMIT => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Ok(None) => {
                    child.kill();
                    return Err("cdx-audit did not finish in time".into());
                }
                Err(e) => return Err(format!("cdx-audit did not finish: {e}")),
            }
        }
        if !reports.join(name).is_file() {
            return Err("cdx-audit failed and wrote no results".into());
        }
    }
    Ok(())
}
