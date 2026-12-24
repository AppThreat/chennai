use crate::shared::programs;
use crate::shared::run::{Errors, Launch, Tool};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const GOLEM_REPORT_FILENAME: &str = "golem-report.json";
pub const GOLEM_DATAFLOW_FILENAME: &str = "golem-dataflow.graphml";

/// Locate the `golem` binary. Checks, in order:
/// 1. `GOLEM_CMD` environment variable
/// 2. `golem` on PATH
pub fn find_golem() -> Result<PathBuf, String> {
    if let Some(path) = programs::given("GOLEM_CMD").or_else(|| programs::on_path("golem")) {
        return Ok(path);
    }

    Err("golem CLI not found. Set GOLEM_CMD or install cdxgen-plugins-bin which bundles golem.".to_string())
}

/// Path to the golem JSON report inside `source_dir`.
pub fn golem_report_path(source_dir: &Path) -> PathBuf {
    source_dir.join(GOLEM_REPORT_FILENAME)
}

#[allow(dead_code)]
pub fn golem_dataflow_path(source_dir: &Path) -> PathBuf {
    source_dir.join(GOLEM_DATAFLOW_FILENAME)
}

/// Whether the help that `bin` prints for `args` names `flag`. Each program is asked once in a run.
pub(crate) fn knows(tool: Tool, bin: &Path, args: &[&str], flag: &str) -> bool {
    static HELP: Mutex<BTreeMap<(PathBuf, String), String>> = Mutex::new(BTreeMap::new());
    let key = (bin.to_path_buf(), args.join(" "));
    let mut asked = HELP.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let help = match asked.get(&key) {
        Some(help) => help,
        None => {
            let Ok(o) = Launch::new(tool, bin).args(args).output() else { return false };
            let said = [o.stdout, o.stderr].map(|text| String::from_utf8_lossy(&text).into_owned()).concat();
            asked.entry(key).or_insert(said)
        }
    };
    help.contains(flag)
}

/// Keep Go from the network, whatever the settings of the user say. `GOPROXY=off` alone still lets it
/// fetch a module that `GOPRIVATE` names from its repository.
pub(crate) fn keep_go_offline(command: &mut Launch) {
    command.env("GOPROXY", "off").env("GOTOOLCHAIN", "local").env("GONOPROXY", "none").env("GOVCS", "*:off");
}

/// What golem says about a module that it could not read, or `None` for another diagnostic.
pub(crate) const MISSING_MODULE: &str = "missing-module";

/// Whether the report in `dir` was made without a module of the project, so that it is made again once
/// the module is there.
pub fn lacks_modules(dir: &Path) -> bool {
    let text = std::fs::read(dir.join(GOLEM_REPORT_FILENAME)).unwrap_or_default();
    let report: serde_json::Value = serde_json::from_slice(&text).unwrap_or_default();
    let mut diagnostics = report["diagnostics"].as_array().into_iter().flatten();
    diagnostics.any(|d| d["kind"] == MISSING_MODULE)
}

/// Why golem failed, from what it printed, with what to do about it.
fn failure(status: std::process::ExitStatus, said: &str) -> String {
    // Of a crash, the first line says what there is to say.
    let crash = said.lines().find(|l| l.starts_with("panic:"));
    let said = crash.unwrap_or(said).split_whitespace().collect::<Vec<_>>().join(" ");
    let remedy = if crash.is_some() {
        ". golem can crash when modules are missing from the module cache: run `go mod download` where the network \
         is allowed, then scan again"
    } else if said.contains("GOTOOLCHAIN=local") {
        ". Install that version of Go, because chennai downloads none"
    } else if said.contains("GOPROXY=off") || said.contains("offline") || said.contains("module cache") {
        ". Run `go mod download` where the network is allowed, then scan again"
    } else {
        ""
    };
    let said = crate::agent::markdown::visible(&crate::agent::markdown::clip(&said, 300));
    let colon = if said.is_empty() { "" } else { ": " };
    format!("golem exited with {status}{colon}{said}{remedy}")
}

/// Run golem analysis on `source_dir`, writing outputs into `out_dir`.
///
/// Invokes `golem analyze --dir <src> --dataflow all --include-all-flows --include-stdlib
/// --callgraph static --format json --out <report> --dataflow-graph-out <df-graphml>`.
/// `--dataflow all` produces the fullest data-flow output, while `--include-all-flows`
/// (plus `--include-stdlib`) forces golem to materialize concrete source→sink `slices`
/// instead of only inferring per-function summaries — without them the `slices` array is
/// empty. The call graph is embedded in the JSON report (golem has no separate call-graph
/// sidecar flag).
///
/// Nothing is downloaded. The report names each module that is not in the module cache.
pub fn run_golem(source_dir: &Path, out_dir: &Path) -> Result<PathBuf, String> {
    let golem_bin = find_golem()?;

    std::fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create output dir {}: {e}", out_dir.display()))?;
    let out_path = out_dir.join(GOLEM_REPORT_FILENAME);

    let df_path = out_dir.join(GOLEM_DATAFLOW_FILENAME);

    // Older versions do not know these flags.
    let help = ["analyze", "--help"];
    let memory = knows(Tool::Golem, &golem_bin, &help, "-memory-safety").then_some("--memory-safety");
    let offline = knows(Tool::Golem, &golem_bin, &help, "-offline").then_some("--offline");

    let mut command = Launch::new(Tool::Golem, &golem_bin);
    keep_go_offline(&mut command);
    let result = command
        .reads(source_dir)
        .writes(out_dir)
        .unfinished(&out_path)
        .unfinished(&df_path)
        .args(["analyze"].into_iter().chain(memory).chain(offline))
        .args([
            "--dir",
            &source_dir.to_string_lossy(),
            "--dataflow",
            "all",
            "--include-all-flows",
            "--include-stdlib",
            "--callgraph",
            "static",
            "--format",
            "json",
            "--out",
            &out_path.to_string_lossy(),
            "--dataflow-graph-out",
            &df_path.to_string_lossy(),
        ])
        .stdout(std::process::Stdio::null())
        .stderr(Errors::Piped)
        .output()
        .map_err(|e| format!("failed to execute golem: {e}"))?;

    if !crate::shared::screen_in_use() {
        let _ = std::io::stderr().write_all(&result.stderr);
    }
    if !result.status.success() {
        return Err(failure(result.status, &String::from_utf8_lossy(&result.stderr)));
    }

    if out_path.is_file() {
        Ok(out_path)
    } else {
        Err(format!("golem completed but output file {} was not created", out_path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_crash_of_golem_is_said_in_one_line_with_what_may_help() {
        use std::os::unix::process::ExitStatusExt;
        let status = std::process::ExitStatus::from_raw(2 << 8);
        let said = failure(status, "panic: runtime error: nil pointer dereference\n\ngoroutine 1 [running]:\nmain.main()\n");
        assert!(said.contains("nil pointer") && said.contains("go mod download") && !said.contains("goroutine"), "{said}");
    }

    #[test]
    fn test_find_golem_error_message() {
        let result = find_golem();
        if let Err(msg) = result {
            assert!(msg.contains("golem"))
        }
    }

    #[test]
    fn test_golem_report_path() {
        let dir = Path::new("/tmp/test-project");
        assert_eq!(golem_report_path(dir), dir.join("golem-report.json"));
        assert_eq!(golem_dataflow_path(dir), dir.join("golem-dataflow.graphml"));
    }
}
