//! chennai against an engine of the sandbox that is too old, refuses, dies or does not say how a run
//! ended. A script stands in for safer-exec-rt, so these tests run without it.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Answers as the engine does, in the way that the file `variant` names. A run of golem leaves a
/// report that is cut short, and what was asked is kept for the test.
const ENGINE: &str = r#"#!/bin/sh
B='@BENCH@'
V=$(cat "$B/variant")
if [ "$1" = --describe ]; then
    case $V in
        old) echo '{"version":"1.4.5","contracts":[1],"features":["config-file","report-file"]}' ;;
        garbage) echo 'invalid config' >&2; exit 1 ;;
        *) echo '{"version":"9.9.9","contracts":[1,2],"features":["config-file","report-file"]}' ;;
    esac
    exit 0
fi
file=${1#--config-file=}
field() { sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p" "$file"; }
report=$(field reportFile)
say() { printf '%s\n' "$1" >> "$report"; }
end() { say "{\"exit\":{\"by\":\"$1\",\"code\":$2,\"signal\":null,\"timedOut\":false}}"; exit "$2"; }
full='{"isolation":{"level":"full","missing":[],"notes":[]}}'
say '{"report":2,"engine":"9.9.9"}'
case $(field cmd) in
    */true) say "$full"; end command 0 ;;
    */golem) ;;
    *) say "$full"; end command 1 ;;
esac
cp "$file" "$B/config.json"
ls -ld "$file" "$report" "$(dirname "$file")" > "$B/modes"
out=$(sed -n 's/.*"--out","\([^"]*\)".*/\1/p' "$file")
[ -n "$out" ] && echo '{' > "$out"
case $V in
    refuses) say '{"message":{"level":"error","text":"strict mode: not here"}}'; end engine 125 ;;
    killed) say "$full"; kill -9 $$ ;;
    silent) say "$full"; exit 0 ;;
    garbled) say "$full"; say 'not a record'; end command 0 ;;
    reduced) say '{"isolation":{"level":"reduced","missing":["namespaces"],"notes":[]}}'; end command 0 ;;
    fails) say "$full"; echo 'golem: no packages' >&2; end command 125 ;;
esac
"#;

struct Bench {
    dir: tempfile::TempDir,
}

impl Bench {
    fn new(variant: &str) -> Bench {
        let bench = Bench { dir: tempfile::tempdir().unwrap() };
        for name in ["tools", "project", "tmp", "home"] {
            std::fs::create_dir(bench.path(name)).unwrap();
        }
        std::fs::write(bench.path("variant"), variant).unwrap();
        std::fs::write(bench.path("project/go.mod"), "module example\n").unwrap();
        std::fs::write(bench.path("project/main.go"), "package main\n\nfunc main() {}\n").unwrap();
        let text = ENGINE.replace("@BENCH@", &bench.dir.path().display().to_string());
        bench.program("safer-exec-rt", &text);
        bench.program("golem", &format!("#!/bin/sh\n: > '{}'\nexit 1\n", bench.path("ran").display()));
        bench
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn program(&self, name: &str, text: &str) {
        let path = self.path("tools").join(name);
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// Scan the project, and return what was said.
    fn scan(&self, mode: &str) -> String {
        let output = Command::new(env!("CARGO_BIN_EXE_chennai"))
            .args(["scan", "project", "--sandbox", mode])
            .current_dir(self.dir.path())
            .env("TMPDIR", self.path("tmp"))
            .env("HOME", self.path("home"))
            .env("PATH", format!("{}:/usr/bin:/bin", self.path("tools").display()))
            .env("GOLEM_CMD", self.path("tools/golem"))
            .env("SAFER_EXEC_RT_CMD", self.path("tools/safer-exec-rt"))
            .env_remove("SAFER_EXEC_CMD")
            .env_remove("CHENNAI_SANDBOX")
            .env_remove("CHENNAI_STATE_KEY_FILE")
            .env_remove("XDG_CONFIG_HOME")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        format!("{}\n{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr))
    }

    fn left_report(&self) -> bool {
        self.path("project/.chen/chennai-reports/golem-report.json").exists()
    }

    /// The files of runs that are still there.
    fn left_of_runs(&self) -> Vec<PathBuf> {
        fn walk(dir: &Path, found: &mut Vec<PathBuf>) {
            for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                match entry.file_type() {
                    Ok(kind) if kind.is_dir() => walk(&entry.path(), found),
                    _ => found.extend(
                        ["config.json", "report.jsonl"].contains(&entry.file_name().to_str().unwrap_or("")).then(|| entry.path()),
                    ),
                }
            }
        }
        let mut found = Vec::new();
        walk(&self.path("tmp"), &mut found);
        found
    }
}

#[test]
fn under_require_nothing_runs_without_an_engine_of_contract_2() {
    for variant in ["old", "garbage"] {
        let bench = Bench::new(variant);
        let said = bench.scan("require");
        assert!(said.contains("contract 2") && said.contains("chennai setup"), "{variant}: {said}");
        assert!(!bench.path("ran").exists() && !bench.path("config.json").exists(), "{variant}: {said}");
        // With auto the tool runs without a sandbox, which is said.
        let said = bench.scan("auto");
        assert!(said.contains("without a sandbox") && bench.path("ran").exists(), "{variant}: {said}");
    }
}

#[test]
fn a_run_that_the_engine_did_not_see_through_has_no_result() {
    for (variant, sign) in [
        ("refuses", "strict mode: not here"),
        ("killed", "without saying how the run ended"),
        ("silent", "without saying how the run ended"),
        ("garbled", "cannot be read"),
        ("reduced", "less than the full sandbox"),
    ] {
        let bench = Bench::new(variant);
        let said = bench.scan("require");
        assert!(said.contains("safer-exec-rt") && said.contains(sign), "{variant}: {said}");
        assert!(!bench.left_report(), "{variant}: a report that was cut short is left: {said}");
        assert!(bench.left_of_runs().is_empty(), "{variant}: {:?}", bench.left_of_runs());
    }
}

#[test]
fn a_failure_of_the_tool_is_told_as_its_own_and_its_run_is_private() {
    let bench = Bench::new("fails");
    let said = bench.scan("require");
    assert!(said.contains("golem: no packages") || said.contains("125"), "{said}");
    assert!(!said.contains("there is no result of"), "{said}");
    let modes = std::fs::read_to_string(bench.path("modes")).unwrap();
    let modes: Vec<&str> = modes.lines().filter_map(|l| l.get(..10)).collect();
    assert_eq!(modes, ["drwx------", "-rw-------", "-rw-------"]);
    let config: serde_json::Value = serde_json::from_slice(&std::fs::read(bench.path("config.json")).unwrap()).unwrap();
    assert_eq!((&config["contract"], &config["strict"], &config["disableNetwork"]), (&2.into(), &true.into(), &true.into()));
    assert!(!Path::new(config["reportFile"].as_str().unwrap()).exists());
    assert!(bench.left_of_runs().is_empty(), "{:?}", bench.left_of_runs());
}
