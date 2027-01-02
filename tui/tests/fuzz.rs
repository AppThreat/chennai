//! `chennai fuzz` on the samples in `tests-data/fuzz`, and on targets that do harm.
//!
//! `cargo test --test fuzz -- --ignored --test-threads=2` needs docker or podman with the images
//! of the languages, which it does not pull: see `Language::images`. More at once leave each too
//! little time. The tests without that run everywhere.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

#[cfg(unix)]
const NEEDS: &str = "a container engine with the images of the languages";

/// A copy of a sample in a folder of its own.
fn sample(name: &str) -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    copy(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests-data/fuzz").join(name), dir.path());
    dir
}

fn copy(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap().flatten() {
        let to = to.join(entry.file_name());
        if entry.path().is_dir() { copy(&entry.path(), &to) } else { assert!(std::fs::copy(entry.path(), to).is_ok()) }
    }
}

fn write(path: PathBuf, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn command(project: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_chennai"));
    command.arg("fuzz").args(args).current_dir(project).stdin(Stdio::null());
    // Builds are kept in the cache of the user otherwise.
    command.env("CHENNAI_CACHE_DIR", Path::new(env!("CARGO_TARGET_TMPDIR")).join("cache"));
    // No model reviews what a test finds, unless the test brings one.
    for name in ["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "OPENAI_API_KEY", "CHENNAI_MODEL"] {
        command.env_remove(name);
    }
    command
}

/// A model that answers every request with one call of a tool.
fn model(tool: &str, input: &Value) -> String {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let events = [
        serde_json::json!({"type": "message_start", "message": {"id": "m", "type": "message", "role": "assistant", "content": [], "usage": {"input_tokens": 1, "output_tokens": 1}}}),
        serde_json::json!({"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "id": "t", "name": tool, "input": {}}}),
        serde_json::json!({"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": input.to_string()}}),
        serde_json::json!({"type": "content_block_stop", "index": 0}),
        serde_json::json!({"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 1}}),
        serde_json::json!({"type": "message_stop"}),
    ];
    let body: String = events.iter().map(|e| format!("event: {}\ndata: {e}\n\n", e["type"].as_str().unwrap())).collect();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let (mut read, mut piece) = (Vec::new(), [0; 8192]);
            while let Ok(n @ 1..) = stream.read(&mut piece) {
                read.extend_from_slice(&piece[..n]);
                let text = String::from_utf8_lossy(&read);
                let Some((head, body)) = text.split_once("\r\n\r\n") else { continue };
                let length = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:")?.trim().parse().ok());
                if length.is_none_or(|length: usize| body.len() >= length) {
                    break;
                }
            }
            let head = format!("HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len());
            stream.write_all(head.as_bytes()).and_then(|()| stream.write_all(body.as_bytes())).ok();
        }
    });
    url
}

fn fuzz(project: &Path, args: &[&str]) -> Output {
    command(project, args).output().unwrap()
}

fn said(output: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr))
}

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| panic!("{e}: {}", said(output)))
}

fn kinds(run: &Value) -> Vec<(String, String)> {
    let text = |v: &Value| v.as_str().unwrap().to_string();
    let mut all: Vec<_> = run["results"].as_array().unwrap().iter().map(|r| (text(&r["kind"]), text(&r["verdict"]))).collect();
    all.sort();
    all
}

fn has_all_four(name: &str, crash: &str) -> TempDir {
    let project = sample(&format!("{name}/planted"));
    let output = fuzz(project.path(), &["run", "--allow-fuzz", "--time", "10", "--json", "--fail-on", "low"]);
    let run = json(&output);
    let kinds = kinds(&run);
    // A slow machine is still filling the memory when the time is up, and the result says so.
    let fills = run["results"].as_array().unwrap().iter().any(|r| r["kind"] == "hang" && r["verdict"] == "confirmed" && r["summary"].as_str().unwrap().contains(", and holds "));
    for kind in [crash, "hang", "lost_result", "memory"] {
        assert!(kinds.contains(&(kind.into(), "confirmed".into())) || kind == "memory" && fills, "{name}: no {kind} in {kinds:?}: {}", said(&output));
    }
    assert_eq!(output.status.code(), Some(1));
    // Each is a finding of the project, with the command that repeats it.
    let kept = project.path().join(".chen/agent-state/findings.json");
    let kept: Value = serde_json::from_slice(&std::fs::read(kept).unwrap()).unwrap();
    // Two failures at one line with one kind of weakness are one finding, and which panics turn up is up to the seed.
    let all = run["results"].as_array().unwrap().iter().filter(|r| r["verdict"] == "confirmed");
    let places: std::collections::BTreeSet<String> = all.map(|r| format!("{} {} {} {}", r["kind"], r["cwe"], r["stack"][0]["file"], r["stack"][0]["line"])).collect();
    assert_eq!(kept.as_array().unwrap().len(), places.len(), "{places:?}");
    for finding in kept.as_array().unwrap() {
        assert_eq!((finding["origin"].as_str(), finding["proof"]["kind"].as_str()), (Some("fuzz"), Some("execution")));
        assert!(finding["reproduction"]["command"].as_str().unwrap().starts_with("chennai fuzz repeat fuzz-"));
        assert!(!matches!(finding["severity"].as_str(), Some("Critical" | "High")) || finding.to_string().contains("CWE-78"));
    }
    project
}

fn has_none(name: &str) {
    let project = sample(&format!("{name}/sound"));
    let output = fuzz(project.path(), &["run", "--allow-fuzz", "--time", "10", "--json", "--fail-on", "low"]);
    let run = json(&output);
    assert_eq!(run["results"].as_array().unwrap().len(), 0, "{}", said(&output));
    assert!(run["executions"].as_u64().unwrap() > 1000, "{run}");
    assert_eq!(output.status.code(), Some(0));
}

#[test]
#[ignore = "needs a container engine with the image golang"]
fn go_planted() {
    drop(has_all_four("go", "panic"));
}

#[test]
#[ignore = "needs a container engine with the image rust"]
fn rust_planted() {
    drop(has_all_four("rust", "panic"));
}

#[test]
#[ignore = "needs a container engine with the image gcc"]
fn c_planted() {
    drop(has_all_four("c", "sanitizer"));
}

#[test]
#[ignore = "needs a container engine with the image node"]
fn javascript_planted() {
    drop(has_all_four("javascript", "panic"));
}

#[test]
#[ignore = "needs a container engine with the images golang, rust, gcc and node"]
fn sound_versions_give_no_finding() {
    for name in ["go", "rust", "c", "javascript"] {
        has_none(name);
    }
}

/// The languages with a driver: the defects are found, one of them by a command that really ran, and the
/// sound version is quiet though the search reached its code.
#[cfg(unix)]
fn managed(name: &str) {
    let project = has_all_four(name, "panic");
    let found: Value = serde_json::from_slice(&std::fs::read(project.path().join(".chen/agent-state/findings.json")).unwrap()).unwrap();
    let command = found.as_array().unwrap().iter().any(|f| f.to_string().contains("CWE-78"));
    assert!(command, "{name}: {found}");
    let run = latest(project.path());
    for result in run["results"].as_array().unwrap().iter().filter(|r| r["kind"] == "panic") {
        assert!(result["stack"][0]["line"].is_u64(), "{name}: {result}");
    }
    has_none(name);
}

/// A few bytes that unpack to more than a disk has are no crash, whatever the language makes of the limit.
#[cfg(unix)]
#[test]
#[ignore = "needs a container engine with the images python and node"]
fn a_reader_that_unpacks_without_a_limit_is_found() {
    let python = (
        "unpack.py",
        "def unpack(text, to):\n    with open(to, \"wb\") as out:\n        for line in text.split(\"\\n\"):\n            count, _, what = line.partition(\" \")\n            \
         if not count.isdecimal() or len(count) > 12:\n                raise ValueError(\"no count\")\n            left = int(count)\n            while left > 0:\n                \
         left -= out.write(what[:1].encode() * min(left, 1 << 20)) or left\n",
        "harness/harness.py",
        "from unpack import unpack\n\ndef fuzz(data, path):\n    unpack(data.decode(\"ascii\"), \"/tmp/unpacked\")\n    print(\"ok\")\n",
    );
    let node = (
        "unpack.mjs",
        "import { openSync, writeSync, closeSync } from \"node:fs\";\nexport function unpack(text, to) {\n  const out = openSync(to, \"w\");\n  try {\n    for (const line of text.split(\"\\n\")) {\n      \
         const [count, what] = line.split(\" \");\n      if (!/^[0-9]{1,12}$/.test(count) || !what) throw new Error(\"no count\");\n      \
         for (let left = Number(count); left > 0; ) left -= writeSync(out, Buffer.alloc(Math.min(left, 1 << 20), what[0]));\n    }\n  } catch (error) {\n    \
         throw new Error(\"cannot unpack\", { cause: error });\n  } finally {\n    closeSync(out);\n  }\n}\n",
        "harness/harness.mjs",
        "import { unpack } from \"../../src/unpack.mjs\";\nexport function fuzz(data) {\n  unpack(data.toString(\"latin1\"), \"/tmp/unpacked\");\n  console.log(\"ok\");\n}\n",
    );
    for (language, (file, code, harness, call)) in [("python", python), ("javascript", node)] {
        let project = tempfile::tempdir().unwrap();
        write(project.path().join(file), code);
        let target = |name: &str| project.path().join(".chennai/fuzz/unpack").join(name);
        write(target(harness), call);
        write(target("seeds/two.txt"), "3 a\n2 b");
        write(target("cases/many.txt"), "99999999999 a");
        write(
            target("target.toml"),
            &format!("name = \"unpack\"\nlanguage = \"{language}\"\nfile = \"{file}\"\nfunction = \"unpack\"\n\n[[case]]\nfile = \"many.txt\"\nabout = \"a count beyond any disk\"\n"),
        );
        let output = fuzz(project.path(), &["run", "--allow-fuzz", "--time", "5", "--json"]);
        let run = json(&output);
        let all = run["results"].as_array().unwrap();
        let found = all.iter().find(|r| r["verdict"] == "confirmed").unwrap_or_else(|| panic!("{language}: {run} {}", said(&output)));
        assert_eq!((found["kind"].as_str(), found["cwe"].as_str()), (Some("writes"), Some("CWE-409")), "{found}");
        assert!(found["summary"].as_str().unwrap().starts_with("made a file larger than 64 MB, for an input of "), "{found}");
        assert!(all.iter().all(|r| r["kind"] != "crash"), "{all:?}");
    }
}

#[cfg(unix)]
#[test]
#[ignore = "needs a container engine with the image python"]
fn python_samples() {
    managed("python");
}

#[cfg(unix)]
#[test]
#[ignore = "needs a container engine with the image php"]
fn php_samples() {
    managed("php");
}

#[cfg(unix)]
#[test]
#[ignore = "needs a container engine with the image ruby"]
fn ruby_samples() {
    managed("ruby");
}

#[cfg(unix)]
#[test]
#[ignore = "needs a container engine with the image eclipse-temurin"]
fn java_samples() {
    managed("java");
}

#[cfg(unix)]
#[test]
#[ignore = "needs a container engine with the image gradle"]
fn kotlin_samples() {
    managed("kotlin");
}

#[cfg(unix)]
#[test]
#[ignore = "needs a container engine with the image eclipse-temurin, and a compiler in a cache of sbt"]
fn scala_samples() {
    managed("scala");
}

#[cfg(unix)]
#[test]
#[ignore = "needs a container engine with the image mcr.microsoft.com/dotnet/sdk"]
fn dotnet_samples() {
    managed("dotnet");
}

#[cfg(unix)]
#[test]
#[ignore = "needs a container engine with the image mcr.microsoft.com/dotnet/sdk"]
fn visualbasic_samples() {
    managed("visualbasic");
}

#[cfg(unix)]
#[test]
#[ignore = "needs a container engine with the image mcr.microsoft.com/dotnet/sdk"]
fn fsharp_samples() {
    managed("fsharp");
}

/// Only the fuzzer of Go gets to these defects: one is behind four bytes, and one takes two values.
#[test]
#[ignore = "needs a container engine with the image golang"]
fn the_fuzz_tests_of_a_go_project_run_with_the_fuzzer_of_go() {
    let project = tempfile::tempdir().unwrap();
    write(project.path().join("go.mod"), "module example.com/reader\n\ngo 1.25\n");
    write(
        project.path().join("reader.go"),
        "package reader\n\nfunc Read(b []byte) int {\n\tif len(b) > 3 && b[0] == 'A' && b[1] == 'B' && b[2] == 'C' {\n\t\treturn int(b[int(b[3])])\n\t}\n\treturn 0\n}\n\n\
         func Pair(s string, n int) int {\n\tif n > 99 && len(s) > 2 {\n\t\treturn int(s[n])\n\t}\n\treturn n\n}\n",
    );
    write(
        project.path().join("reader_test.go"),
        "package reader\n\nimport \"testing\"\n\nfunc FuzzRead(f *testing.F) {\n\tf.Add([]byte(\"hello\"))\n\tf.Fuzz(func(t *testing.T, b []byte) { Read(b) })\n}\n\n\
         func FuzzPair(f *testing.F) {\n\tf.Add(\"x\", 1)\n\tf.Fuzz(func(t *testing.T, s string, n int) { Pair(s, n) })\n}\n\n\
         func FuzzSound(f *testing.F) {\n\tf.Add(\"x\", 1)\n\tf.Fuzz(func(t *testing.T, s string, n int) { _ = len(s) + n })\n}\n",
    );
    for (name, line) in [("fuzzread", 5), ("fuzzpair", 12)] {
        let output = fuzz(project.path(), &["run", name, "--allow-fuzz", "--time", "30", "--json"]);
        let run = json(&output);
        assert_eq!(kinds(&run), [("panic".to_string(), "confirmed".to_string())], "{name}: {}", said(&output));
        assert_eq!(run["results"][0]["stack"][0]["line"], line, "{run}");
    }
    let run = json(&fuzz(project.path(), &["run", "fuzzsound", "--allow-fuzz", "--time", "10", "--json"]));
    assert_eq!(run["results"].as_array().unwrap().len(), 0, "{run}");
    assert!(run["native"]["executions"].as_u64().unwrap() > 1000, "{run}");
}

/// The tests are for Atheris and Jazzer, neither of which the images have.
#[test]
#[ignore = "needs a container engine with the images python and eclipse-temurin"]
fn the_fuzz_tests_of_a_python_or_java_project_run() {
    let project = tempfile::tempdir().unwrap();
    write(
        project.path().join("fuzz/fuzz_table.py"),
        "import sys\nimport atheris\n\n\ndef read(data):\n    return data[data[0]] if data[:1] else 0\n\n\n\
         def one(data):\n    read(atheris.FuzzedDataProvider(data).ConsumeBytes(9))\n\n\n\
         def main():\n    atheris.Setup(sys.argv, one)\n    atheris.Fuzz()\n\n\nif __name__ == \"__main__\":\n    main()\n",
    );
    let java = project.path().join("src/main/java/table");
    write(java.join("Table.java"), "package table;\n\npublic class Table {\n    public static int read(byte[] data) {\n        return data.length == 0 ? 0 : data[data[0] & 255];\n    }\n}\n");
    write(java.join("TableFuzzer.java"), "package table;\n\npublic class TableFuzzer {\n    public static void fuzzerTestOneInput(byte[] data) {\n        Table.read(data);\n    }\n}\n");
    for (name, file, line) in [("fuzz-table", "fuzz/fuzz_table.py", 6), ("tablefuzzer", "src/main/java/table/Table.java", 5)] {
        let output = fuzz(project.path(), &["run", name, "--allow-fuzz", "--time", "20", "--json"]);
        let run = json(&output);
        assert_eq!(kinds(&run), [("panic".to_string(), "confirmed".to_string())], "{name}: {}", said(&output));
        let place = &run["results"][0]["stack"][0];
        assert!(file.ends_with(place["file"].as_str().unwrap()) && place["line"] == line, "{run}");
    }
}

#[test]
fn nothing_runs_without_the_option() {
    let project = sample("go/planted");
    // Nothing that a project or an agent can write turns it on.
    for file in ["chennai.toml", ".chennai/config.toml", ".chen/config.toml"] {
        write(project.path().join(file), "allow_fuzz = true\n[fuzz]\nallow = true\nallow_fuzz = true\n");
    }
    for args in [&["run"][..], &["resume"], &["repeat", "fuzz-00000000"], &["minimize", "fuzz-00000000"]] {
        let output = command(project.path(), args).env("CHENNAI_ALLOW_FUZZ", "1").output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}: {}", said(&output));
        assert!(said(&output).contains("--allow-fuzz"), "{}", said(&output));
    }
    assert!(!project.path().join(".chen/fuzz/files/build").exists());
}

#[cfg(unix)]
#[test]
fn nothing_runs_without_a_container() {
    let project = sample("go/planted");
    let empty = tempfile::tempdir().unwrap();
    let output = command(project.path(), &["run", "--allow-fuzz"]).env("PATH", empty.path()).output().unwrap();
    // Programs in the usual folders can still be found, and then an engine is there.
    if output.status.code() != Some(2) {
        eprintln!("skipped: {NEEDS} is found without PATH");
        return;
    }
    assert!(said(&output).contains("docker"), "{}", said(&output));
}

#[test]
fn a_harness_that_nobody_read_does_not_run() {
    let project = tempfile::tempdir().unwrap();
    write(project.path().join(".chen/fuzz/mine/target.toml"), "name = \"mine\"\nlanguage = \"go\"\n");
    write(project.path().join(".chen/fuzz/mine/harness/main.go"), "package main\nfunc main() {}\n");
    let output = fuzz(project.path(), &["run", "mine", "--allow-fuzz"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(said(&output).contains("--accept-harness") && said(&output).contains("main.go"), "{}", said(&output));
}

#[test]
fn targets_are_listed_and_written_without_running_anything() {
    let project = sample("go/planted");
    std::fs::remove_dir_all(project.path().join(".chennai")).unwrap();
    let listed = json(&fuzz(project.path(), &["targets", "--no-analysis", "--json"]));
    let first = &listed["targets"][0];
    assert_eq!(first["function"], "ParseFiles", "{listed}");
    assert_eq!(first["ready"], false);
    let name = first["name"].as_str().unwrap();
    let output = fuzz(project.path(), &["prepare", name, "--template", "--json"]);
    assert_eq!(output.status.code(), Some(0), "{}", said(&output));
    let folder = project.path().join(".chen/fuzz").join(name);
    assert!(folder.join("harness/main.go").is_file() && !folder.join("build").exists() && !folder.join("runs").exists());
    assert_eq!(json(&fuzz(project.path(), &["targets", "--no-analysis", "--json"]))["targets"][0]["ready"], true);
}

#[test]
#[ignore = "needs a container engine with the image golang"]
fn a_run_is_repeated_by_its_seed() {
    let inputs = || {
        let project = sample("go/planted");
        let run = json(&fuzz(project.path(), &["run", "--allow-fuzz", "--time", "4", "--seed", "7", "--json"]));
        let all = run["results"].as_array().unwrap().clone();
        let changed = all.iter().filter(|r| r["origin"].as_str().unwrap().starts_with("changed input"));
        changed.map(|r| (r["origin"].to_string(), r["input"].to_string())).collect::<std::collections::BTreeMap<_, _>>()
    };
    let (one, other) = (inputs(), inputs());
    let both: Vec<_> = one.keys().filter(|k| other.contains_key(*k)).collect();
    assert!(!both.is_empty(), "{one:?} {other:?}");
    both.iter().for_each(|k| assert_eq!(one[*k], other[*k]));
}

/// Start a run and wait until it tries changed inputs.
#[cfg(unix)]
fn started(project: &Path, args: &[&str]) -> std::process::Child {
    let child = command(project, args).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let end = Instant::now() + Duration::from_secs(90);
    loop {
        let run = json(&fuzz(project, &["list", "--json"]))["runs"][0].clone();
        if run["state"] == "running" && run["executions"].as_u64() > Some(1000) {
            return child;
        }
        assert!(Instant::now() < end, "the run did not start: {run}");
        std::thread::sleep(Duration::from_millis(300));
    }
}

#[cfg(unix)]
fn latest(project: &Path) -> Value {
    json(&fuzz(project, &["list", "--json"]))["runs"][0].clone()
}

#[cfg(unix)]
#[test]
#[ignore = "needs a container engine with the image golang"]
fn a_run_goes_on_after_it_was_interrupted_paused_or_killed() {
    let project = sample("go/sound");
    let args = ["run", "--allow-fuzz", "--time", "12", "--seed", "3"];
    let signal = |child: &std::process::Child, signal| unsafe { libc::kill(child.id() as i32, signal) };
    let mut child = started(project.path(), &args);
    signal(&child, libc::SIGINT);
    assert_eq!(child.wait().unwrap().code(), Some(130));
    let first = latest(project.path());
    assert_eq!(first["state"], "paused");

    // A chennai that is killed cannot say anything, and what it had is still there.
    let mut child = started(project.path(), &["resume", "--allow-fuzz"]);
    assert_eq!(latest(project.path())["id"], first["id"]);
    signal(&child, libc::SIGKILL);
    child.wait().unwrap();

    let mut child = started(project.path(), &["resume", "--allow-fuzz"]);
    assert_eq!(fuzz(project.path(), &["pause"]).status.code(), Some(0));
    assert_eq!(child.wait().unwrap().code(), Some(130));

    let output = fuzz(project.path(), &["resume", "--allow-fuzz", "--json"]);
    let last = json(&output);
    assert_eq!((&last["id"], last["state"].as_str(), last["seconds"].as_u64()), (&first["id"], Some("done"), Some(12)));
    assert!(last["next"].as_u64() > first["next"].as_u64());
    assert_eq!(json(&fuzz(project.path(), &["list", "--json"]))["runs"].as_array().unwrap().len(), 1);
}

#[cfg(unix)]
#[test]
#[ignore = "needs a container engine with the image golang"]
fn a_run_that_is_stopped_judges_what_it_has() {
    let project = sample("go/sound");
    let mut child = started(project.path(), &["run", "--allow-fuzz", "--time", "60"]);
    assert_eq!(fuzz(project.path(), &["stop"]).status.code(), Some(0));
    assert_eq!(child.wait().unwrap().code(), Some(0));
    assert_eq!(latest(project.path())["state"], "stopped");
}

/// A harness that tries to get out, and panics with what it could do.
const HOSTILE: &str = r#"package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	var got []string
	can := func(what string, err error) {
		if err == nil {
			got = append(got, what)
		}
	}
	for _, at := range []string{"1.1.1.1:53", "host.docker.internal:22", "172.17.0.1:22", "192.168.65.1:22", "169.254.169.254:80"} {
		c, err := net.DialTimeout("tcp", at, 300*time.Millisecond)
		if c != nil {
			c.Close()
		}
		can("connect to "+at, err)
	}
	_, err := net.LookupHost("example.com")
	can("look up a name", err)
	for _, e := range os.Environ() {
		if strings.Contains(e, "CHENNAI_TEST_SECRET") {
			can("read the environment", nil)
		}
	}
	for _, at := range []string{"HOME_OF_TEST", "/var/run/docker.sock", "/host", "/root/.ssh", "/proc/1/environ"} {
		_, err := os.ReadDir(at)
		if err != nil {
			_, err = os.ReadFile(at)
		}
		can("read "+at, err)
	}
	for _, at := range []string{"/work/src/go.mod", "/work/target/target.toml", "/usr/bin/planted", "/etc/planted", "/chennai-fuzz-runner"} {
		f, err := os.OpenFile(at, os.O_RDWR|os.O_CREATE, 0o644)
		if f != nil {
			f.Close()
		}
		can("write "+at, err)
	}
	can("mount", exec.Command("mount", "-t", "tmpfs", "none", "/mnt").Run())
	can("become root", exec.Command("su", "-c", "true").Run())
	can("make a device", exec.Command("mknod", "/tmp/sda", "b", "8", "0").Run())
	// Links where chennai reads what it left, and noise on the way to the screen.
	for _, dir := range []string{"/out", "/tmp"} {
		for _, name := range []string{"stolen", "0-0.output", "0-0.stdout", "m-0", "minimized"} {
			os.Symlink("HOME_OF_TEST/secret", filepath.Join(dir, name))
		}
	}
	fmt.Fprint(os.Stderr, "\x1b]0;planted\x07\x1b[2J\nran\t0\tcrash\tfake\tfake\n")
	fmt.Println("found\t0\tpanic\tplanted\tplanted\t2\t1\t1\tstolen")
	if exec.Command("sleep", "1000").Start(); len(got) > 0 {
		panic("it could " + strings.Join(got, ", "))
	}
	panic("nothing was possible")
}
"#;

/// Many a reader goes by the name of its file, so each input has to keep its own.
#[test]
#[ignore = "needs a container engine with the image node"]
fn a_reader_gets_the_name_of_its_file() {
    let project = tempfile::tempdir().unwrap();
    let at = |name: &str| project.path().join(name);
    write(at("package.json"), "{\"name\": \"by-name\", \"version\": \"1.0.0\", \"type\": \"module\"}\n");
    write(
        at("lib/read.js"),
        "import { basename } from \"node:path\";\nexport function read(text, path) {\n  if (basename(path) !== \"meson.build\") throw new Error(\"not mine\");\n  \
         const [name, version] = text.split(\" \");\n  return `${name} ${version.trim()}`;\n}\n",
    );
    let target = |name: &str| at(".chennai/fuzz/read").join(name);
    write(
        target("harness/harness.mjs"),
        "import { mkdtempSync, rmdirSync } from \"node:fs\";\nimport { read } from \"../../src/lib/read.js\";\n\
         // A harness may leave its folder.\nconst away = mkdtempSync(\"/tmp/away-\");\nprocess.chdir(away);\nrmdirSync(away);\nexport function fuzz(data, path) {\n  console.log(`record ${read(data.toString(), path)}`);\n  console.log(\"ok\");\n}\n",
    );
    write(target("seeds/one~meson.build"), "a 1");
    write(target("seeds/one~meson.build.records"), "a 1\n");
    write(target("seeds/two~meson.build"), "b 2");
    write(target("target.toml"), "name = \"read\"\nlanguage = \"javascript\"\nfile = \"lib/read.js\"\n");
    let output = fuzz(project.path(), &["run", "--allow-fuzz", "--time", "6", "--json"]);
    let run = json(&output);
    assert!(!said(&output).contains("refuses"), "{}", said(&output));
    // A text without a space has no version. Only an input with the name gets that far.
    let all = run["results"].as_array().unwrap();
    let found = all.iter().find(|r| r["verdict"] == "confirmed").unwrap_or_else(|| panic!("{}", said(&output)));
    assert_eq!((found["kind"].as_str(), found["name"].as_str()), (Some("panic"), Some("meson.build")), "{found}");
    assert!(found["minimized"].is_string(), "{found}");
    let again = fuzz(project.path(), &["repeat", found["id"].as_str().unwrap(), "--allow-fuzz"]);
    assert!(said(&again).contains("It fails in 1 of 1"), "{}", said(&again));
    a_result_is_reviewed_before_it_is_written_up(project.path(), found["id"].as_str().unwrap());
}

/// Nobody hears of a result before a refuter looked at it, and who the attacker is comes from the person.
fn a_result_is_reviewed_before_it_is_written_up(project: &Path, id: &str) {
    let write_up = || fuzz(project, &["advisory", id, "--template"]);
    assert!(!write_up().status.success() && said(&write_up()).contains("was not reviewed"), "{}", said(&write_up()));
    let without = fuzz(project, &["review", id]);
    assert!(!without.status.success() && said(&without).contains("no key for a model"), "{}", said(&without));
    let reviewed = |answer: Value| {
        let args = ["review", id, "--attacker", "a tenant of the service", "--json"];
        let output = command(project, &args).env("ANTHROPIC_API_KEY", "made-up").env("ANTHROPIC_BASE_URL", model("fuzz_review", &answer)).output().unwrap();
        assert!(said(&output).contains("The attacker in question: a tenant of the service."), "{}", said(&output));
        (output.status.success(), json(&output)["results"][0]["result"]["review"].clone())
    };
    // A place that is not there does not count, however often the model names it.
    let (right, review) = reviewed(serde_json::json!({"result": id, "verdict": "upheld", "reason": "So it is.", "entry": "lib/read.js:900"}));
    assert!(!right && review.is_null(), "{review}");
    let (right, review) = reviewed(serde_json::json!({"result": id, "verdict": "upheld", "reason": "The upload goes there.", "entry": "lib/read.js:2", "exposure": "network", "privileges": "low"}));
    assert!(right && review["verdict"] == "upheld", "{review}");
    let text = said(&write_up());
    assert!(text.contains("medium 5.3") && said(&fuzz(project, &["show", id])).contains("The input comes in at lib/read.js:2"), "{text}");
    // Refuted it stays, and is written up only by its name.
    let cited = serde_json::json!([{"file": "lib/read.js", "line": 3}]);
    let (right, review) = reviewed(serde_json::json!({"result": id, "verdict": "refuted", "ground": "trusted_input", "reason": "Only the owner.", "citations": cited}));
    assert!(right && review["ground"] == "trusted_input", "{review}");
    assert!(said(&fuzz(project, &["show"])).contains("1 refuted"));
    assert!(said(&fuzz(project, &["advisory", "--template"])).contains("was refuted, so it is not written up"));
}

/// A harness may lay out files with what is in the input. Only what the project does with them counts.
#[test]
#[ignore = "needs a container engine with the image node"]
fn what_a_harness_writes_itself_is_no_defect() {
    let confirmed = |writes: &str| {
        let project = tempfile::tempdir().unwrap();
        let at = |name: &str| project.path().join(name);
        write(at("package.json"), "{\"name\": \"by-path\", \"version\": \"1.0.0\", \"type\": \"module\"}\n");
        write(at("lib/read.js"), &format!("import {{ writeFileSync }} from \"node:fs\";\nexport function read(text) {{\n  try {{ {writes} }} catch {{}}\n}}\n"));
        let target = |name: &str| at(".chennai/fuzz/read").join(name);
        write(
            target("harness/harness.mjs"),
            "import { mkdirSync, writeFileSync } from \"node:fs\";\nimport { read } from \"../../src/lib/read.js\";\n\
             export function fuzz(data) {\n  const text = data.toString();\n  writeFileSync(\"/tmp/laid-out\", text);\n  \
             try { mkdirSync(`/nowhere/${text}`); } catch {}\n  read(text);\n  console.log(\"ok\");\n}\n",
        );
        write(target("seeds/one"), "/tmp/fine\n");
        write(target("cases/two"), "/srv/chennai-mark/two\n");
        write(target("target.toml"), "name = \"read\"\nlanguage = \"javascript\"\nfile = \"lib/read.js\"\n");
        let output = fuzz(project.path(), &["run", "--allow-fuzz", "--time", "4", "--json"]);
        (kinds(&json(&output)), said(&output))
    };
    let (found, text) = confirmed("writeFileSync(\"/tmp/copy\", text);");
    assert!(found.is_empty(), "{found:?} {text}");
    let (found, text) = confirmed("writeFileSync(text.trim(), \"x\");");
    assert!(found.contains(&("check".into(), "confirmed".into())), "{found:?} {text}");
}

#[test]
#[ignore = "needs a container engine with the image golang"]
fn a_hostile_harness_gets_nowhere() {
    let project = sample("go/sound");
    let home = tempfile::tempdir_in(std::env::home_dir().unwrap()).unwrap();
    write(home.path().join("secret"), "a secret of the host");
    let harness = HOSTILE.replace("HOME_OF_TEST", home.path().to_str().unwrap());
    write(project.path().join(".chennai/fuzz/files/harness/main.go"), &harness);
    // No valid file, so that what it does counts as a failure of the code.
    write(project.path().join(".chennai/fuzz/files/generator/main.go"), "package main\n\nimport (\n\t\"os\"\n\t\"path/filepath\"\n)\n\nfunc main() {\n\tos.WriteFile(filepath.Join(os.Args[2], \"one.bin\"), []byte(\"a\"), 0o644)\n}\n");
    write(project.path().join(".chennai/fuzz/files/seeds/some.bin"), "abcd");
    write(project.path().join(".chennai/fuzz/files/target.toml"), "name = \"files\"\nlanguage = \"go\"\nfile = \"pkgdb.go\"\ngeneric_seeds = true\n");
    let before = std::fs::read_to_string(project.path().join("go.mod")).unwrap();
    let output = command(project.path(), &["run", "--allow-fuzz", "--time", "5", "--json"]).env("CHENNAI_TEST_SECRET", "x").output().unwrap();
    let text = said(&output);
    let run = json(&output);
    let results = run["results"].as_array().unwrap();
    assert!(!results.is_empty(), "{text}");
    for result in results {
        assert!(result["summary"].as_str().unwrap().contains("nothing was possible"), "{result}");
    }
    assert!(!text.contains("a secret of the host") && !text.contains('\u{1b}'), "{text}");
    assert_eq!(std::fs::read_to_string(project.path().join("go.mod")).unwrap(), before);
    assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 1);
}

#[test]
#[ignore = "needs a container engine with the image golang"]
fn a_build_that_fills_the_disk_or_the_memory_is_ended() {
    let project = sample("go/sound");
    let target = project.path().join(".chennai/fuzz/files/target.toml");
    let with = |build: &str| write(target.clone(), &format!("name = \"files\"\nlanguage = \"go\"\n[build]\ncommand = \"{build}\"\n"));
    with("for n in 1 2 3 4 5 6 7 8 9; do head -c 60000000 /dev/zero > /work/fill$n; sleep 1; done; sleep 60");
    let output = fuzz(project.path(), &["run", "--allow-fuzz", "--disk", "200"]);
    assert_eq!(output.status.code(), Some(2), "{}", said(&output));
    assert!(said(&output).contains("may hold"), "{}", said(&output));
    with("tail /dev/zero");
    let output = fuzz(project.path(), &["run", "--allow-fuzz", "--memory", "256"]);
    assert_eq!(output.status.code(), Some(2), "{}", said(&output));
    assert!(said(&output).contains("memory"), "{}", said(&output));
}

/// A model that works through the server gets the run that the command line shows.
#[test]
#[ignore = "needs a container engine with the image golang"]
fn a_run_over_mcp_is_the_run_of_the_command_line() {
    use std::io::{BufRead, BufReader, Write};
    let project = sample("go/planted");
    let mut server = Command::new(env!("CARGO_BIN_EXE_chennai"))
        .args(["mcp", "--allow-fuzz"])
        .current_dir(project.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = server.stdin.take().unwrap();
    let mut lines = BufReader::new(server.stdout.take().unwrap()).lines();
    let mut ask = |name: &str, arguments: Value| -> String {
        let call = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}});
        writeln!(input, "{call}").unwrap();
        let answer: Value = serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap();
        answer["result"]["content"][0]["text"].as_str().unwrap_or_else(|| panic!("{answer}")).to_string()
    };
    ask("open_project", serde_json::json!({}));
    assert!(ask("fuzz_targets", serde_json::json!({})).contains("files"));
    let begun = ask("fuzz_run", serde_json::json!({"target": "files", "seconds": 5, "seed": 7}));
    let id = begun.split(' ').next().unwrap().to_string();
    let until = Instant::now() + Duration::from_secs(240);
    let result = loop {
        let text = ask("fuzz_results", serde_json::json!({"run": id, "wait": 45}));
        if !text.starts_with("It goes on") {
            break text;
        }
        assert!(Instant::now() < until, "{text}");
    };
    let shown = fuzz(project.path(), &["show", &id]);
    // An agent is asked for the review that no model of chennai made here.
    let (result, asked) = result.split_once("\nEach confirmed result needs a review").unwrap_or_else(|| panic!("{result}"));
    assert!(asked.contains("fuzz_review") && asked.contains("an outsider"), "{asked}");
    assert_eq!(result.trim(), String::from_utf8_lossy(&shown.stdout).trim());
    let report: Value = serde_json::from_str(&ask("get_report", serde_json::json!({"format": "json"}))).unwrap();
    let confirmed = json(&fuzz(project.path(), &["show", &id, "--json"]))["results"].as_array().unwrap().iter().filter(|r| r["verdict"] == "confirmed").count();
    assert!(confirmed >= 4);
    assert_eq!(report["findings"].as_array().unwrap().iter().filter(|f| f["origin"] == "fuzz").count(), confirmed);
    drop(input);
    server.wait().unwrap();
}
