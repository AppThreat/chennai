//! A scan and an analysis download nothing and name what they could not read.
//!
//! Two tests use programs that stand in the place of golem, rusi and atom. The third one is ignored
//! and starts the real analyzers on projects that name a package which does not exist. It needs atom,
//! atom-parsetools, golem, rusi, kosi, dosai and cdxgen (from PATH or their `_CMD` variables), Go,
//! Cargo and the engine in `CHENNAI_ENGINE`. Every proxy and registry it names is a listener of the
//! test, which notes each contact. A program that ignores these settings is only seen by strace:
//! set `CHENNAI_OFFLINE_STRACE=1` on Linux.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct Bench {
    dir: tempfile::TempDir,
}

impl Bench {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        for name in ["home", "marks", "go-cache", "go-modules", "cargo-home"] {
            std::fs::create_dir(dir.path().join(name)).unwrap();
        }
        Bench { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn write(&self, name: &str, text: &str) {
        let path = self.path(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    /// A program with a home and a key of its own.
    fn command(&self, program: impl AsRef<std::ffi::OsStr>) -> Command {
        let mut command = Command::new(program);
        command
            .env("HOME", self.path("home"))
            .env("CHENNAI_STATE_KEY_FILE", self.path("home/state.key"))
            .env("MARKS", self.path("marks"))
            .env_remove("CHENNAI_SANDBOX")
            .env_remove("DOTNET_CLI_TELEMETRY_OPTOUT")
            .stdin(Stdio::null());
        command
    }

    fn report(&self, project: &str) -> serde_json::Value {
        let file = self.path(project).join(".chen/chennai-reports/report.json");
        serde_json::from_slice(&std::fs::read(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()))).unwrap()
    }

    fn not_assessed(&self, project: &str) -> String {
        self.report(project)["coverage"]["not_assessed"].to_string()
    }
}

fn said(output: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr))
}

/// Stands in the place of golem. It notes how it was started and reports one missing module.
const GOLEM: &str = r#"#!/bin/sh
case "$*" in *--help*) echo "Usage of golem analyze: @FLAG@" >&2; exit 0 ;; esac
echo "$*" >> "$MARKS/golem"
echo "$GOPROXY $GOTOOLCHAIN $GONOPROXY $GOVCS $DOTNET_CLI_TELEMETRY_OPTOUT" > "$MARKS/golem-env"
while [ $# -gt 0 ]; do
    [ "$1" = --out ] && echo '{"dataFlow":{"mode":"all"},"diagnostics":[{"kind":"missing-module","message":"private.chennai.invalid/store@v1.2.3 is not in the module cache"}]}' > "$2"
    shift
done
"#;

/// Stands in the place of rusi, and fails like it does without a crate.
const RUSI: &str = r#"#!/bin/sh
case "$*" in *--help*) echo "Options: @FLAG@"; exit 0 ;; esac
echo "$*" >> "$MARKS/rusi"
echo "$CARGO_NET_OFFLINE $RUSTUP_AUTO_INSTALL" > "$MARKS/rusi-env"
echo "offline mode: the crate 'chennai-private-store' is needed but is not in the cargo home. Run \`cargo fetch\` where the network is allowed, or run without --offline" >&2
exit 3
"#;

fn stand_in(bench: &Bench, name: &str, script: &str, flag: &str) -> PathBuf {
    bench.write(name, &script.replace("@FLAG@", flag));
    let path = bench.path(name);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[test]
fn golem_and_rusi_are_told_to_stay_offline_and_what_is_missing_is_named() {
    for (flag, knows) in [("-offline --offline", true), ("-memory-safety", false)] {
        let bench = Bench::new();
        let golem = stand_in(&bench, "golem", GOLEM, flag);
        let rusi = stand_in(&bench, "rusi", RUSI, flag);
        bench.write("go/go.mod", "module example\n");
        bench.write("go/main.go", "package main\n\nfunc main() {}\n");
        bench.write("rust/Cargo.toml", "[package]\nname = \"p\"\nversion = \"0.1.0\"\n");
        bench.write("rust/src/main.rs", "fn main() {}\n");
        let scan = |project: &str| {
            let mut command = bench.command(env!("CARGO_BIN_EXE_chennai"));
            command.arg("scan").arg(bench.path(project));
            command.env("GOLEM_CMD", &golem).env("RUSI_CMD", &rusi).output().unwrap()
        };
        let mark = |name: &str| std::fs::read_to_string(bench.path("marks").join(name)).unwrap_or_default();

        let go = scan("go");
        assert!(go.status.success(), "{}", said(&go));
        assert_eq!(mark("golem").contains("--offline"), knows, "{}", mark("golem"));
        assert_eq!(mark("golem-env").trim(), "off local none *:off 1");
        let left = bench.not_assessed("go");
        assert!(left.contains("private.chennai.invalid/store@v1.2.3") && left.contains("go mod download"), "{left}");

        // A report without a module is made again, so that the module counts once it is there.
        scan("go");
        assert_eq!(mark("golem").lines().count(), 2, "{}", mark("golem"));

        let rust = scan("rust");
        assert_eq!(rust.status.code(), Some(2), "{}", said(&rust));
        let started = mark("rusi");
        assert!(started.lines().all(|l| l.starts_with("--offline ") == knows), "{started}");
        assert_eq!(mark("rusi-env").trim(), "true 0");
        let left = bench.not_assessed("rust");
        assert!(left.contains("chennai-private-store") && left.contains("cargo fetch"), "{left}");
        assert!(!left.contains("without --offline"), "{left}");
    }
}

#[test]
fn atom_is_told_to_start_no_build_tool() {
    let bench = Bench::new();
    let atom = stand_in(&bench, "atom", "#!/bin/sh\necho \"$*\" >> \"$MARKS/atom\"\nexit 1\n", "");
    bench.write("java/pom.xml", "<project/>\n");
    bench.write("java/A.java", "class A {}\n");
    let mut command = bench.command(env!("CARGO_BIN_EXE_chennai"));
    let output = command.arg("scan").arg(bench.path("java")).env("ATOM_CMD", &atom).output().unwrap();
    let started = std::fs::read_to_string(bench.path("marks/atom")).unwrap_or_else(|_| panic!("{}", said(&output)));
    let made: Vec<_> = started.lines().filter(|l| l.contains("--with-data-deps")).collect();
    assert!(!made.is_empty() && made.iter().all(|l| l.contains("--no-build-tools")), "{started}");
}

/// Notes the first line of everything that connects.
struct Listener {
    url: String,
    port: u16,
    hits: Arc<Mutex<Vec<String>>>,
}

impl Listener {
    fn start() -> Self {
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        let hits = Arc::new(Mutex::new(Vec::new()));
        let noted = Arc::clone(&hits);
        std::thread::spawn(move || {
            for mut stream in socket.incoming().flatten() {
                let noted = Arc::clone(&noted);
                std::thread::spawn(move || {
                    // Noted before it is read, so that a program that only connects counts too.
                    let at = {
                        let mut hits = noted.lock().unwrap();
                        hits.push(String::from("a connection"));
                        hits.len() - 1
                    };
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut request = [0; 300];
                    let read = stream.read(&mut request).unwrap_or(0);
                    let line = String::from_utf8_lossy(&request[..read]).lines().next().unwrap_or_default().to_string();
                    if let Some(hit) = noted.lock().unwrap().get_mut(at)
                        && !line.is_empty()
                    {
                        *hit = line;
                    }
                    let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                });
            }
        });
        Listener { url: format!("http://127.0.0.1:{port}"), port, hits }
    }

    /// What has connected since the last call.
    fn take(&self) -> Vec<String> {
        std::thread::sleep(Duration::from_millis(500));
        std::mem::take(&mut *self.hits.lock().unwrap())
    }
}

/// Name the listener as every proxy and registry, and give the toolchains empty caches.
fn watch(command: &mut Command, bench: &Bench, listener: &Listener) {
    let url = &listener.url;
    for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
        command.env(name, url);
    }
    let java = format!(
        "-Dhttp.proxyHost=127.0.0.1 -Dhttp.proxyPort={0} -Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort={0}",
        listener.port
    );
    let rustup = std::env::var_os("RUSTUP_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::home_dir().map(|home| home.join(".rustup")));
    command
        // cdxgen then also asks the toolchains of the machine for their versions.
        .env("CI", "true")
        .env("NO_PROXY", "")
        .env("no_proxy", "")
        .env("JAVA_TOOL_OPTIONS", java)
        .env("npm_config_registry", format!("{url}/npm/"))
        .env("PIP_INDEX_URL", format!("{url}/pip/"))
        .env("GOENV", "off")
        .env("GOPROXY", format!("{url}/go"))
        // Go fetches such a module from its repository, past the proxy above.
        .env("GOPRIVATE", "private.chennai.invalid")
        .env("GOFLAGS", "-modcacherw")
        .env("GOCACHE", bench.path("go-cache"))
        .env("GOPATH", bench.path("home/go"))
        .env("GOMODCACHE", bench.path("go-modules"))
        .env("CARGO_HOME", bench.path("cargo-home"))
        .env_remove("CARGO_NET_OFFLINE");
    if let Some(rustup) = rustup {
        command.env("RUSTUP_HOME", rustup);
    }
}

/// A small project of each language, each with a package that does not exist.
fn projects(bench: &Bench, listener: &Listener) {
    let url = &listener.url;
    bench.write(
        "cargo-home/config.toml",
        &format!("[source.crates-io]\nreplace-with = \"listener\"\n[source.listener]\nregistry = \"sparse+{url}/index/\"\n"),
    );
    let files: &[(&str, &str)] = &[
        (
            "go/go.mod",
            "module example\n\ngo 1.23\n\nrequire (\n\tmodules.chennai.invalid/store v1.2.3\n\tprivate.chennai.invalid/store v1.2.3\n)\n",
        ),
        // Without these lines Go stops before it asks for a module.
        (
            "go/go.sum",
            "modules.chennai.invalid/store v1.2.3 h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\nmodules.chennai.invalid/store v1.2.3/go.mod h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\nprivate.chennai.invalid/store v1.2.3 h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\nprivate.chennai.invalid/store v1.2.3/go.mod h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n",
        ),
        (
            "go/main.go",
            "package main\n\nimport (\n\ta \"modules.chennai.invalid/store\"\n\tb \"private.chennai.invalid/store\"\n)\n\nfunc main() { a.Put(); b.Put() }\n",
        ),
        ("rust/src/main.rs", "fn main() { chennai_private_store::put(); }\n"),
        ("js/package.json", r#"{"name":"a","version":"1.0.0","dependencies":{"@chennai-invalid/store":"1.2.3"}}"#),
        ("js/index.js", "require('child_process').exec(process.argv[2]); require('@chennai-invalid/store').put()\n"),
        ("py/requirements.txt", "chennai-invalid-store==1.2.3\n"),
        ("py/app.py", "import os, sys, chennai_invalid_store\nos.system(sys.argv[1])\n"),
        ("java/pom.xml", "<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>a</artifactId><version>1</version><dependencies><dependency><groupId>invalid.chennai</groupId><artifactId>store</artifactId><version>1.2.3</version></dependency></dependencies></project>\n"),
        ("java/src/main/java/A.java", "import invalid.chennai.Store;\nclass A { public static void main(String[] a) throws Exception { Runtime.getRuntime().exec(a[0]); Store.put(); } }\n"),
        ("php/composer.json", r#"{"require":{"chennai-invalid/store":"1.2.3"}}"#),
        ("php/index.php", "<?php system($_GET['c']); \\Chennai\\Store::put();\n"),
        ("ruby/Gemfile", "source \"https://gems.chennai.invalid\"\ngem \"chennai-invalid-store\", \"1.2.3\"\n"),
        ("ruby/app.rb", "require \"chennai_invalid_store\"\nsystem(ARGV[0])\n"),
        ("kotlin/build.gradle.kts", "dependencies { implementation(\"invalid.chennai:store:1.2.3\") }\n"),
        ("kotlin/src/main/kotlin/A.kt", "import invalid.chennai.Store\nfun main(a: Array<String>) { Runtime.getRuntime().exec(a[0]); Store.put() }\n"),
        ("dotnet/app.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net9.0</TargetFramework></PropertyGroup><ItemGroup><PackageReference Include=\"Chennai.Invalid.Store\" Version=\"1.2.3\"/></ItemGroup></Project>\n"),
        ("dotnet/Program.cs", "class P { static void Main(string[] a) { System.Diagnostics.Process.Start(a[0]); Chennai.Invalid.Store.Put(); } }\n"),
    ];
    for (name, text) in files {
        bench.write(name, text);
    }
    bench.write(
        "rust/Cargo.toml",
        "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n\
         chennai-private-store = { version = \"1\", registry = \"private\" }\n",
    );
    bench.write("rust/.cargo/config.toml", &format!("[registries.private]\nindex = \"sparse+{url}/private/\"\n"));
}

/// Run a program, under strace when that is asked for. Returns what it printed and the addresses
/// outside of this program that it tried to reach.
fn run(mut command: Command, bench: &Bench) -> (Output, Vec<String>) {
    if std::env::var_os("CHENNAI_OFFLINE_STRACE").is_none() {
        return (command.output().unwrap(), Vec::new());
    }
    let trace = bench.path("trace");
    let mut strace = Command::new("strace");
    strace.args(["-f", "-qq", "-e", "trace=connect,sendto,sendmsg,sendmmsg", "-o"]).arg(&trace);
    strace.arg(command.get_program()).args(command.get_args()).stdin(Stdio::null());
    for (name, value) in command.get_envs() {
        match value {
            Some(value) => strace.env(name, value),
            None => strace.env_remove(name),
        };
    }
    if let Some(folder) = command.get_current_dir() {
        strace.current_dir(folder);
    }
    let output = strace.output().expect("strace is needed");
    let trace = std::fs::read_to_string(&trace).expect("strace wrote nothing");
    let reached = trace.lines().filter(|l| l.contains("sa_family=AF_INET")).map(str::to_string).collect();
    (output, reached)
}

fn program(variable: &str, name: &str) -> PathBuf {
    let found = std::env::var_os(variable).map(PathBuf::from).or_else(|| {
        std::env::split_paths(&std::env::var_os("PATH")?).map(|dir| dir.join(name)).find(|p| p.is_file())
    });
    found.unwrap_or_else(|| panic!("{name} is needed, on PATH or in {variable}"))
}

#[test]
#[ignore = "needs the analyzers, Go, Cargo and the engine"]
fn no_analyzer_tries_to_connect() {
    let bench = Bench::new();
    let listener = Listener::start();
    projects(&bench, &listener);
    let copy = |from: &str, to: &str| {
        let status = Command::new("cp").arg("-R").arg(bench.path(from)).arg(bench.path(to)).status().unwrap();
        assert!(status.success());
    };
    copy("go", "go-control");
    copy("rust", "rust-control");
    copy("go", "bom-control");

    // Without what keeps them offline these programs do connect, so the listener and strace see it.
    let controls: [(&str, PathBuf, &[&str]); 3] = [
        ("go-control", program("GOLEM_CMD", "golem"), &["analyze", "--dir", ".", "--format", "json", "--out", "golem.json"]),
        ("rust-control", program("RUSI_CMD", "rusi"), &["analyze", "--dir", ".", "--out", "rusi.json"]),
        ("bom-control", program("CDXGEN_CMD", "cdxgen"), &["--no-install-deps", "--lifecycle", "build", "-o", "bom.json", "."]),
    ];
    for (project, analyzer, args) in controls {
        let mut command = bench.command(&analyzer);
        watch(&mut command, &bench, &listener);
        command.args(args).current_dir(bench.path(project));
        let (output, reached) = run(command, &bench);
        assert!(!listener.take().is_empty(), "{project}: no contact was seen: {}", said(&output));
        if std::env::var_os("CHENNAI_OFFLINE_STRACE").is_some() {
            assert!(!reached.is_empty(), "{project}: strace saw nothing");
        }
    }

    // Build tools run code that the project names, and Maven ignores the proxy that is set here.
    for name in ["mvn", "gradle", "sbt"] {
        stand_in(&bench, &format!("tools/{name}"), "#!/bin/sh\necho \"$0 $*\" >> \"$MARKS/build-tools\"\n", "");
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    let path = std::env::join_paths(std::iter::once(bench.path("tools")).chain(std::env::split_paths(&path))).unwrap();

    let chennai = |args: &[&str], project: &str| {
        let mut command = bench.command(env!("CARGO_BIN_EXE_chennai"));
        watch(&mut command, &bench, &listener);
        command.env("PATH", &path);
        command.args(args).arg(bench.path(project)).current_dir(bench.path("home"));
        let (output, reached) = run(command, &bench);
        let hits = listener.take();
        assert!(hits.is_empty(), "{args:?} {project} connected: {hits:#?}\n{}", said(&output));
        assert!(reached.is_empty(), "{args:?} {project} tried to connect:\n{}", reached.join("\n"));
        let tools = std::fs::read_to_string(bench.path("marks/build-tools")).unwrap_or_default();
        assert!(tools.is_empty(), "{args:?} {project} started a build tool: {tools}");
        output
    };
    for project in ["go", "js", "py", "java", "php", "ruby", "kotlin", "dotnet"] {
        let output = chennai(&["scan"], project);
        // atom reads Ruby with a parser that needs a newer Ruby than many machines have.
        assert!(project == "ruby" || output.status.success(), "{project} was not analyzed: {}", said(&output));
    }
    let left = bench.not_assessed("go");
    for module in ["modules.chennai.invalid/store@v1.2.3", "private.chennai.invalid/store@v1.2.3"] {
        assert!(left.contains(module), "{left}");
    }
    assert!(left.contains("go mod download"), "{left}");

    // Without the crate rusi reads nothing, which must not look like a project without weaknesses.
    let output = chennai(&["scan"], "rust");
    assert_eq!(output.status.code(), Some(2), "{}", said(&output));
    let left = bench.not_assessed("rust");
    assert!(left.contains("chennai-private-store") && left.contains("cargo fetch"), "{left}");

    // The analysis also makes a BOM, with cdxgen.
    for project in ["go", "js", "py", "java"] {
        let output = chennai(&["analyze"], project);
        assert!(output.status.success(), "analyze {project}: {}", said(&output));
    }
    let output = chennai(&["analyze"], "rust");
    assert!(said(&output).contains("chennai-private-store"), "{}", said(&output));
}
