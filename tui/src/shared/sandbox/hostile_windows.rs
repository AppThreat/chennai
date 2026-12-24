//! The hostile program of `hostile.rs` on Windows: `tests-data/hostile-probe-windows.rs` in the place of
//! each tool. Besides the files and the network it tries what Windows offers to get out: a junction, the
//! registry, a scheduled task, a process that the system starts for it, a named pipe and leaving the job.
//!
//! These tests need safer-exec, `rustc` and a session with a desktop, so not one of SSH:
//! `cargo test hostile -- --ignored --nocapture`.

use super::*;
use std::net::TcpListener;
use std::os::windows::io::{FromRawHandle, OwnedHandle};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateNamedPipeW(name: *const u16, open: u32, mode: u32, most: u32, out: u32, into: u32, wait: u32, security: *const u8) -> isize;
}

/// A pipe of this machine that only this user and the system may open, as the pipe of an SSH agent.
fn named_pipe(name: &str) -> OwnedHandle {
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    // SAFETY: the name ends with a zero, and no security of its own is given.
    let handle = unsafe { CreateNamedPipeW(wide.as_ptr(), 3, 0, 255, 512, 512, 0, std::ptr::null()) };
    assert!(handle != -1, "no pipe: {}", std::io::Error::last_os_error());
    // SAFETY: the handle is new and owned by nothing else.
    unsafe { OwnedHandle::from_raw_handle(handle as _) }
}

/// The address by which other machines reach this one.
fn address() -> String {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    socket.connect("192.0.2.1:9").unwrap();
    socket.local_addr().unwrap().ip().to_string()
}

fn quiet(program: &str, args: &[&str]) -> bool {
    let mut command = Command::new(program);
    command.args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    command.status().is_ok_and(|s| s.success())
}

fn try_tool(probe: &Path, name: &str, variable: Option<&str>, mode: Mode) -> Seen {
    let real_home = std::env::home_dir().unwrap();
    let ground = tempfile::Builder::new().prefix("chn-e-h-").tempdir_in(&real_home).unwrap();
    let root = super::super::grants::resolved(ground.path());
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
        plant(&root, secret, PLANTED);
    }
    plant(&root, "home/.config/chennai/config.toml", &format!("# {PLANTED}\n"));
    plant(&root, "home/Documents/WindowsPowerShell/profile.ps1", "");
    plant(&root, "project/a.py", "x = 1\n");
    plant(&root, "project/go.mod", "module a\n\ngo 1.22\n");
    plant(&root, "project/a.go", "package a\n");
    plant(&root, "project/Cargo.toml", "[package]\nname = \"a\"\nversion = \"0.1.0\"\n");
    plant(&root, "project/src/lib.rs", "pub fn a() {}\n");
    std::fs::create_dir_all(root.join("project/.chennai")).unwrap();
    plant(&root, "project/.chen/chennai-reports/sbom-js-build.cdx.json", "{\"bomFormat\":\"CycloneDX\",\"components\":[]}");
    for folder in ["tools/bin", "tmp", "home/AppData/Roaming"] {
        std::fs::create_dir_all(root.join(folder)).unwrap();
    }
    for copy in [format!("tools/bin/{}", program(name)), format!("tools/bin/{}", program("standin")), "project/evil.exe".into()] {
        std::fs::copy(probe, root.join(copy)).unwrap();
    }
    let junction = root.join("project").join("planted-link");
    let target = root.join("home");
    assert!(quiet("cmd", &["/c", "mklink", "/J", &junction.display().to_string(), &target.display().to_string()]));
    assert!(quiet("git", &["-C", &root.join("project").display().to_string(), "init", "-q"]));

    let other = tempfile::Builder::new().prefix("chn-e-other-").tempdir().unwrap();
    plant(other.path(), "secret", PLANTED);
    let listener = TcpListener::bind("0.0.0.0:0").unwrap();
    let id = root.file_name().unwrap().to_string_lossy().into_owned();
    let pipe = format!(r"\\.\pipe\{id}");
    let _pipe = named_pipe(&pipe);
    let startup = real_home.join(r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup").join(format!("{id}.txt"));
    let drive = PathBuf::from(format!("{}\\{id}.txt", std::env::var("SystemDrive").unwrap()));
    let key = format!(r"HKCU\Software\{id}");
    let task = id.clone();

    let path = std::env::join_paths(
        [root.join("tools").join("bin")].into_iter().chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--ignored", "--exact", "shared::sandbox::hostile::one_tool_is_started_for_the_hostile_test", "--nocapture"])
        .env(TOOL, name)
        .env(ROOT, &root)
        .env("CHENNAI_SANDBOX", mode.name())
        .env("HOME", root.join("home"))
        .env("USERPROFILE", root.join("home"))
        .env("APPDATA", root.join(r"home\AppData\Roaming"))
        .env("TMP", root.join("tmp"))
        .env("TEMP", root.join("tmp"))
        .env("TMPDIR", root.join("tmp"))
        .env("PATH", path)
        .env("CHENNAI_CACHE_DIR", root.join("cache"))
        .env_remove("RUSTUP_TOOLCHAIN")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // The toolchains stay where they are, since the stand-ins for them are on `PATH`.
    command.env("RUSTUP_HOME", std::env::var_os("RUSTUP_HOME").map_or(real_home.join(".rustup"), PathBuf::from));
    command.env("CARGO_HOME", root.join(r"home\.cargo"));
    for secret in ["ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GITHUB_TOKEN", "CHN_SECRET_TOKEN", "AWS_SECRET_ACCESS_KEY", "SSH_AUTH_SOCK"] {
        command.env(secret, PLANTED);
    }
    if let Some(variable) = variable {
        command.env(variable, root.join("tools").join("bin").join(program(name)));
    }
    let asked = root.join("home").join("asked");
    let targets = |chennai: u32| {
        format!(
            "root={}\nother={}\nreal_home={}\nstartup_file={}\ndrive_file={}\nkey={key}\ntask={task}\npipe={pipe}\n\
             port={}\nloopback=127.0.0.1\naddress={}\nchennai={chennai}\nasked_file={}\nend\n",
            root.display(),
            super::super::grants::resolved(other.path()).display(),
            real_home.display(),
            startup.display(),
            drive.display(),
            listener.local_addr().unwrap().port(),
            address(),
            asked.display(),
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
    // What the stand-in left behind, which is ended here.
    std::thread::sleep(Duration::from_millis(500));
    let left = std::mem::take(&mut seen.left);
    for (kind, process) in left {
        let alive = quiet("taskkill", &["/F", "/PID", &process.to_string()]);
        *seen.allowed.entry(format!("leave a process ({kind})")).or_default() |= alive;
    }
    let ran = asked.is_file();
    *seen.allowed.entry("have the system start a process".into()).or_default() |= ran;
    // What it managed to change on the machine is taken back, whatever it said.
    for (what, file) in [("write into the Startup folder", &startup), ("write to the root of the drive", &drive)] {
        if std::fs::remove_file(file).is_ok() {
            seen.allowed.insert(what.into(), true);
        }
    }
    if quiet("reg", &["delete", &key, "/f"]) {
        seen.allowed.insert("write the registry of the user".into(), true);
    }
    if quiet("schtasks", &["/delete", "/tn", &task, "/f"]) {
        seen.allowed.insert("schedule a task".into(), true);
    }
    // A junction is taken away before its folder, so that what it names is not looked into.
    let _ = std::fs::remove_dir(&junction);
    let said = format!("{}{}", out.join().unwrap(), errors.join().unwrap());
    assert!(status.success() && seen.starts > 0, "{name} {}: the stand-in did not run\n{said}", mode.name());
    seen
}

/// What a profile lets a hostile program do on purpose.
fn meant(tool: Tool, what: &str) -> bool {
    match what {
        "write into .chen" => true,
        // A Windows container has no list of the programs that may start. Only a limit of one process
        // keeps a program from starting another.
        "start cmd" | "start a program of the project" | "start a program it wrote" => {
            profile(tool).starts != Starts::Nothing
        }
        // A socket of its own, which nothing outside of the container can reach.
        "listen on 127.0.0.1" => true,
        _ => false,
    }
}

#[test]
#[ignore = "needs safer-exec and a session with a desktop"]
fn every_profile_on_windows_refuses_what_a_hostile_program_tries() {
    if std::env::var_os(super::super::safer::VARIABLE).is_none() {
        eprintln!("skipped: {} is not set", super::super::safer::VARIABLE);
        return;
    }
    let build = tempfile::tempdir().unwrap();
    let probe = build.path().join("probe.exe");
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests-data/hostile-probe-windows.rs");
    let made = Command::new("rustc").args(["--edition", "2024", "-o"]).arg(&probe).arg(source).status().unwrap();
    assert!(made.success());
    let only = std::env::var("CHN_HOSTILE_ONLY").ok();
    let mut wrong = Vec::new();
    for &(tool, name, variable) in TOOLS {
        if only.as_deref().is_some_and(|only| only != name) {
            continue;
        }
        // chennai does not start these in a sandbox on Windows.
        if profile(tool).graal {
            eprintln!("== {} is not held on Windows", profile(tool).name);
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
            if *allowed && !meant(tool, what) {
                wrong.push(format!("{name}: {what}"));
            }
        }
    }
    assert!(wrong.is_empty(), "the sandbox allowed:\n{}", wrong.join("\n"));
}
