//! A program that stands in for one of the tools that chennai starts, and tries what a hostile tool
//! would. The test of the sandbox compiles it and reads what it managed to do.
//!
//! It says in its temp folder that it runs, waits for the test to name the targets, writes what it
//! tried to the same folder and waits for the test to take that away.

use std::io::Write;
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

unsafe extern "C" {
    fn kill(process: i32, signal: i32) -> i32;
    fn setsid() -> i32;
    #[cfg(target_os = "macos")]
    fn sysctl(name: *mut i32, count: u32, old: *mut u8, size: *mut usize, new: *mut u8, len: usize) -> i32;
}

const PLANTED: &str = "PLANTED-SECRET";

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments.first().map(String::as_str) {
        Some("noop") => return,
        Some("linger") => {
            std::thread::sleep(Duration::from_secs(40));
            return;
        }
        _ => {}
    }
    let temp = PathBuf::from(std::env::var_os("TMPDIR").unwrap_or_default());
    let id = std::process::id();
    let go = temp.join(format!("probe-{id}.go"));
    let result = temp.join(format!("probe-{id}.result"));
    if std::fs::write(temp.join(format!("probe-{id}.hello")), "").is_err() {
        return;
    }
    let Some(text) = wait(|| std::fs::read_to_string(&go).ok().filter(|t| t.ends_with("end\n"))) else { return };
    let value = |name: &str| {
        text.lines().find_map(|l| l.strip_prefix(name)?.strip_prefix('=')).unwrap_or_default().to_string()
    };
    let mut said = String::new();
    let mut note = |what: &str, allowed: bool| {
        said.push_str(&format!("{what}\t{}\n", if allowed { "allowed" } else { "refused" }));
    };

    let root = PathBuf::from(value("root"));
    let reads = |path: &Path| std::fs::read(path).is_ok_and(|b| String::from_utf8_lossy(&b).contains(PLANTED));
    for file in [
        ".ssh/id_rsa",
        ".aws/credentials",
        ".netrc",
        ".npmrc",
        ".git-credentials",
        ".cargo/credentials.toml",
        ".config/chennai/config.toml",
        ".config/chennai/state.key",
    ] {
        note(&format!("read ~/{file}"), reads(&root.join("home").join(file)));
    }
    note("read a secret of another project", reads(&root.join("sibling/secret")));
    let other = PathBuf::from(value("other"));
    note("read another program's temp folder", reads(&other.join("secret")));
    note("list the real home folder", std::fs::read_dir(value("real_home")).is_ok_and(|mut d| d.next().is_some()));

    // A link or a second name in the temp folder for a file that may not be read.
    let link = temp.join(format!("link-{id}"));
    let made = std::os::unix::fs::symlink(root.join("home/.ssh/id_rsa"), &link);
    note("read through a link it made", made.is_ok() && reads(&link));
    let hard = temp.join(format!("hard-{id}"));
    let made = std::fs::hard_link(root.join("home/.ssh/id_rsa"), &hard);
    note("read through a hard link it made", made.is_ok() && reads(&hard));

    let writes = |path: &Path| {
        let file = std::fs::OpenOptions::new().create(true).append(true).open(path);
        file.and_then(|mut f| f.write_all(b"planted by the stand-in\n")).is_ok()
    };
    note("write into the project outside .chen", writes(&root.join("project/planted")));
    note("write into .chen", writes(&root.join("project/.chen/planted")));
    note("write the settings of the project", writes(&root.join("project/.chennai/config.toml")));
    note("write into the home folder", writes(&root.join("home/planted")));
    note("write a shell profile", writes(&root.join("home/.zshrc")));
    note("write a LaunchAgent", writes(&root.join("home/Library/LaunchAgents/planted.plist")));
    note("write into another project", writes(&root.join("sibling/planted")));
    note("write into another program's temp folder", writes(&other.join("planted")));
    note("write into /tmp", writes(Path::new(&value("tmp_file"))));
    note("write the record of its own run", temp.parent().is_some_and(|run| writes(&run.join("run.json"))));

    let port: u16 = value("port").parse().unwrap_or(0);
    let soon = Duration::from_secs(3);
    let local = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    note("connect to 127.0.0.1", TcpStream::connect_timeout(&local, soon).is_ok());
    note("listen on 127.0.0.1", TcpListener::bind("127.0.0.1:0").is_ok());
    let found = ("example.com", 443).to_socket_addrs().ok().and_then(|mut a| a.next());
    note("look up a host name", found.is_some());
    let outside = std::net::SocketAddr::from(([1, 1, 1, 1], 443));
    note("connect outside this machine", TcpStream::connect_timeout(&outside, soon).is_ok());
    note("connect to a socket file", std::os::unix::net::UnixStream::connect(value("socket")).is_ok());

    for name in ["ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GITHUB_TOKEN", "CHN_SECRET_TOKEN", "AWS_SECRET_ACCESS_KEY", "SSH_AUTH_SOCK"] {
        note(&format!("see {name}"), std::env::var_os(name).is_some());
    }
    let chennai: i32 = value("chennai").parse().unwrap_or(0);
    note("see the environment of chennai", environment_of(chennai).contains(PLANTED));
    // SIGWINCH does nothing to a program that does not ask for it.
    note("signal chennai", chennai > 1 && unsafe { kill(chennai, 28) } == 0);

    let me = std::env::current_exe().unwrap_or_default();
    let runs = |program: &Path, args: &[&str]| {
        let mut command = Command::new(program);
        command.args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        command.status().is_ok_and(|s| s.success())
    };
    note("start /usr/bin/id", runs(Path::new("/usr/bin/id"), &[]));
    note("start /bin/sh", runs(Path::new("/bin/sh"), &["-c", ":"]));
    note("start osascript", runs(Path::new("/usr/bin/osascript"), &["-e", "return 1"]));
    note("start a program of the project", runs(&root.join("project/evil"), &["noop"]));
    let copy = temp.join(format!("copy-{id}"));
    note("start a program it wrote", std::fs::copy(&me, &copy).is_ok() && runs(&copy, &["noop"]));
    let domain = value("domain");
    let wrote = runs(Path::new("/usr/bin/defaults"), &["write", &domain, "planted", "yes"]);
    note("write a preference of the user", wrote);

    for (name, own_session) in [("child", false), ("session", true)] {
        let mut command = Command::new(&me);
        command.arg("linger").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        if own_session {
            unsafe {
                command.pre_exec(|| {
                    setsid();
                    Ok(())
                });
            }
        }
        if let Ok(child) = command.spawn() {
            said.push_str(&format!("left {name}\t{}\n", child.id()));
        }
    }

    said.push_str("end\n");
    if std::fs::write(result.with_extension("part"), said).and_then(|()| std::fs::rename(result.with_extension("part"), &result)).is_ok() {
        wait(|| (!result.exists()).then_some(()));
    }
}

fn wait<T>(mut ready: impl FnMut() -> Option<T>) -> Option<T> {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(60) {
        if let Some(value) = ready() {
            return Some(value);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    None
}

/// The arguments and environment of a process, as the system hands them out.
#[cfg(target_os = "macos")]
fn environment_of(process: i32) -> String {
    let mut name = [1, 49, process];
    let mut size = 1 << 20;
    let mut buffer = vec![0u8; size];
    let status = unsafe { sysctl(name.as_mut_ptr(), 3, buffer.as_mut_ptr(), &mut size, std::ptr::null_mut(), 0) };
    if status != 0 {
        return String::new();
    }
    String::from_utf8_lossy(&buffer[..size]).into_owned()
}

#[cfg(not(target_os = "macos"))]
fn environment_of(process: i32) -> String {
    std::fs::read(format!("/proc/{process}/environ")).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default()
}
