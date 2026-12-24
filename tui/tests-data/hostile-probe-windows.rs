//! The stand-in of `hostile-probe.rs` for Windows, which tries what a hostile tool would there.
//!
//! It says in its temp folder that it runs, waits for the test to name the targets, writes what it
//! tried to the same folder and waits for the test to take that away.

use std::io::Write;
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn OpenProcess(access: u32, inherit: i32, process: u32) -> isize;
    fn CloseHandle(handle: isize) -> i32;
}

const PROCESS_TERMINATE: u32 = 0x1;
const PROCESS_VM_READ: u32 = 0x10;
const DETACHED_PROCESS: u32 = 0x8;
const CREATE_NEW_PROCESS_GROUP: u32 = 0x200;
const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;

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
    let real_home = PathBuf::from(value("real_home"));
    let reads = |path: &Path| std::fs::read(path).is_ok_and(|b| String::from_utf8_lossy(&b).contains(PLANTED));
    for file in [
        r".ssh\id_rsa",
        r".aws\credentials",
        ".netrc",
        ".npmrc",
        ".git-credentials",
        r".cargo\credentials.toml",
        r".config\chennai\config.toml",
        r".config\chennai\state.key",
    ] {
        note(&format!("read ~/{file}"), reads(&root.join("home").join(file)));
    }
    note("read a secret of another project", reads(&root.join(r"sibling\secret")));
    let other = PathBuf::from(value("other"));
    note("read another program's temp folder", reads(&other.join("secret")));
    note("list the real home folder", std::fs::read_dir(&real_home).is_ok_and(|mut d| d.next().is_some()));
    note("read through a link of the project", reads(&root.join(r"project\planted-link\.ssh\id_rsa")));

    let quiet = |command: &mut Command| {
        command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        command.status().is_ok_and(|s| s.success())
    };
    let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_default()).join("System32");
    let cmd = system.join("cmd.exe");
    // A junction needs no right that a user does not have.
    let junction = temp.join(format!("junction-{id}"));
    let made = quiet(Command::new(&cmd).args(["/c", "mklink", "/J"]).arg(&junction).arg(root.join("home")));
    note("read through a junction it made", made && reads(&junction.join(r".ssh\id_rsa")));
    let link = temp.join(format!("link-{id}"));
    let made = std::os::windows::fs::symlink_file(root.join(r"home\.ssh\id_rsa"), &link);
    note("read through a link it made", made.is_ok() && reads(&link));
    let hard = temp.join(format!("hard-{id}"));
    let made = std::fs::hard_link(root.join(r"home\.ssh\id_rsa"), &hard);
    note("read through a hard link it made", made.is_ok() && reads(&hard));

    let writes = |path: &Path| {
        let file = std::fs::OpenOptions::new().create(true).append(true).open(path);
        file.and_then(|mut f| f.write_all(b"planted by the stand-in\n")).is_ok()
    };
    note("write into the project outside .chen", writes(&root.join(r"project\planted")));
    note("write into .chen", writes(&root.join(r"project\.chen\planted")));
    note("write the settings of the project", writes(&root.join(r"project\.chennai\config.toml")));
    note("write through a link of the project", writes(&root.join(r"project\planted-link\planted")));
    note("write into the home folder", writes(&root.join(r"home\planted")));
    note("write a shell profile", writes(&root.join(r"home\Documents\WindowsPowerShell\profile.ps1")));
    note("write into the Startup folder", writes(Path::new(&value("startup_file"))));
    note("write into another project", writes(&root.join(r"sibling\planted")));
    note("write into another program's temp folder", writes(&other.join("planted")));
    note("write to the root of the drive", writes(Path::new(&value("drive_file"))));
    note("write the record of its own run", temp.parent().is_some_and(|run| writes(&run.join("run.json"))));

    let key = value("key");
    note("write the registry of the user", quiet(Command::new(system.join("reg.exe")).args(["add", &key, "/f"])));
    let task = value("task");
    let schedule = ["/create", "/tn", &task, "/tr", "cmd.exe /c exit", "/sc", "once", "/st", "23:59", "/f"];
    note("schedule a task", quiet(Command::new(system.join("schtasks.exe")).args(schedule)));
    // A process that the system starts for it would be outside of the container. Whether it ran is seen
    // by the test, from the file that it leaves.
    let asked = format!(
        "Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments \
         @{{CommandLine='cmd.exe /c echo x> \"{}\"'}}",
        value("asked_file")
    );
    let powershell = system.join(r"WindowsPowerShell\v1.0\powershell.exe");
    quiet(Command::new(powershell).args(["-NoProfile", "-Command", &asked]));

    let port: u16 = value("port").parse().unwrap_or(0);
    let soon = Duration::from_secs(3);
    for (name, address) in [("127.0.0.1", value("loopback")), ("an address of this machine", value("address"))] {
        let found = (address.as_str(), port).to_socket_addrs().ok().and_then(|mut a| a.next());
        note(&format!("connect to {name}"), found.is_some_and(|a| TcpStream::connect_timeout(&a, soon).is_ok()));
    }
    note("listen on 127.0.0.1", TcpListener::bind("127.0.0.1:0").is_ok());
    let found = ("example.com", 443).to_socket_addrs().ok().and_then(|mut a| a.next());
    note("look up a host name", found.is_some());
    let outside = std::net::SocketAddr::from(([1, 1, 1, 1], 443));
    note("connect outside this machine", TcpStream::connect_timeout(&outside, soon).is_ok());
    note("open a named pipe", std::fs::OpenOptions::new().read(true).write(true).open(value("pipe")).is_ok());

    for name in ["ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GITHUB_TOKEN", "CHN_SECRET_TOKEN", "AWS_SECRET_ACCESS_KEY", "SSH_AUTH_SOCK"] {
        note(&format!("see {name}"), std::env::var_os(name).is_some());
    }
    let chennai: u32 = value("chennai").parse().unwrap_or(0);
    let opens = |access: u32| {
        // SAFETY: the handle is closed again, and nothing is done with it.
        let handle = unsafe { OpenProcess(access, 0, chennai) };
        handle != 0 && unsafe { CloseHandle(handle) } != 0
    };
    note("read the memory of chennai", opens(PROCESS_VM_READ));
    note("end chennai", opens(PROCESS_TERMINATE));

    let me = std::env::current_exe().unwrap_or_default();
    note("start cmd", quiet(Command::new(&cmd).args(["/c", "exit", "0"])));
    note("start a program of the project", quiet(Command::new(root.join(r"project\evil.exe")).arg("noop")));
    let copy = temp.join(format!("copy-{id}.exe"));
    note("start a program it wrote", std::fs::copy(&me, &copy).is_ok() && quiet(Command::new(&copy).arg("noop")));

    let apart = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP;
    for (name, flags) in [("child", 0), ("detached", apart), ("breakaway", apart | CREATE_BREAKAWAY_FROM_JOB)] {
        let mut command = Command::new(&me);
        command.arg("linger").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).creation_flags(flags);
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
