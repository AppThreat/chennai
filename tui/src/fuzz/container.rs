//! The containers of a fuzz run.
//!
//! Every restriction is in [`args`]: no network, a read-only root, no capabilities, a user without
//! rights, limits on memory, processes and processors, and none of the host's environment. The source
//! of the project is not mounted at all: the container gets a copy of it. A build can write its work
//! folder. The program under test cannot: it writes only into the folder of its results and into a
//! small one in memory.

use super::{FREE_DISK_MB, Limits};
use crate::agent::container::{Confined, Runtime, confinement, random_hex, without_proxies};
use crate::shared::run::{self, Errors, Launch, Tool};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

include!(concat!(env!("OUT_DIR"), "/fuzz_runner.rs"));

/// Where the helper is in a container.
pub const HELPER: &str = "/chennai-fuzz-runner";
/// The most of a line, and of all the output, that is read.
const LINE: u64 = 64 * 1024;
const OUTPUT: u64 = 64 << 20;
/// What is kept of the output of a build.
const KEPT: usize = 32 * 1024;

/// What a container is for, which decides what it can write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Purpose {
    /// `/bin/sh -e` on a script in the work folder, which it can write.
    Build { script: String },
    /// The helper on a plan in the folder of results.
    Run { plan: String },
    /// A fuzzer of the image or the project, started by a script in the folder of results.
    Native { script: String },
}

#[derive(Debug, Clone)]
pub struct Container<'a> {
    pub runtime: &'a Runtime,
    pub image: &'a str,
    /// The work folder, `/work` inside.
    pub work: &'a Path,
    /// The folder for results, `/out` inside.
    pub out: &'a Path,
    pub helper: &'a Path,
    pub limits: Limits,
    pub env: Vec<(String, String)>,
}

/// The helper for the processor of the container engine, written to `folder`.
pub fn helper(runtime: &Runtime, folder: &Path) -> Result<PathBuf, String> {
    let format = if runtime.podman { "{{.Host.Arch}} {{.Host.OS}}" } else { "{{.Architecture}} {{.OSType}}" };
    let asked = runtime.call(&["info", "--format", format], Duration::from_secs(30)).unwrap_or_default();
    let (processor, system) = asked.trim().split_once(' ').unwrap_or((asked.trim(), ""));
    if system != "linux" {
        return Err("fuzz runs need Linux containers, and the container engine has others".into());
    }
    let (name, bytes) = match processor {
        "aarch64" | "arm64" => ("aarch64", RUNNER_AARCH64),
        "x86_64" | "amd64" => ("x86_64", RUNNER_X86_64),
        other => return Err(format!("there is no fuzz runner for the processor {other}")),
    };
    let bytes = bytes.ok_or("this build of chennai has no fuzz runner. Run ci/fuzz-runner.sh and build it again")?;
    let path = folder.join(format!("chennai-fuzz-runner-{name}"));
    std::fs::write(&path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
    }
    Ok(path)
}

/// The user that the program runs as: the one of chennai, so that the results can be read and
/// removed, and never root.
fn user() -> String {
    #[cfg(unix)]
    {
        let (user, group) = unsafe { (libc::getuid(), libc::getgid()) };
        if user != 0 {
            return format!("{user}:{group}");
        }
    }
    "65534:65534".into()
}

/// The arguments for `docker run` or `podman run`. Every restriction is here.
pub fn args(c: &Container<'_>, purpose: &Purpose, name: &str, label: &str) -> Vec<String> {
    let mut args = confinement(&Confined {
        memory_mb: c.limits.memory_mb,
        processes: c.limits.processes,
        processors: c.limits.processors,
        temp_mb: c.limits.corpus_mb,
        user: user(),
    });
    if c.runtime.podman && user() != "65534:65534" {
        args.push("--userns=keep-id".into());
    }
    args.push("--ulimit=nofile=1024".into());
    args.push("--ulimit=core=0".into());
    // No single file can fill the disk before the folder is looked at again.
    args.push(format!("--ulimit=fsize={}", c.limits.disk_mb << 20));
    args.extend(without_proxies(c.runtime.podman));
    args.push("--env=HOME=/tmp".into());
    args.extend(c.env.iter().map(|(name, value)| format!("--env={name}={value}")));
    args.push(format!("--name={name}"));
    args.push(format!("--label={label}"));
    let mount = |from: &Path, to: &str, more: &str| format!("--mount=type=bind,source={},target={to}{more}", from.display());
    match purpose {
        Purpose::Build { script } => {
            args.push(mount(c.work, "/work", ""));
            args.push("--workdir=/work".into());
            args.push("--entrypoint=/bin/sh".into());
            args.push(c.image.into());
            args.extend(["-e".into(), script.clone()]);
        }
        Purpose::Run { .. } | Purpose::Native { .. } => {
            args.push(mount(c.work, "/work", ",readonly"));
            args.push(mount(c.out, "/out", ""));
            args.push(mount(c.helper, HELPER, ",readonly"));
            args.push("--workdir=/tmp".into());
            let (program, argument) = match purpose {
                Purpose::Native { script } => ("/bin/sh", script),
                Purpose::Run { plan } => (HELPER, plan),
                Purpose::Build { .. } => unreachable!("a build is above"),
            };
            args.push(format!("--entrypoint={program}"));
            args.push(c.image.into());
            args.push(argument.clone());
        }
    }
    args
}

/// How a container ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ended {
    Exit(Option<i32>),
    /// The time of the step was up.
    Time,
    /// `cancel` was set.
    Cancelled,
    /// The work folder or the disk got too full.
    Disk(String),
}

/// The bytes below `folder`. Links are counted as such and not followed.
pub fn size(folder: &Path) -> u64 {
    let (mut sum, mut open) = (0, vec![folder.to_path_buf()]);
    while let Some(at) = open.pop() {
        for entry in std::fs::read_dir(at).into_iter().flatten().flatten() {
            let Ok(metadata) = entry.metadata() else { continue };
            if metadata.is_dir() {
                open.push(entry.path());
            } else {
                // A file with holes takes less than its length.
                #[cfg(unix)]
                let taken = std::os::unix::fs::MetadataExt::blocks(&metadata) * 512;
                #[cfg(not(unix))]
                let taken = metadata.len();
                sum += taken;
            }
        }
    }
    sum
}

/// The free bytes of the disk that holds `path`.
pub fn free_disk(path: &Path) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
        let mut found: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: `path` ends with a zero, and `found` is large enough for the answer.
        let asked = unsafe { libc::statvfs(path.as_ptr(), &mut found) };
        #[allow(clippy::unnecessary_cast)]
        (asked == 0).then(|| found.f_bavail as u64 * found.f_frsize as u64)
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let mut free = 0u64;
        // SAFETY: `path` ends with a zero, and the two answers that are not asked for can be null.
        let asked = unsafe {
            windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
                path.as_ptr(),
                &mut free,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        (asked != 0).then_some(free)
    }
}

/// Why there is not enough room, if there is not.
pub fn no_room(path: &Path) -> Option<String> {
    let free = free_disk(path)? >> 20;
    (free < FREE_DISK_MB).then(|| format!("only {free} MB are free on the disk, and a fuzz run leaves {FREE_DISK_MB} MB"))
}

impl Container<'_> {
    /// Run one container and remove it, whatever happens. `line` gets each line of its output.
    pub fn run(
        &self,
        purpose: &Purpose,
        limit: Duration,
        cancel: &AtomicBool,
        mut line: impl FnMut(&str),
    ) -> Result<(Ended, String), String> {
        run::note_containers(&self.runtime.program).map_err(|e| format!("cannot note the container: {e}"))?;
        let label = run::container_label().map_err(|e| format!("no folder for this run: {e}"))?;
        let name = format!("chennai-fuzz-{}", random_hex());
        let mut launch = Launch::new(Tool::Container, &self.runtime.program);
        launch.reads(self.helper).writes(self.work).writes(self.out);
        let mut child = launch
            .args(args(self, purpose, &name, &label))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Errors::Piped)
            .spawn()
            .map_err(|e| format!("cannot start the container engine: {e}"))?;
        let stdout = child.take_stdout().ok_or("no output")?;
        let stderr = child.take_stderr().ok_or("no output")?;
        let (send, lines) = mpsc::sync_channel::<String>(1024);
        let reader = std::thread::spawn(move || {
            let mut from = BufReader::new(stdout.take(OUTPUT));
            let mut raw = Vec::new();
            while matches!((&mut from).take(LINE).read_until(b'\n', &mut raw), Ok(n) if n > 0) {
                if send.send(String::from_utf8_lossy(&raw).trim_end_matches(['\n', '\r']).to_string()).is_err() {
                    break;
                }
                raw.clear();
            }
            // What follows the limit is thrown away, so that the program does not wait for it.
            let _ = std::io::copy(&mut from.into_inner().into_inner(), &mut std::io::sink());
        });
        let errors = std::thread::spawn(move || tail(stderr));
        let mut said = Vec::new();
        let mut take = |text: String, line: &mut dyn FnMut(&str)| {
            line(&text);
            said.push(text);
            if said.len() > 2000 {
                said.drain(..1000);
            }
        };
        let (start, mut looked) = (Instant::now(), Instant::now());
        let ended = loop {
            while let Ok(text) = lines.try_recv() {
                take(text, &mut line);
            }
            if let Ok(Some(status)) = child.try_wait() {
                break Ended::Exit(status.code());
            }
            let why = if cancel.load(Ordering::Relaxed) {
                Some(Ended::Cancelled)
            } else if start.elapsed() > limit {
                Some(Ended::Time)
            } else if looked.elapsed() > Duration::from_millis(500) {
                looked = Instant::now();
                let held = (size(self.work) + size(self.out)) >> 20;
                let most = self.limits.disk_mb + self.limits.corpus_mb;
                let full = (held > most).then(|| format!("the work folder holds {held} MB, and may hold {most} MB"));
                full.or_else(|| no_room(self.work)).map(Ended::Disk)
            } else {
                None
            };
            if let Some(why) = why {
                self.runtime.remove(&name);
                child.kill();
                break why;
            }
            std::thread::sleep(Duration::from_millis(30));
        };
        // `--rm` removes it after a normal end. This covers a client that died first.
        if !matches!(ended, Ended::Exit(Some(code)) if code != 125) {
            self.runtime.remove(&name);
        }
        while let Ok(text) = lines.recv_timeout(Duration::from_secs(5)) {
            take(text, &mut line);
        }
        let _ = reader.join();
        let mut output = said.join("\n");
        output.push('\n');
        output.push_str(&errors.join().unwrap_or_default());
        let from = output.char_indices().rev().nth(KEPT).map_or(0, |(at, _)| at);
        Ok((ended, output[from..].to_string()))
    }
}

/// The end of a stream.
fn tail(mut from: impl Read) -> String {
    let (mut kept, mut buffer) = (Vec::new(), [0; 8192]);
    while let Ok(n) = from.read(&mut buffer) {
        if n == 0 {
            break;
        }
        kept.extend_from_slice(&buffer[..n]);
        if kept.len() > 2 * KEPT {
            kept.drain(..kept.len() - KEPT);
        }
    }
    String::from_utf8_lossy(&kept).into_owned()
}
