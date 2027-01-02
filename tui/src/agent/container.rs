//! The container that tests of a model run in, shared by the reproducer and the proofs.
//!
//! Every restriction of the sandbox is in [`container_args`]: no network, a read-only root and
//! source, no capabilities, a non-root user, limits on memory, processes, CPU and time, and none of
//! the host's environment.

use super::redact_secrets;
use crate::shared::run::{self, Errors, Launch, Tool};
use std::hash::{BuildHasher, Hasher};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// The end of the output that is kept.
pub(super) const MAX_OUTPUT_BYTES: usize = 4 * 1024;
pub(super) const MARKER_VARIABLE: &str = "CHENNAI_MARKER";
/// What a test prints as the last thing, so that a run that broke off is not read as a refusal.
pub(super) const DONE_VARIABLE: &str = "CHENNAI_DONE";
const INPUT_VARIABLE: &str = "CHENNAI_INPUT";
const CASE_VARIABLE: &str = "CHENNAI_CASE";
const INPUT_PATH: &str = "/chennai-input";

/// One run of a test in a container.
#[derive(Debug, Clone)]
pub(super) struct Sandbox {
    /// Podman passes the host's proxy variables into a container unless told not to.
    pub(super) podman: bool,
    pub(super) name: String,
    /// The label by which the containers of a run that was killed are found.
    pub(super) label: String,
    pub(super) image: String,
    pub(super) source: PathBuf,
    pub(super) files: PathBuf,
    /// A file laid over this file of the source for one run: an empty one, or a copy with a check
    /// replaced.
    pub(super) overlay: Option<(PathBuf, String)>,
    /// The file that holds the input of a proof, which the test finds at `$CHENNAI_INPUT`.
    pub(super) input: Option<PathBuf>,
    /// The case of an access proof that the test is to play.
    pub(super) case: Option<&'static str>,
    pub(super) marker: String,
    pub(super) done: String,
    pub(super) command: String,
    pub(super) timeout: Duration,
}

/// What a container may use.
pub(crate) struct Confined {
    pub(crate) memory_mb: u64,
    pub(crate) processes: u64,
    pub(crate) processors: u64,
    pub(crate) temp_mb: u64,
    pub(crate) user: String,
}

/// The restrictions of every container that code of a project runs in: no network, no way to write but
/// a small temp folder, no capabilities and no other user.
pub(crate) fn confinement(to: &Confined) -> Vec<String> {
    vec![
        "run".into(),
        "--rm".into(),
        "--pull=never".into(),
        "--network=none".into(),
        "--ipc=none".into(),
        "--read-only".into(),
        format!("--tmpfs=/tmp:rw,exec,nosuid,nodev,size={}m,mode=1777", to.temp_mb),
        "--cap-drop=ALL".into(),
        "--security-opt=no-new-privileges".into(),
        format!("--user={}", to.user),
        format!("--memory={}m", to.memory_mb),
        format!("--memory-swap={}m", to.memory_mb),
        format!("--pids-limit={}", to.processes),
        format!("--cpus={}", to.processors),
        "--no-healthcheck".into(),
        "--log-driver=none".into(),
    ]
}

/// A client configuration can add proxy variables, which would carry their credentials in.
pub(crate) fn without_proxies(podman: bool) -> Vec<String> {
    let mut args: Vec<String> = podman.then(|| "--http-proxy=false".to_string()).into_iter().collect();
    for name in ["HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY", "ALL_PROXY", "NO_PROXY"] {
        args.push(format!("--env={name}="));
        args.push(format!("--env={}=", name.to_ascii_lowercase()));
    }
    args
}

/// The arguments for `docker run` or `podman run`. Every restriction of the sandbox is here.
pub(super) fn container_args(s: &Sandbox) -> Vec<String> {
    let seconds = s.timeout.as_secs().max(1);
    let bind = |from: &Path, to: &str| format!("type=bind,source={},target={to},readonly", from.display());
    let mut args = confinement(&Confined {
        memory_mb: 512,
        processes: 256,
        processors: 1,
        temp_mb: 64,
        user: "65534:65534".into(),
    });
    // Bounds a test that keeps running when chennai itself is killed.
    args.push(format!("--ulimit=cpu={seconds}"));
    args.push("--ulimit=nofile=1024".into());
    args.extend(without_proxies(s.podman));
    args.push("--env=HOME=/tmp".into());
    args.push(format!("--env={MARKER_VARIABLE}={}", s.marker));
    args.push(format!("--env={DONE_VARIABLE}={}", s.done));
    if s.input.is_some() {
        args.push(format!("--env={INPUT_VARIABLE}={INPUT_PATH}"));
    }
    if let Some(case) = s.case {
        args.push(format!("--env={CASE_VARIABLE}={case}"));
    }
    args.push(format!("--name={}", s.name));
    args.push(format!("--label={}", s.label));
    args.push(format!("--mount={}", bind(&s.source, "/src")));
    args.push(format!("--mount={}", bind(&s.files, "/repro")));
    if let Some((copy, target)) = &s.overlay {
        args.push(format!("--mount={}", bind(copy, &format!("/src/{target}"))));
    }
    if let Some(input) = &s.input {
        args.push(format!("--mount={}", bind(input, INPUT_PATH)));
    }
    args.push("--workdir=/repro".into());
    args.push("--entrypoint=/bin/sh".into());
    args.push(s.image.clone());
    args.push("-c".into());
    args.push(s.command.clone());
    args
}

/// A container runtime that answers.
#[derive(Debug, Clone)]
pub struct Runtime {
    pub(crate) program: PathBuf,
    pub(crate) podman: bool,
}

impl Runtime {
    /// Docker, else podman. Only programs in absolute directories of `PATH` are considered, and
    /// none inside the analyzed project.
    pub(crate) fn find(source: &Path) -> Option<Runtime> {
        let path = crate::shared::environment::var_os("PATH")?;
        for name in ["docker", "podman"] {
            let found = std::env::split_paths(&path)
                .filter(|dir| dir.is_absolute() && !dir.starts_with(source))
                .map(|dir| dir.join(format!("{name}{}", std::env::consts::EXE_SUFFIX)))
                .find(|p| p.is_file());
            let Some(program) = found else { continue };
            let runtime = Runtime { program, podman: name == "podman" };
            if runtime.call(&["info"], Duration::from_secs(20)).is_some() {
                return Some(runtime);
            }
        }
        None
    }

    /// The output of a command of the runtime that succeeds within `timeout`.
    pub(crate) fn call(&self, args: &[&str], timeout: Duration) -> Option<String> {
        let mut child = Launch::new(Tool::Container, &self.program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Errors::Null)
            .spawn()
            .ok()?;
        let mut stdout = child.take_stdout()?;
        let reader = std::thread::spawn(move || {
            let mut out = String::new();
            let _ = stdout.read_to_string(&mut out);
            out
        });
        let start = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let out = reader.join().ok()?;
                    return status.success().then_some(out);
                }
                Ok(None) if start.elapsed() < timeout => std::thread::sleep(Duration::from_millis(50)),
                _ => {
                    child.kill();
                    return None;
                }
            }
        }
    }

    pub(crate) fn has_image(&self, image: &str) -> bool {
        self.call(&["image", "inspect", image], Duration::from_secs(30)).is_some()
    }

    /// The local images that are official ones, which say nothing about the user's own work.
    pub(crate) fn official_images(&self) -> Vec<String> {
        let listed = self
            .call(&["image", "ls", "--format", "{{.Repository}}:{{.Tag}}"], Duration::from_secs(30))
            .unwrap_or_default();
        let mut images: Vec<String> = listed
            .lines()
            .map(str::trim)
            .filter(|l| {
                let name = l.strip_prefix("docker.io/library/").unwrap_or(l);
                // Microsoft publishes those of .NET only in a registry of its own.
                let official = !name.contains('/') || name.starts_with("mcr.microsoft.com/dotnet/sdk:");
                official && !name.contains("<none>") && valid_image(l)
            })
            .map(String::from)
            .collect();
        images.sort();
        images.dedup();
        images.truncate(30);
        images
    }

    pub(crate) fn remove(&self, name: &str) {
        let _ = self.call(&["rm", "--force", name], Duration::from_secs(30));
    }
}

/// An image reference that cannot be read as an option.
pub(crate) fn valid_image(image: &str) -> bool {
    image.len() <= 255
        && image.starts_with(|c: char| c.is_ascii_alphanumeric())
        && image.chars().all(|c| c.is_ascii_alphanumeric() || "._-/:@".contains(c))
}

#[derive(Debug)]
pub(super) struct RunOutput {
    /// `None` when the runtime did not start or the run was stopped.
    pub(super) exit: Option<i32>,
    pub(super) timed_out: bool,
    pub(super) cancelled: bool,
    pub(super) printed_marker: bool,
    /// Whether the test said that it came to its end.
    pub(super) printed_done: bool,
    /// The end of standard output and standard error.
    pub(super) output: String,
}

/// Read a stream to its end, keeping its last bytes and noting which of `marks` passed by.
pub(super) fn drain<const N: usize>(mut stream: impl Read, marks: &[Vec<u8>; N]) -> ([bool; N], Vec<u8>) {
    let mut tail: Vec<u8> = Vec::new();
    let mut seen = [false; N];
    let mut buffer = [0u8; 8192];
    while let Ok(n) = stream.read(&mut buffer) {
        if n == 0 {
            break;
        }
        let before = tail.len();
        tail.extend_from_slice(&buffer[..n]);
        for (seen, mark) in seen.iter_mut().zip(marks) {
            // The tail is longer than a mark, so one that is split between reads is found.
            let from = before.saturating_sub(mark.len());
            *seen |= tail[from..].windows(mark.len()).any(|w| w == mark);
        }
        let excess = tail.len().saturating_sub(MAX_OUTPUT_BYTES);
        tail.drain(..excess);
    }
    (seen, tail)
}

/// Run one container and remove it, whatever happens.
pub(super) fn run_sandbox(runtime: &Runtime, sandbox: &Sandbox, cancel: &AtomicBool) -> Result<RunOutput, String> {
    run::note_containers(&runtime.program).map_err(|e| format!("cannot note the container: {e}"))?;
    let mut launch = Launch::new(Tool::Container, &runtime.program);
    launch.reads(&sandbox.source).reads(&sandbox.files);
    if let Some((copy, _)) = &sandbox.overlay {
        launch.reads(copy);
    }
    if let Some(input) = &sandbox.input {
        launch.reads(input);
    }
    let mut child = launch
        .args(container_args(sandbox))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Errors::Piped)
        .spawn()
        .map_err(|e| format!("cannot start the container runtime: {e}"))?;
    let stdout = child.take_stdout().ok_or("no output")?;
    let stderr = child.take_stderr().ok_or("no output")?;
    let marks = [sandbox.marker.clone().into_bytes(), sandbox.done.clone().into_bytes()];
    let marks_too = marks.clone();
    let out = std::thread::spawn(move || drain(stdout, &marks));
    let err = std::thread::spawn(move || drain(stderr, &marks_too));

    let start = Instant::now();
    let (mut timed_out, mut cancelled) = (false, false);
    let exit = loop {
        if let Ok(Some(status)) = child.try_wait() {
            break status.code();
        }
        timed_out = start.elapsed() > sandbox.timeout;
        cancelled = cancel.load(Ordering::Relaxed);
        if timed_out || cancelled {
            runtime.remove(&sandbox.name);
            child.kill();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    // `--rm` removes it after a normal end; this covers a client that died first.
    runtime.remove(&sandbox.name);

    let (seen_out, tail_out) = out.join().map_err(|_| "cannot read the output")?;
    let (seen_err, tail_err) = err.join().map_err(|_| "cannot read the output")?;
    let mut output = String::from_utf8_lossy(&tail_out).into_owned();
    if !tail_err.is_empty() {
        output.push_str("\n--- standard error ---\n");
        output.push_str(&String::from_utf8_lossy(&tail_err));
    }
    Ok(RunOutput {
        exit,
        timed_out,
        cancelled,
        printed_marker: seen_out[0] || seen_err[0],
        printed_done: seen_out[1] || seen_err[1],
        output: redact_secrets(&output),
    })
}

/// A marker no file can contain in advance.
pub(crate) fn random_hex() -> String {
    let part = || {
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u32(std::process::id());
        format!("{:016x}", hasher.finish())
    };
    format!("{}{}", part(), part())[..24].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sandbox() -> Sandbox {
        Sandbox {
            podman: false,
            name: "chennai-repro-x".into(),
            label: "chennai.run=chennai-run-x".into(),
            image: "debian:stable-slim".into(),
            source: "/work/project".into(),
            files: "/work/reports/reproducers/F-1/run-1/files".into(),
            overlay: None,
            input: None,
            case: None,
            marker: "CHENNAI-abc".into(),
            done: "CHENNAI-DONE-abc".into(),
            command: "sh t.sh; --privileged".into(),
            timeout: Duration::from_secs(30),
        }
    }

    #[test]
    fn every_flag_of_the_sandbox() {
        let expected = [
            "run",
            "--rm",
            "--pull=never",
            "--network=none",
            "--ipc=none",
            "--read-only",
            "--tmpfs=/tmp:rw,exec,nosuid,nodev,size=64m,mode=1777",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--user=65534:65534",
            "--memory=512m",
            "--memory-swap=512m",
            "--pids-limit=256",
            "--cpus=1",
            "--no-healthcheck",
            "--log-driver=none",
            "--ulimit=cpu=30",
            "--ulimit=nofile=1024",
            "--env=HTTP_PROXY=",
            "--env=http_proxy=",
            "--env=HTTPS_PROXY=",
            "--env=https_proxy=",
            "--env=FTP_PROXY=",
            "--env=ftp_proxy=",
            "--env=ALL_PROXY=",
            "--env=all_proxy=",
            "--env=NO_PROXY=",
            "--env=no_proxy=",
            "--env=HOME=/tmp",
            "--env=CHENNAI_MARKER=CHENNAI-abc",
            "--env=CHENNAI_DONE=CHENNAI-DONE-abc",
            "--name=chennai-repro-x",
            "--label=chennai.run=chennai-run-x",
            "--mount=type=bind,source=/work/project,target=/src,readonly",
            "--mount=type=bind,source=/work/reports/reproducers/F-1/run-1/files,target=/repro,readonly",
            "--workdir=/repro",
            "--entrypoint=/bin/sh",
            "debian:stable-slim",
            "-c",
            "sh t.sh; --privileged",
        ];
        assert_eq!(container_args(&sandbox()), expected);

        let mut other = sandbox();
        other.podman = true;
        other.overlay = Some(("/work/empty".into(), "src/a.py".into()));
        let args = container_args(&other);
        assert!(args.contains(&"--http-proxy=false".to_string()));
        assert!(args.contains(&"--mount=type=bind,source=/work/empty,target=/src/src/a.py,readonly".to_string()));
        assert_eq!(args.len(), expected.len() + 2);

        other.input = Some("/work/input-plain".into());
        other.case = Some("attack");
        let args = container_args(&other);
        for flag in [
            "--env=CHENNAI_INPUT=/chennai-input",
            "--env=CHENNAI_CASE=attack",
            "--mount=type=bind,source=/work/input-plain,target=/chennai-input,readonly",
        ] {
            assert!(args.contains(&flag.to_string()), "{flag}");
        }
        assert_eq!(args.len(), expected.len() + 5);
    }

    #[test]
    fn image_names_cannot_be_options() {
        assert!(valid_image("docker.io/library/python:3.13@sha256:ab"));
        for bad in ["--privileged", "-v", "a b", "", "a;b"] {
            assert!(!valid_image(bad), "{bad}");
        }
    }

    #[test]
    fn the_marker_is_found_across_reads_and_the_output_stays_short() {
        struct Pieces(Vec<&'static [u8]>);
        impl Read for Pieces {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                if self.0.is_empty() {
                    return Ok(0);
                }
                let piece = self.0.remove(0);
                buffer[..piece.len()].copy_from_slice(piece);
                Ok(piece.len())
            }
        }
        let ([seen, done], tail) = drain(Pieces(vec![b"xx MAR", b"KER yy DO", b"NE"]), &[b"MARKER".to_vec(), b"DONE".to_vec()]);
        assert!(done);
        assert!(seen);
        assert_eq!(tail, b"xx MARKER yy DONE");
        let long = vec![b'a'; MAX_OUTPUT_BYTES * 3];
        let ([seen], tail) = drain(&long[..], &[b"MARKER".to_vec()]);
        assert!(!seen);
        assert_eq!(tail.len(), MAX_OUTPUT_BYTES);
    }

    #[test]
    fn markers_differ() {
        assert_ne!(random_hex(), random_hex());
        assert_eq!(random_hex().len(), 24);
    }
}
