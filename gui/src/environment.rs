//! A program that is started from the Finder or a desktop entry has a short `PATH`, on which
//! cdxgen, atom, npm and java are not found. Then the login shell of the user is asked, once, what
//! its environment is.

use std::ffi::OsString;
use std::io::IsTerminal;
use std::sync::{Arc, OnceLock};

/// Set when the shell has answered or was given up.
pub type Ready = Arc<OnceLock<()>>;

/// Taken from the shell when the program does not have them: what Java programs need, and the
/// variables of chennai's model.
const IF_MISSING: [&str; 8] = [
    "JAVA_HOME",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_BASE_URL",
    "OPENAI_API_KEY",
    "CHENNAI_PROVIDER",
    "CHENNAI_MODEL",
    "CHENNAI_BASE_URL",
];

/// Whether nothing of a terminal is connected. `chennai gui` leaves its terminal for errors.
fn without_terminal() -> bool {
    !std::io::stdin().is_terminal() && !std::io::stdout().is_terminal() && !std::io::stderr().is_terminal()
}

/// Ask the shell beside the window, on a system and in a case where that is needed.
pub fn ask_in_background() -> Option<Ready> {
    if !cfg!(unix) || !without_terminal() {
        return None;
    }
    let ready = Ready::default();
    let done = ready.clone();
    let asked = std::thread::Builder::new().name("chennai-shell".into()).spawn(move || {
        #[cfg(unix)]
        if let Some(found) = shell::ask(&shell::of_the_user(), shell::LIMIT) {
            chennai::shared::environment::add(taken(found, |name| std::env::var_os(name)));
        }
        let _ = done.set(());
    });
    asked.is_ok().then_some(ready)
}

/// What is taken over from the environment that the shell has, given the own one.
pub fn taken(
    found: Vec<(String, OsString)>,
    own: impl Fn(&str) -> Option<OsString>,
) -> Vec<(OsString, OsString)> {
    let mut out = Vec::new();
    for (name, value) in found {
        if value.is_empty() {
            continue;
        }
        if name == "PATH" {
            // The folders of the shell first, then those that only this program has.
            let mut folders: Vec<_> = std::env::split_paths(&value).collect();
            for folder in own("PATH").iter().flat_map(std::env::split_paths) {
                if !folders.contains(&folder) {
                    folders.push(folder);
                }
            }
            if let Ok(path) = std::env::join_paths(folders) {
                out.push((name.into(), path));
            }
        } else if IF_MISSING.contains(&name.as_str()) && own(&name).is_none_or(|v| v.is_empty()) {
            out.push((name.into(), value));
        }
    }
    out
}

#[cfg(unix)]
pub mod shell {
    use std::ffi::OsString;
    use std::io::Read;
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::Duration;

    /// How long the shell has to answer.
    pub const LIMIT: Duration = Duration::from_secs(5);

    // What the files of a shell print comes before the first marker.
    const BEGIN: &[u8] = b"chennai-environment-begins\0";
    const END: &[u8] = b"chennai-environment-ends\0";
    const SCRIPT: &str = "printf 'chennai-environment-begins\\0'; /usr/bin/env -0; printf 'chennai-environment-ends\\0'";

    /// The shell that the desktop was given from the password database, or else that of the system.
    pub fn of_the_user() -> PathBuf {
        let named = std::env::var_os("SHELL").map(PathBuf::from).filter(|p| p.is_absolute());
        named.unwrap_or_else(|| if cfg!(target_os = "macos") { "/bin/zsh" } else { "/bin/sh" }.into())
    }

    /// The environment of an interactive login shell, or nothing when it does not say it in time.
    pub fn ask(shell: &Path, limit: Duration) -> Option<Vec<(String, OsString)>> {
        let mut child = Command::new(shell)
            .args(["-ilc", SCRIPT])
            // Never the project.
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .ok()?;
        let mut pipe = child.stdout.take()?;
        let (tx, rx) = mpsc::channel();
        // Something that the shell started can hold the pipe open, so the end is not waited for.
        std::thread::spawn(move || {
            let (mut said, mut part) = (Vec::new(), [0; 8192]);
            while let Ok(n @ 1..) = pipe.read(&mut part) {
                said.extend_from_slice(&part[..n]);
                if said.ends_with(END) || said.len() > 4 << 20 {
                    break;
                }
            }
            let _ = tx.send(said);
        });
        let said = rx.recv_timeout(limit).ok();
        let _ = child.kill();
        let _ = child.wait();
        read(&said?)
    }

    fn read(said: &[u8]) -> Option<Vec<(String, OsString)>> {
        let find = |needle: &[u8]| said.windows(needle.len()).position(|w| w == needle);
        let inside = said.get(find(BEGIN)? + BEGIN.len()..find(END)?)?;
        Some(
            inside
                .split(|b| *b == 0)
                .filter_map(|entry| {
                    let at = entry.iter().position(|b| *b == b'=')?;
                    let name = String::from_utf8(entry[..at].to_vec()).ok()?;
                    Some((name, OsString::from_vec(entry[at + 1..].to_vec())))
                })
                .collect(),
        )
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn fake(dir: &std::path::Path, body: &str) -> std::path::PathBuf {
        let file = dir.join("shell");
        // The file is written by another process. A process that a test beside this one starts could otherwise
        // hold it open for writing, and then it does not start: "Text file busy".
        let script = "printf '#!/bin/sh\\n%s\\n' \"$1\" > \"$0\" && chmod 755 \"$0\"";
        let written = std::process::Command::new("/bin/sh").args(["-c", script]).arg(&file).arg(body).status();
        assert!(written.unwrap().success());
        file
    }

    #[test]
    fn the_path_of_the_shell_is_taken_and_the_rest_only_when_it_is_missing() {
        let dir = tempfile::tempdir().unwrap();
        // Its profile prints a greeting, then it runs the script it is given.
        let shell = fake(
            dir.path(),
            "echo welcome; unset ANTHROPIC_AUTH_TOKEN ANTHROPIC_BASE_URL OPENAI_API_KEY CHENNAI_PROVIDER CHENNAI_MODEL CHENNAI_BASE_URL; export PATH=/opt/tools:/usr/bin JAVA_HOME=/opt/java ANTHROPIC_API_KEY=theirs OTHER=x\n\
             test \"$1\" = -ilc && test \"$(pwd)\" = / && exec /bin/sh -c \"$2\"",
        );
        let found = shell::ask(&shell, shell::LIMIT).expect("an answer");
        let own = |name: &str| match name {
            "PATH" => Some("/usr/bin:/bin".into()),
            "ANTHROPIC_API_KEY" => Some("mine".into()),
            _ => None,
        };
        let mut taken: Vec<(String, String)> = taken(found, own)
            .into_iter()
            .map(|(n, v)| (n.into_string().unwrap(), v.into_string().unwrap()))
            .collect();
        taken.sort();
        let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!(taken, [pair("JAVA_HOME", "/opt/java"), pair("PATH", "/opt/tools:/usr/bin:/bin")]);
    }

    #[test]
    fn a_shell_that_does_not_answer_is_given_up() {
        let dir = tempfile::tempdir().unwrap();
        let shell = fake(dir.path(), "exec sleep 30");
        let start = Instant::now();
        assert!(shell::ask(&shell, Duration::from_millis(300)).is_none());
        assert!(start.elapsed() < Duration::from_secs(5));
        assert!(shell::ask(&dir.path().join("none"), shell::LIMIT).is_none());
    }
}
