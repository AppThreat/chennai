//! What a program in another terminal is started with goes through a file that only the user can
//! read, so that no key is put on a command line. `chennai terminal-run <file>` takes it from there.

use super::{Kind, Launch};
use serde::{Deserialize, Serialize};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Command;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// The first argument that makes chennai run what a file holds.
pub const RUN: &str = "terminal-run";
/// Set for a program that was opened in another terminal, to its word.
pub const OPENED_IN: &str = "CHENNAI_OPENED_IN";

/// Variables that describe the terminal that a program runs in, by name and by how they begin.
const LEFT_OUT: [&str; 17] = [
    "TERM", "TERMINFO", "TERMINFO_DIRS", "COLORTERM", "COLORFGBG", "SHLVL", "PWD", "OLDPWD", "_", "STY",
    "WINDOWID", "LINES", "COLUMNS", "TERM_SESSION_ID", "VTE_VERSION", "TERMINAL_EMULATOR", OPENED_IN,
];
const BEGINNINGS: [&str; 13] = [
    "TERM_PROGRAM", "REX_", "GHOSTTY_", "TMUX", "ITERM_", "KITTY_", "WEZTERM_", "ALACRITTY_", "KONSOLE_",
    "GNOME_TERMINAL_", "LC_TERMINAL", "ZELLIJ", "WT_",
];
/// The language of the terminal, for a caller that was not started from one and has none.
#[cfg(unix)]
const LOCALE: [&str; 3] = ["LANG", "LC_ALL", "LC_CTYPE"];

/// Whether a variable belongs to a terminal.
pub(super) fn of_a_terminal(name: &OsStr) -> bool {
    let Some(name) = name.to_str() else { return false };
    LEFT_OUT.contains(&name) || BEGINNINGS.iter().any(|b| name.starts_with(b))
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Run {
    terminal: Kind,
    program: OsString,
    args: Vec<OsString>,
    cwd: OsString,
    env: Vec<(OsString, OsString)>,
    #[serde(default)]
    plain: bool,
}

/// A written file that waits to be taken.
pub(super) struct Handover {
    pub file: PathBuf,
    /// Removed with this value, when the program did not do it.
    _folder: tempfile::TempDir,
}

impl Handover {
    pub fn write(kind: Kind, launch: &Launch) -> Result<Handover, String> {
        let failed = |e: std::io::Error| format!("the program could not be handed over: {e}");
        let folder = crate::shared::run::temp_dir("terminal").map_err(failed)?;
        let file = folder.path().join("handover.json");
        let run = Run {
            terminal: kind,
            program: launch.program.clone().into(),
            args: launch.args.clone(),
            cwd: launch.cwd.clone().into(),
            env: launch.env.iter().filter(|(name, _)| !of_a_terminal(name)).cloned().collect(),
            plain: launch.plain,
        };
        let text = serde_json::to_vec(&run).map_err(|e| failed(e.into()))?;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            std::fs::set_permissions(folder.path(), std::fs::Permissions::from_mode(0o700)).map_err(failed)?;
            options.mode(0o600);
        }
        std::io::Write::write_all(&mut options.open(&file).map_err(failed)?, &text).map_err(failed)?;
        Ok(Handover { file, _folder: folder })
    }

    /// Wait until the program has removed the file.
    pub fn taken(self, limit: Duration) -> Result<(), String> {
        let start = Instant::now();
        while self.file.symlink_metadata().is_ok() {
            // One that is gone by now was taken at the last moment.
            if start.elapsed() > limit && std::fs::remove_file(&self.file).is_ok() {
                return Err(format!("the program did not start within {} seconds", limit.as_secs()));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    }
}

/// Why a file with these properties is not taken.
fn refused(link: bool, file: bool, mine: bool, mode: u32) -> Option<&'static str> {
    match () {
        () if link => Some("it is a link"),
        () if !file => Some("it is not a file"),
        () if !mine => Some("another user owns it"),
        () if mode & 0o077 != 0 => Some("others can read or change it"),
        () => None,
    }
}

/// Read what `file` holds, and remove the file and its folder.
fn take(file: &Path) -> Result<Run, String> {
    let failed = |why: String| format!("{}: {why}", file.display());
    let there = file.symlink_metadata().map_err(|e| failed(e.to_string()))?;
    #[cfg(unix)]
    let mode = std::os::unix::fs::PermissionsExt::mode(&there.permissions());
    #[cfg(not(unix))]
    let mode = 0;
    let link = there.file_type().is_symlink();
    if let Some(why) = refused(link, there.is_file(), crate::shared::run::is_mine(&there), mode) {
        return Err(failed(format!("not run, because {why}")));
    }
    let text = std::fs::read(file).map_err(|e| failed(e.to_string()))?;
    // A file that chennai did not write stays as it is.
    let run = serde_json::from_slice(&text).map_err(|e| failed(format!("not run: {e}")))?;
    std::fs::remove_file(file).map_err(|e| failed(e.to_string()))?;
    if let Some(folder) = file.parent() {
        // Only when it is empty.
        let _ = std::fs::remove_dir(folder);
    }
    Ok(run)
}

/// The environment of the program: that of the caller, and of the terminal what describes it.
#[cfg(unix)]
fn environment(run: &Run, own: impl Iterator<Item = (OsString, OsString)>) -> Vec<(OsString, OsString)> {
    // What another terminal left behind, such as in the server of tmux that was started from it.
    let others: &[&str] = match run.terminal {
        Kind::Ghostty => &["REX_", "TMUX"],
        Kind::Rex => &["GHOSTTY_", "TMUX"],
        Kind::Tmux => &["REX_", "GHOSTTY_"],
    };
    let mut env: Vec<_> = run.env.iter().filter(|(name, _)| !of_a_terminal(name)).cloned().collect();
    for (name, value) in own {
        let Some(word) = name.to_str() else { continue };
        let left_out = others.iter().any(|o| word.starts_with(o)) || ["STY", "PWD", OPENED_IN].contains(&word);
        let missing = LOCALE.contains(&word) && !env.iter().any(|(n, _)| LOCALE.iter().any(|l| n == l));
        if !left_out && (of_a_terminal(&name) || missing) {
            env.push((name, value));
        }
    }
    env.push(("PWD".into(), run.cwd.clone()));
    if !run.plain {
        env.push((OPENED_IN.into(), run.terminal.word().into()));
    }
    env
}

/// Keeps the pane, and with it the message, when the program fails. One that Ctrl+C or a request to
/// end stopped (130 and 143) has nothing to tell. The program and its arguments
/// are the parameters of the script and never part of its text.
#[cfg(unix)]
const KEEP: &str = r#""$@"
status=$?
case "$status" in
0 | 130 | 143) ;;
*)
    printf '\n%s ended with status %s. Press Enter to close.\n' "$1" "$status"
    read -r answer
    ;;
esac
"#;

/// Closes the pane of the script. On macOS Ghostty keeps one whose command has ended until a key is
/// pressed. Where this fails, that is what happens.
#[cfg(unix)]
const CLOSE: &str = r#"/usr/bin/osascript - "$(tty)" >/dev/null 2>&1 <<'END'
on run argv
    tell application id "com.mitchellh.ghostty"
        repeat with pane in terminals
            if (tty of pane) is (item 1 of argv) then
                close pane
                return
            end if
        end repeat
    end tell
end run
END
"#;

/// What the shell of a pane in `kind` runs.
#[cfg(unix)]
fn script(kind: Kind, mac: bool, plain: bool) -> String {
    let close = if mac && kind == Kind::Ghostty { CLOSE } else { "" };
    let run = if plain { "\"$@\"\nstatus=$?\n" } else { KEEP };
    format!("{run}{close}exit \"$status\"")
}

#[cfg(unix)]
fn command(run: &Run, own: impl Iterator<Item = (OsString, OsString)>) -> Command {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", &script(run.terminal, cfg!(target_os = "macos"), run.plain), "chennai"]).arg(&run.program).args(&run.args);
    command.env_clear().envs(environment(run, own));
    command.current_dir(&run.cwd);
    command
}

/// Run what `file` holds. Returns only when that fails.
fn run(file: &Path) -> String {
    let run = match take(file) {
        Ok(run) => run,
        Err(why) => return why,
    };
    #[cfg(unix)]
    {
        let error = std::os::unix::process::CommandExt::exec(&mut command(&run, std::env::vars_os()));
        format!("{} did not start: {error}", Path::new(&run.program).display())
    }
    #[cfg(not(unix))]
    {
        let _ = run;
        "terminal-run is for macOS and Linux".into()
    }
}

/// When the first argument is [`RUN`], run what the file of the second one holds and never return.
/// Each program that opens terminals calls this first in `main`.
pub fn run_if_asked() {
    let mut args = std::env::args_os().skip(1);
    if args.next().is_none_or(|a| a != RUN) {
        return;
    }
    let why = match args.next() {
        Some(file) => run(Path::new(&file)),
        None => format!("{RUN} needs a file"),
    };
    eprintln!("chennai: {why}");
    // Long enough to be read, when the pane closes with this program.
    std::thread::sleep(Duration::from_secs(5));
    std::process::exit(2);
}

static OPENED: OnceLock<Option<Kind>> = OnceLock::new();

/// Note which terminal this program was opened in, and take the variable out of the environment,
/// so that nothing that is started from here takes it for its own. Call it before there are threads.
pub fn take_opened_in() {
    OPENED.get_or_init(|| {
        let value = std::env::var(OPENED_IN).ok()?;
        // SAFETY: no other thread runs yet.
        unsafe { std::env::remove_var(OPENED_IN) };
        Kind::ALL.into_iter().find(|kind| kind.word() == value)
    });
}

/// The terminal that [`take_opened_in`] noted.
pub(super) fn opened_in() -> Option<Kind> {
    OPENED.get().copied().flatten()
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn pair(name: &str, value: &str) -> (OsString, OsString) {
        (name.into(), value.into())
    }

    fn launch() -> Launch {
        Launch {
            program: "/opt/my tools/vim".into(),
            args: vec!["+3".into(), "a \"b\" $c 'd'.rs".into()],
            cwd: "/".into(),
            env: vec![
                pair("PATH", "/bin"),
                pair("ANTHROPIC_API_KEY", "secret"),
                pair("TERM", "xterm"),
                pair("TERM_PROGRAM_VERSION", "1"),
                pair("REX_BLOCK", "block:old"),
                pair("TMUX_PANE", "%1"),
            ],
            label: "vim".into(),
            project: None,
            plain: false,
            keep_focus: false,
        }
    }

    #[test]
    fn the_file_is_for_the_user_alone_and_holds_no_variable_of_the_terminal() {
        let handover = Handover::write(Kind::Rex, &launch()).unwrap();
        let mode = |path: &Path| path.metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&handover.file), 0o600);
        assert_eq!(mode(handover.file.parent().unwrap()), 0o700);
        let run = take(&handover.file).unwrap();
        assert_eq!(run.env, [pair("PATH", "/bin"), pair("ANTHROPIC_API_KEY", "secret")]);
        assert_eq!(run.args, launch().args);
    }

    #[test]
    fn taking_the_file_removes_it_and_its_folder_before_the_program_runs() {
        let handover = Handover::write(Kind::Ghostty, &launch()).unwrap();
        let folder = handover.file.parent().unwrap().to_path_buf();
        take(&handover.file).unwrap();
        assert!(!handover.file.exists() && !folder.exists());
        handover.taken(Duration::from_secs(1)).unwrap();
    }

    #[test]
    fn a_file_that_nothing_takes_is_removed_after_the_wait() {
        let handover = Handover::write(Kind::Rex, &launch()).unwrap();
        let file = handover.file.clone();
        assert!(handover.taken(Duration::from_millis(50)).unwrap_err().contains("did not start"));
        assert!(!file.exists());
    }

    #[test]
    fn a_link_a_file_of_others_and_one_that_others_can_read_are_refused() {
        assert_eq!(refused(false, true, true, 0o100600), None);
        assert!(refused(true, false, true, 0o600).unwrap().contains("link"));
        assert!(refused(false, false, true, 0o600).is_some());
        assert!(refused(false, true, false, 0o600).unwrap().contains("another user"));
        for mode in [0o640, 0o604, 0o620, 0o602] {
            assert!(refused(false, true, true, mode).unwrap().contains("others"), "{mode:o}");
        }

        let handover = Handover::write(Kind::Rex, &launch()).unwrap();
        let link = handover.file.with_file_name("link");
        std::os::unix::fs::symlink(&handover.file, &link).unwrap();
        assert!(take(&link).unwrap_err().contains("link"));
        std::fs::set_permissions(&handover.file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(take(&handover.file).unwrap_err().contains("others"));
        assert!(handover.file.exists() && link.symlink_metadata().is_ok());
    }

    #[test]
    fn a_file_that_chennai_did_not_write_is_left_as_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("own");
        std::fs::write(&file, "{\"program\": \"x\"}").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(take(&file).is_err());
        assert!(file.exists());
    }

    #[test]
    fn the_program_gets_the_environment_of_the_caller_and_what_describes_the_new_terminal() {
        let run = Run {
            terminal: Kind::Ghostty,
            program: "vim".into(),
            args: Vec::new(),
            cwd: "/work".into(),
            env: vec![pair("PATH", "/caller"), pair("TERM", "dumb")],
            plain: false,
        };
        let own = [
            pair("PATH", "/terminal"),
            pair("HOME", "/h"),
            pair("TERM", "xterm-ghostty"),
            pair("GHOSTTY_SURFACE_ID", "7"),
            pair("REX_BLOCK", "block:stale"),
            pair("TMUX", "x"),
            pair("LANG", "en_GB.UTF-8"),
        ];
        assert_eq!(
            environment(&run, own.into_iter()),
            [
                pair("PATH", "/caller"),
                pair("TERM", "xterm-ghostty"),
                pair("GHOSTTY_SURFACE_ID", "7"),
                pair("LANG", "en_GB.UTF-8"),
                pair("PWD", "/work"),
                pair("CHENNAI_OPENED_IN", "ghostty"),
            ]
        );
    }

    #[test]
    fn only_ghostty_on_macos_is_told_to_close_the_pane() {
        assert!(script(Kind::Ghostty, true, false).contains("close pane"));
        for other in [script(Kind::Ghostty, false, false), script(Kind::Rex, true, false)] {
            assert!(!other.contains("osascript") && other.ends_with("esac\nexit \"$status\""), "{other}");
        }
        // A shell of the user closes its pane whatever it ends with.
        assert!(!script(Kind::Rex, true, true).contains("Press Enter"));
    }

    #[test]
    fn the_arguments_reach_the_program_as_they_are_and_a_failure_keeps_the_pane() {
        let run = |program: &str, args: &[&str]| Run {
            terminal: Kind::Rex,
            program: program.into(),
            args: args.iter().map(Into::into).collect(),
            cwd: "/".into(),
            env: vec![pair("PATH", "/usr/bin:/bin")],
            plain: false,
        };
        let words = ["a b", "say \"x\"", "$HOME", "it's"];
        let mut args = vec!["%s|"];
        args.extend(words);
        let output = command(&run("/usr/bin/printf", &args), std::iter::empty()).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&output.stdout), "a b|say \"x\"|$HOME|it's|");
        let failed = command(&run("/bin/sh", &["-c", "exit 3"]), std::iter::empty())
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        assert_eq!(failed.status.code(), Some(3));
        assert!(String::from_utf8_lossy(&failed.stdout).contains("ended with status 3. Press Enter"));
        let stopped = command(&run("/bin/sh", &["-c", "exit 130"]), std::iter::empty()).output().unwrap();
        assert_eq!((stopped.status.code(), stopped.stdout.len()), (Some(130), 0));
    }
}
