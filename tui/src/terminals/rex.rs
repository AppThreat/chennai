//! Opening a program in Rex, through its command line, which answers in JSON.

use super::detect::{Host, System};
use super::workspace::{CHENNAI_WIDTH, Commands, SHELL_HEIGHT, Workspace};
use super::{Kind, Launch, Opened, Place, answer, complaint};
use serde_json::Value;
use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

/// Longer than the limit that the program sets itself for one request.
const LIMIT: Duration = Duration::from_secs(20);

/// Said when no window of the application shows a session that a tab could be opened in.
const NEW_SESSION: &str = "opened in a new session in Rex, which you see when a Rex app connects to this machine";

/// The arguments that are common to the three ways, with the command after `--`.
fn with_command(mut args: Vec<OsString>, cwd: &Path, command: &[OsString]) -> Vec<OsString> {
    args.extend(["-c".into(), cwd.into(), "--shell=none".into(), "--json".into(), "--".into()]);
    args.extend_from_slice(command);
    args
}

fn words(list: &[&str]) -> Vec<OsString> {
    list.iter().map(Into::into).collect()
}

fn split_args(block: &str, label: &str, cwd: &Path, command: &[OsString], focus: bool) -> Vec<OsString> {
    let mut args = words(&["split", "-b", block, "--split=right", "--label", label]);
    if !focus {
        args.push("--focus=false".into());
    }
    with_command(args, cwd, command)
}

fn window_args(session: &str, label: &str, cwd: &Path, command: &[OsString]) -> Vec<OsString> {
    with_command(words(&["window", "new", label, "-s", session]), cwd, command)
}

fn session_args(label: &str, cwd: &Path, command: &[OsString]) -> Vec<OsString> {
    with_command(words(&["new", label]), cwd, command)
}

/// The clients of the Rex application.
fn apps(clients: &Value) -> impl Iterator<Item = &Value> {
    clients["clients"].as_array().into_iter().flatten().filter(|c| c["info"]["kind"] == "app")
}

/// The session that a window of the Rex application shows.
fn session_of_the_app(clients: &Value) -> Option<String> {
    let shown = |client: &Value| client["session_ids"].as_array()?.first()?.as_str().map(str::to_string);
    apps(clients).find_map(shown)
}

/// The ID of the new pane. `rex new` puts it in the first window of the session.
fn pane(made: &Value) -> Option<String> {
    let block = |of: &Value| of["block_ids"][0].as_str().map(str::to_string);
    block(made).or_else(|| block(&made["initial_windows"][0]))
}

/// What `rex` with `args` answers.
fn ask<I: IntoIterator<Item = impl AsRef<OsStr>>>(host: &Host, rex: &Path, args: I) -> Result<Value, String> {
    let mut command = Command::new(rex);
    command.args(args).env_clear().envs(host.env_without_secrets());
    let output = answer(command, "", LIMIT)?;
    if !output.status.success() {
        return Err(format!("Rex: {}", complaint(&output)));
    }
    serde_json::from_slice(&output.stdout).map_err(|e| format!("Rex gave an answer that cannot be read: {e}"))
}

pub(super) fn open(host: &Host, rex: &Path, launch: &Launch, place: Place, command: &[OsString]) -> Result<Opened, String> {
    let block = (host.runs_in(Kind::Rex)).then(|| host.var("REX_BLOCK")).flatten().and_then(OsStr::to_str);
    let (label, cwd) = (launch.label.as_str(), launch.cwd.as_path());
    let (made, said) = match (place, block) {
        (Place::Beside, Some(block)) => {
            (ask(host, rex, split_args(block, label, cwd, command, !launch.keep_focus))?, "opened in a split in Rex")
        }
        _ => {
            let session = match block {
                Some(block) => ask(host, rex, ["block", "inspect", block, "--json"])?["session_id"]
                    .as_str()
                    .map(str::to_string),
                None => session_of_the_app(&ask(host, rex, ["client", "ls", "--json"])?),
            };
            match session {
                Some(session) => {
                    (ask(host, rex, window_args(&session, label, cwd, command))?, "opened in a new tab in Rex")
                }
                None => (ask(host, rex, session_args(label, cwd, command))?, NEW_SESSION),
            }
        }
    };
    if said != "opened in a split in Rex" {
        bring_forward(host);
    }
    Ok(Opened { said: said.into(), pane: pane(&made), attach: None })
}

/// Bring the application forward, where that can be asked for. The pane is there also when it
/// cannot.
fn bring_forward(host: &Host) {
    if host.system == System::Mac {
        let mut front = Command::new(&host.open);
        front.args(["-b", "com.superlogical.rex"]).env_clear().envs(host.env_without_secrets());
        let _ = answer(front, "", LIMIT);
    }
}

/// The session of `block`, when the server that runs has it. Nothing starts a server.
fn session_of(host: &Host, rex: &Path, block: &str) -> Result<String, String> {
    let block = ask(host, rex, ["--autostart=false", "block", "inspect", block, "--json"])?;
    let session = block["session_id"].as_str().map(str::to_string);
    session.ok_or_else(|| "the pane is gone".into())
}

/// Whether a Rex application is connected to the session of `block`.
pub(super) fn attached(host: &Host, rex: &Path, block: &str) -> Option<bool> {
    let session = session_of(host, rex, block).ok()?;
    let inspected = ask(host, rex, ["--autostart=false", "session", "inspect", &session, "--json"]).ok()?;
    Some(apps(&inspected).next().is_some())
}

/// Focus `block`, show its session in the applications that are connected, and bring them forward.
pub(super) fn focus(host: &Host, rex: &Path, block: &str) -> Result<(), String> {
    let session = session_of(host, rex, block)?;
    tell(host, rex, &["focus", "-s", &session, block])?;
    let clients = ask(host, rex, ["client", "ls", "--json"])?;
    let selected = format!("session_id={session}");
    for app in apps(&clients).filter_map(|c| c["client_id"].as_str()) {
        // An application that does not take the action is still on the machine with the pane.
        let _ = tell(host, rex, &["-C", app, "do", "session.select", &selected]);
    }
    bring_forward(host);
    Ok(())
}

/// Run `rex` with `args`, for what it does and not for what it answers.
fn tell(host: &Host, rex: &Path, args: &[&str]) -> Result<(), String> {
    let mut command = Command::new(rex);
    command.arg("--autostart=false").args(args).env_clear().envs(host.env_without_secrets());
    let output = answer(command, "", LIMIT)?;
    match output.status.success() {
        true => Ok(()),
        false => Err(format!("Rex: {}", complaint(&output))),
    }
}

/// A tab with chennai, the editor and the shell.
pub(super) fn workspace(
    host: &Host,
    rex: &Path,
    workspace: &Workspace,
    commands: &Commands,
) -> Result<Opened, String> {
    let chennai = &workspace.chennai;
    let (label, cwd) = (chennai.label.as_str(), chennai.cwd.as_path());
    let block = host.runs_in(Kind::Rex).then(|| host.var("REX_BLOCK")).flatten().and_then(OsStr::to_str);
    let session = match block {
        Some(block) => Some(session_of(host, rex, block)?),
        None => session_of_the_app(&ask(host, rex, ["client", "ls", "--json"])?),
    };
    let (made, said) = match &session {
        Some(session) => (
            ask(host, rex, window_args(session, label, cwd, &commands.chennai))?,
            "opened a workspace in a new tab of Rex",
        ),
        None => (
            ask(host, rex, session_args(label, cwd, &commands.chennai))?,
            "opened a workspace in a new session of Rex, which you see when a Rex app connects to this machine",
        ),
    };
    let first = pane(&made).ok_or("Rex did not say which pane it made")?;
    let mut all = vec![first.clone()];
    let mut split = |of: &str, side: &str, share: u8, name: &str, program: &[OsString]| {
        let share = share.to_string();
        let args = words(&["split", "-b", of, side, "--ratio", &share, "--label", name, "--focus=false"]);
        let made = ask(host, rex, with_command(args, cwd, program))?;
        let made = pane(&made).ok_or_else(|| "Rex did not say which pane it made".to_string())?;
        all.push(made.clone());
        Ok::<_, String>(made)
    };
    let right = 100 - CHENNAI_WIDTH;
    let built = match (&commands.editor, &workspace.editor) {
        (Some(editor), Some(launch)) => split(&first, "--split=right", right, &launch.label, editor)
            // An editor that has ended took its pane with it, and the shell gets that place.
            .and_then(|editor| {
                let below = split(&editor, "--split=below", SHELL_HEIGHT, "shell", &commands.shell);
                below.or_else(|_| split(&first, "--split=right", right, "shell", &commands.shell))
            }),
        _ => split(&first, "--split=right", right, "shell", &commands.shell),
    };
    if let Err(why) = built {
        // Only what was made here.
        for block in all.iter().rev() {
            let _ = tell(host, rex, &["block", "close", block]);
        }
        return Err(why);
    }
    let _ = tell(host, rex, &["focus", &first]);
    bring_forward(host);
    Ok(Opened { said: said.into(), pane: Some(first), attach: None })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn text(args: Vec<OsString>) -> Vec<String> {
        args.into_iter().map(|a| a.into_string().unwrap()).collect()
    }

    #[test]
    fn each_way_gives_the_folder_no_shell_and_the_command_after_two_dashes() {
        let command = words(&["/opt/a b/chennai", "terminal-run", "/tmp/x/run.json"]);
        let dir = Path::new("/my project");
        let tail = ["-c", "/my project", "--shell=none", "--json", "--", "/opt/a b/chennai", "terminal-run", "/tmp/x/run.json"];
        let with = |head: &[&str]| head.iter().chain(&tail).map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            text(split_args("block:1", "vim", dir, &command, true)),
            with(&["split", "-b", "block:1", "--split=right", "--label", "vim"])
        );
        assert!(text(split_args("block:1", "agent", dir, &command, false)).contains(&"--focus=false".to_string()));
        assert_eq!(text(window_args("session:2", "chennai", dir, &command)), with(&["window", "new", "chennai", "-s", "session:2"]));
        assert_eq!(text(session_args("chennai", dir, &command)), with(&["new", "chennai"]));
    }

    #[test]
    fn the_session_is_that_of_the_application_and_not_of_a_command_line() {
        let clients = json!({ "clients": [
            { "principal": {} },
            { "info": { "kind": "cli" }, "session_ids": ["session:cli"] },
            { "info": { "kind": "app" }, "session_ids": [] },
            { "info": { "kind": "app" }, "session_ids": ["session:app"] },
        ] });
        assert_eq!(session_of_the_app(&clients).as_deref(), Some("session:app"));
        assert_eq!(session_of_the_app(&json!({ "clients": [] })), None);
    }

    #[test]
    fn the_pane_of_a_new_session_lies_in_its_first_window() {
        assert_eq!(pane(&json!({ "block_ids": ["block:a"] })).as_deref(), Some("block:a"));
        assert_eq!(pane(&json!({ "initial_windows": [{ "block_ids": ["block:b"] }] })).as_deref(), Some("block:b"));
        assert_eq!(pane(&json!({})), None);
    }
}
