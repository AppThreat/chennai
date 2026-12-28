//! Opening a program in Rex, through its command line, which answers in JSON.

use super::detect::{Host, System};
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

fn split_args(block: &str, label: &str, cwd: &Path, command: &[OsString]) -> Vec<OsString> {
    with_command(words(&["split", "-b", block, "--split=right", "--label", label]), cwd, command)
}

fn window_args(session: &str, label: &str, cwd: &Path, command: &[OsString]) -> Vec<OsString> {
    with_command(words(&["window", "new", label, "-s", session]), cwd, command)
}

fn session_args(label: &str, cwd: &Path, command: &[OsString]) -> Vec<OsString> {
    with_command(words(&["new", label]), cwd, command)
}

/// The session that a window of the Rex application shows.
fn session_of_the_app(clients: &Value) -> Option<String> {
    let app = |client: &&Value| client["info"]["kind"] == "app";
    let shown = |client: &Value| client["session_ids"].as_array()?.first()?.as_str().map(str::to_string);
    clients["clients"].as_array()?.iter().filter(app).find_map(shown)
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
            (ask(host, rex, split_args(block, label, cwd, command))?, "opened in a split in Rex")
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
    if host.system == System::Mac && said != "opened in a split in Rex" {
        let mut front = Command::new(&host.open);
        front.args(["-b", "com.superlogical.rex"]).env_clear().envs(host.env_without_secrets());
        // The pane is there also when the application cannot be brought forward.
        let _ = answer(front, "", LIMIT);
    }
    Ok(Opened { said: said.into(), pane: pane(&made), attach: None })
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
            text(split_args("block:1", "vim", dir, &command)),
            with(&["split", "-b", "block:1", "--split=right", "--label", "vim"])
        );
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
