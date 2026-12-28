//! Opening a program in tmux, through its command line.
//!
//! tmux reads more into its arguments than they say: the folder of `-c` and the names of sessions
//! are templates, in which `#(...)` runs a command, and a `;` at the end of an argument begins the
//! next command. So no name of a project is given to it as it is. The folder is that of the `tmux`
//! that is run, a session gets a name of plain letters, and the project of a pane is noted as a
//! hash.

use super::detect::Host;
use super::{Kind, Launch, Opened, Place, answer, complaint};
use sha2::{Digest, Sha256};
use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

const LIMIT: Duration = Duration::from_secs(10);

/// The option of a pane that says which project chennai has open in it.
pub(super) const PROJECT: &str = "@chennai-project";

/// How many names are tried for a session before giving up.
const NAMES: usize = 50;

/// `text` as an argument that does not end a command.
pub(super) fn argument(text: &OsStr) -> OsString {
    match text.to_str().and_then(|t| t.strip_suffix(';')) {
        Some(start) => format!("{start}\\;").into(),
        None => text.to_os_string(),
    }
}

/// `label` with the letters that mean nothing to tmux, in names and in templates.
fn plain(label: &str) -> String {
    let kept = |c: char| if c.is_ascii_alphanumeric() || c == '_' { c } else { '-' };
    let name: String = label.chars().map(kept).take(40).collect();
    match name.trim_matches('-') {
        "" => "project".into(),
        name => name.into(),
    }
}

/// The name of a session for `launch`, the `nth` that is tried.
fn session_name(launch: &Launch, nth: usize) -> String {
    let project = launch.project.as_deref().and_then(Path::file_name).map(|n| plain(&n.to_string_lossy()));
    let name = project.map_or_else(|| plain(&launch.label), |project| format!("chennai-{project}"));
    if nth == 0 { name } else { format!("{name}-{}", nth + 1) }
}

/// What stands for `project` in tmux.
fn mark(project: &Path) -> Option<String> {
    let full = project.canonicalize().ok()?;
    let digest = Sha256::digest(full.as_os_str().as_encoded_bytes());
    Some(digest.iter().take(16).map(|b| format!("{b:02x}")).collect())
}

fn command(host: &Host, tmux: &Path, cwd: Option<&Path>) -> Command {
    let mut command = Command::new(tmux);
    command.args(&host.tmux_server);
    command.env_clear().envs(host.env_without_secrets());
    if let Some(dir) = cwd.filter(|dir| dir.is_dir()) {
        command.current_dir(dir);
    }
    command
}

/// What `tmux` with `args` writes.
pub(super) fn ask(host: &Host, tmux: &Path, cwd: Option<&Path>, args: &[OsString]) -> Result<String, String> {
    let mut command = command(host, tmux, cwd);
    command.args(args);
    let output = answer(command, "", LIMIT)?;
    match output.status.success() {
        true => Ok(String::from_utf8_lossy(&output.stdout).trim_end().to_string()),
        false => Err(format!("tmux: {}", complaint(&output))),
    }
}

/// `args`, then the program after `--`.
fn with_program(args: &[&str], program: &[OsString]) -> Vec<OsString> {
    let program = program.iter().map(|a| argument(a));
    args.iter().map(Into::into).chain(["--".into()]).chain(program).collect()
}

/// The session that a client looked at last.
fn session_in_view(clients: &str) -> Option<&str> {
    let seen = |line: &'_ str| line.split_once(' ')?.0.parse::<u64>().ok();
    let last = clients.lines().filter(|l| seen(l).is_some()).max_by_key(|l| seen(l))?;
    Some(last.split_once(' ')?.1)
}

/// A session of its own, that nobody looks at yet. Returns its name and its pane.
fn new_session(host: &Host, tmux: &Path, launch: &Launch, program: &[OsString]) -> Result<(String, String), String> {
    let mut nth = 0;
    loop {
        let name = session_name(launch, nth);
        let args = with_program(&["new-session", "-d", "-s", &name, "-P", "-F", "#{pane_id}"], program);
        match ask(host, tmux, Some(&launch.cwd), &args) {
            Ok(pane) => return Ok((name, pane)),
            Err(why) if why.contains("duplicate session") && nth + 1 < NAMES => nth += 1,
            Err(why) => return Err(why),
        }
    }
}

pub(super) fn open(host: &Host, tmux: &Path, launch: &Launch, place: Place, program: &[OsString]) -> Result<Opened, String> {
    let cwd = Some(launch.cwd.as_path());
    let present = host.runs_in(Kind::Tmux).then(|| host.var("TMUX_PANE")).flatten().and_then(OsStr::to_str);
    let label = plain(&launch.label);
    let window = |target: &[&str]| {
        let args = [&["new-window"], target, &["-n", &label, "-P", "-F", "#{pane_id}"]].concat();
        ask(host, tmux, cwd, &with_program(&args, program))
    };
    // A window is made after another window, and not after a pane.
    let window_after = |pane: &str| {
        let of = ask(host, tmux, None, &["display-message", "-p", "-t", pane, "#{window_id}"].map(OsString::from))?;
        window(&["-a", "-t", &of])
    };
    const WINDOW: &str = "opened in a new window in tmux";
    let (said, pane, session) = match (place, present) {
        (Place::Beside, Some(pane)) => {
            let split = with_program(&["split-window", "-h", "-t", pane, "-P", "-F", "#{pane_id}"], program);
            match ask(host, tmux, cwd, &split) {
                Ok(pane) => ("opened in a split in tmux".to_string(), pane, None),
                // A narrow pane has no room for another one.
                Err(why) if why.contains("no space") => (WINDOW.into(), window_after(pane)?, None),
                Err(why) => return Err(why),
            }
        }
        (Place::Window, Some(pane)) => (WINDOW.into(), window_after(pane)?, None),
        (Place::Beside | Place::Window, None) => {
            // Without a server there is no client either.
            let clients = ["list-clients", "-F", "#{client_activity} #{session_id}"].map(OsString::from);
            let clients = ask(host, tmux, None, &clients).unwrap_or_default();
            match session_in_view(&clients) {
                Some(session) => (WINDOW.into(), window(&["-t", &format!("{session}:")])?, None),
                None => {
                    let (name, pane) = new_session(host, tmux, launch, program)?;
                    (format!("opened in tmux. To see it, run: tmux attach -t {name}"), pane, None)
                }
            }
        }
        (Place::Here, _) => {
            let (name, pane) = new_session(host, tmux, launch, program)?;
            (format!("opened in the tmux session {name}"), pane.clone(), Some(pane))
        }
    };
    if place == Place::Here
        && let Some(project) = launch.project.as_deref().and_then(mark)
    {
        // An old tmux has no options of panes, and then a second start makes a second session.
        let _ = ask(host, tmux, None, &["set-option", "-p", "-t", &pane, PROJECT, &project].map(OsString::from));
    }
    Ok(Opened { said, pane: Some(pane), attach: session })
}

/// The pane that chennai has `project` open in.
pub(super) fn running(host: &Host, tmux: &Path, project: &Path) -> Option<String> {
    let project = mark(project)?;
    let list = ["list-panes", "-a", "-f", "#{==:#{pane_dead},0}", "-F"].map(OsString::from);
    let list: Vec<_> = list.into_iter().chain([format!("#{{pane_id}} #{{{PROJECT}}}").into()]).collect();
    let panes = ask(host, tmux, None, &list).ok()?;
    let mut panes = panes.lines().filter_map(|line| line.split_once(' '));
    panes.find(|(_, of)| *of == project).map(|(pane, _)| pane.to_string())
}

/// The command that shows `pane` in this terminal, until the user detaches or its session ends.
pub(super) fn attach(host: &Host, tmux: &Path, pane: &str) -> Command {
    let mut command = command(host, tmux, None);
    command.args(["select-window", "-t", pane, ";", "select-pane", "-t", pane, ";", "attach-session", "-t", pane]);
    command
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on(project: &str) -> Launch {
        let mut launch = Launch::new("/opt/chennai", Vec::new());
        launch.project = Some(project.into());
        launch
    }

    #[test]
    fn a_session_is_named_after_its_project_with_nothing_that_tmux_reads() {
        assert_eq!(session_name(&on("/code/shop"), 0), "chennai-shop");
        assert_eq!(session_name(&on("/code/shop"), 2), "chennai-shop-3");
        assert_eq!(session_name(&on("/code/#(touch x);a.b:c"), 0), "chennai-touch-x--a-b-c");
        assert_eq!(session_name(&on("/code/\u{6f22}"), 0), "chennai-project");
        assert_eq!(session_name(&Launch::new("/opt/chennai", Vec::new()), 1), "chennai-2");
    }

    #[test]
    fn an_argument_never_ends_a_command() {
        let args = with_program(&["split-window"], &["/opt/a;".into(), "b;c".into()]);
        assert_eq!(args, ["split-window", "--", "/opt/a\\;", "b;c"].map(OsString::from));
    }

    #[test]
    fn the_session_in_view_is_that_of_the_last_active_client() {
        assert_eq!(session_in_view("100 $1\n300 $2\n200 $3\n"), Some("$2"));
        assert_eq!(session_in_view(""), None);
        assert_eq!(session_in_view("no server running"), None);
    }
}
