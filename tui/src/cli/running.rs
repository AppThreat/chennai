//! `chennai sessions`, the interfaces that run, and `chennai workspace`, a window with chennai, an
//! editor and a shell. `chennai session` is the other command, about the files of a project.

use super::args::{Args, SessionsCommand};
use chennai::findings::editor;
use chennai::hub;
use chennai::shared::programs::RealPath;
use chennai::terminals::{self, Gone, Interface, Launch, Workspace};
use chennai::agent::markdown::visible;
use chennai::views::one_line;
use std::ffi::OsString;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

type Outcome = Result<(), Box<dyn std::error::Error>>;

pub fn sessions(action: Option<&SessionsCommand>, json: bool) -> Outcome {
    let all = terminals::list();
    match action {
        None if json => println!("{}", escaped(&serde_json::to_string_pretty(&all)?)),
        None => print!("{}", table(&all, chrono::Local::now())),
        Some(SessionsCommand::Open { target }) => open(&all, target.as_deref())?,
    }
    Ok(())
}

/// `json` with the characters that a terminal acts on, or that are not seen, as `\u` and their
/// number, which is the same document.
fn escaped(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    let mut units = [0; 2];
    for c in json.chars() {
        let hidden = c == '\u{7f}' || !c.is_ascii() && (c.is_control() || visible(c.encode_utf8(&mut [0; 4])) != c.to_string());
        match hidden {
            true => c.encode_utf16(&mut units).iter().for_each(|u| out.push_str(&format!("\\u{u:04x}"))),
            false => out.push(c),
        }
    }
    out
}

/// The list as a person reads it.
fn table(all: &[Interface], now: chrono::DateTime<chrono::Local>) -> String {
    if all.is_empty() {
        return "No chennai interface runs in tmux or Rex.\n".into();
    }
    let mut rows = vec![["#", "project", "terminal", "since", "findings", "now", ""].map(String::from)];
    for interface in all {
        let project = interface.project();
        let mut name = project
            .map(|p| p.path.file_name().unwrap_or(p.path.as_os_str()).to_string_lossy().into_owned())
            .unwrap_or_default();
        if interface.record.projects.len() > 1 {
            name.push_str(&format!(" +{}", interface.record.projects.len() - 1));
        }
        let since = chrono::DateTime::from_timestamp(interface.record.since as i64, 0).unwrap_or_default();
        let since = since.with_timezone(&chrono::Local).format("%Y%m%d-%H%M%S").to_string();
        rows.push([
            interface.number.to_string(),
            one_line(&name).to_string(),
            interface.record.terminal.title().to_string(),
            hub::when(&since, now.date_naive()),
            project.and_then(|p| p.findings).map_or_else(|| "-".into(), |n| n.to_string()),
            project.and_then(|p| p.working.as_deref()).map_or_else(|| "-".into(), |w| one_line(w).to_string()),
            match interface.attached {
                Some(true) => "attached".into(),
                Some(false) => "detached".into(),
                None => String::new(),
            },
        ]);
    }
    let widths: Vec<usize> =
        (0..7).map(|at| rows.iter().map(|r| r[at].chars().count()).max().unwrap_or(0)).collect();
    let line = |row: &[String; 7]| {
        let cells: Vec<String> = row.iter().zip(&widths).map(|(cell, w)| format!("{cell:<w$}")).collect();
        format!("{}\n", cells.join("  ").trim_end())
    };
    rows.iter().map(line).collect()
}

fn open(all: &[Interface], target: Option<&str>) -> Outcome {
    let tty = io::stdin().is_terminal() && io::stdout().is_terminal();
    let chosen = match target {
        Some(target) => target.to_string(),
        None if tty && !all.is_empty() => {
            eprint!("{}", table(all, chrono::Local::now()));
            eprint!("Number to open (Enter for none): ");
            io::stderr().flush()?;
            let mut answer = String::new();
            io::stdin().read_line(&mut answer)?;
            if answer.trim().is_empty() {
                return Ok(());
            }
            answer.trim().to_string()
        }
        None if all.is_empty() => return Err("no chennai interface runs in tmux or Rex".into()),
        None => return Err("name one by its number or project: chennai sessions open <number or project>".into()),
    };
    let found = terminals::named(all, &chosen);
    let interface = match found.as_slice() {
        [one] => *one,
        [] => return Err(format!("no interface is {}; chennai sessions lists them", one_line(&chosen)).into()),
        several => {
            let numbers: Vec<String> = several.iter().map(|i| i.number.to_string()).collect();
            return Err(format!("{} has several, numbers {}: open one by its number", one_line(&chosen), numbers.join(", ")).into());
        }
    };
    match terminals::go(interface, tty)? {
        Gone::There(said) => println!("{said}"),
        Gone::Attach { pane, server } => return Err(terminals::attach_to(&pane, server.as_deref()).into()),
    }
    Ok(())
}

fn word(value: impl clap::ValueEnum) -> Option<OsString> {
    value.to_possible_value().map(|v| v.get_name().into())
}

/// The options of this command line that the interface of a workspace is started with. The model
/// and the key go to it in its environment.
fn forwarded(args: &Args) -> Vec<OsString> {
    let mut options: Vec<OsString> = Vec::new();
    let mut option = |name: &str, value: Option<OsString>| {
        if let Some(value) = value {
            options.extend([name.into(), value]);
        }
    };
    let full = |path: &Path| std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf()).into_os_string();
    option("--theme", args.theme.as_ref().map(Into::into));
    option("--work-dir", args.work_dir.as_deref().map(full));
    let engine = args.engine.as_ref().map(|e| match Path::new(e).exists() {
        true => full(Path::new(e)),
        false => e.into(),
    });
    option("--engine", engine);
    option("--sandbox", args.sandbox.and_then(word));
    option("--source", args.source.as_ref().map(|s| full(Path::new(s))));
    option("--reports-dir", args.reports_dir.as_deref().map(full));
    option("--min-severity", args.min_severity.and_then(word));
    option("--max-subagents", args.max_subagents.map(|n| n.to_string().into()));
    option("--turn-budget", args.turn_budget.map(|n| n.to_string().into()));
    option("--token-budget", args.token_budget.map(|n| n.to_string().into()));
    for (role, model) in &args.role_model {
        option("--role-model", Some(format!("{role}={model}").into()));
    }
    for (role, effort) in &args.role_effort {
        option("--role-effort", Some(format!("{role}={effort}").into()));
    }
    for format in &args.export {
        option("--export", word(*format));
    }
    option("--effort", args.effort.as_ref().map(Into::into));
    option("--system-prompt", args.system_prompt.as_deref().map(full));
    let flags = [
        (args.no_thinking, "--no-thinking"),
        (args.no_conversations, "--no-conversations"),
        (args.orchestrate, "--orchestrate"),
    ];
    options.extend(flags.into_iter().filter(|(on, _)| *on).map(|(_, name)| name.into()));
    options
}

/// The user's shell, as a terminal starts it.
fn shell() -> PathBuf {
    let named = std::env::var_os("SHELL").map(PathBuf::from).filter(|p| p.is_absolute() && p.is_file());
    named.unwrap_or_else(|| "/bin/sh".into())
}

pub fn workspace(args: &Args, path: Option<&Path>) -> Outcome {
    let path = match path {
        Some(path) => path.to_path_buf(),
        None => std::env::current_dir()?,
    };
    let path = path.real_path().map_err(|e| format!("{}: {e}", one_line(&path.display().to_string())))?;
    let folder = if path.is_dir() { path.clone() } else { path.parent().unwrap_or(Path::new(".")).to_path_buf() };
    if let Some(open) = terminals::named(&terminals::list(), &path.to_string_lossy()).first() {
        return Err(format!(
            "chennai has this project open already: chennai sessions open {} goes there",
            open.number
        )
        .into());
    }
    let chosen = crate::chosen_terminal(args.terminal);
    let kind = terminals::workspace_terminal(chosen)?;

    let mut chennai = Launch::terminal_interface_with(std::env::current_exe()?, &path);
    chennai.args.splice(0..0, forwarded(args));
    chennai.set_model(
        args.provider.as_deref(),
        args.model.as_deref(),
        args.base_url.as_deref(),
        args.api_key.as_deref(),
    );
    // The editor and the shell have the environment of this command, and no key that was given to
    // chennai by option.
    let mut shell = Launch::new(shell(), vec!["-l".into()]).in_folder(&folder);
    shell.plain = true;
    let mut notes = Vec::new();
    let editor = match editor::folder_editor(&folder) {
        Ok(editor) if editor.in_terminal => Some(Launch::new(editor.program, editor.args).in_folder(&folder)),
        Ok(editor) => {
            // One with a window of its own needs no pane.
            editor.run()?;
            notes.push("the editor opened in its own window".to_string());
            None
        }
        Err(why) => {
            notes.push(why);
            None
        }
    };
    let tty = io::stdin().is_terminal() && io::stdout().is_terminal();
    let size = tty.then(|| crossterm::terminal::size().ok()).flatten();
    let opened = terminals::open_workspace(kind, &Workspace { chennai, editor, shell, size })?;
    notes.insert(0, opened.said);
    println!("chennai {}.", one_line(&notes.join("; ")));
    if let Some(pane) = opened.attach {
        if tty {
            return Err(terminals::attach(&pane).into());
        }
        println!("To see it, run: tmux attach -t '{pane}'");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chennai::terminals::{Kind, OpenProject, Record};
    use clap::Parser;

    fn interface(number: usize, projects: &[&str]) -> Interface {
        let project = |p: &&str| OpenProject { path: p.into(), findings: Some(2), working: None };
        let record = Record {
            pid: 1,
            since: 0,
            terminal: Kind::Tmux,
            pane: "%1".into(),
            server: None,
            projects: projects.iter().map(project).collect(),
            current: 0,
        };
        Interface { number, record, attached: Some(false) }
    }

    #[test]
    fn the_list_names_the_project_and_keeps_control_characters_out() {
        let all = [interface(1, &["/code/shop"]), interface(2, &["/code/a\u{1b}[31mb", "/code/c"])];
        let shown = table(&all, chrono::Local::now());
        let lines: Vec<&str> = shown.lines().collect();
        assert!(lines[1].starts_with("1  shop") && lines[1].contains("tmux") && lines[1].ends_with("detached"), "{shown}");
        assert!(lines[2].contains("+1") && !shown.contains('\u{1b}'), "{shown}");
        assert!(table(&[], chrono::Local::now()).contains("No chennai interface"));
    }

    #[test]
    fn an_interface_is_named_by_its_number_or_its_project() {
        let all = [interface(1, &["/code/shop"]), interface(2, &["/other/shop"]), interface(3, &["/code/api"])];
        let numbers = |target: &str| terminals::named(&all, target).iter().map(|i| i.number).collect::<Vec<_>>();
        assert_eq!(numbers("3"), [3]);
        assert_eq!(numbers("api"), [3]);
        assert_eq!(numbers("shop"), [1, 2]);
        assert!(numbers("nothing").is_empty());
    }

    #[test]
    fn a_key_given_by_option_reaches_no_command_line() {
        let args = Args::parse_from(["chennai", "--api-key", "sk-secret", "--model", "m", "--no-thinking", "workspace"]);
        let options = forwarded(&args);
        assert!(options.contains(&"--no-thinking".into()));
        assert!(options.iter().all(|o| !o.to_string_lossy().contains("sk-secret")));
    }

    #[test]
    fn a_name_in_the_json_cannot_act_on_a_terminal() {
        let name = "a\u{9b}31m\u{202e}\u{7f}\u{e9}\u{1f600}";
        let json = escaped(&serde_json::to_string(name).unwrap());
        assert_eq!(json, "\"a\\u009b31m\\u202e\\u007f\u{e9}\u{1f600}\"");
        assert_eq!(serde_json::from_str::<String>(&json).unwrap(), name);
    }

    #[test]
    fn a_workspace_keeps_the_limits_and_folders_that_were_given() {
        let line = "chennai --reports-dir /r --source /s --token-budget 1000 --turn-budget 7 --min-severity high \
                    --role-model recon=m1 --export html,sarif workspace";
        let args = Args::try_parse_from(line.split_whitespace()).unwrap();
        let given: Vec<String> = forwarded(&args).into_iter().map(|a| a.into_string().unwrap()).collect();
        let given = given.join(" ");
        for part in ["--token-budget 1000", "--turn-budget 7", "--min-severity high", "--role-model recon=m1", "--export html", "--export sarif"] {
            assert!(given.contains(part), "{part}: {given}");
        }
        assert!(given.contains("--reports-dir") && given.contains("--source"), "{given}");
        // What is written is what the interface reads.
        let again = std::iter::once("chennai").chain(given.split(' '));
        assert_eq!(Args::try_parse_from(again).unwrap().token_budget, Some(1000));
    }
}
