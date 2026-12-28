//! Opening the place of a finding in the user's editor. Only `VISUAL` and `EDITOR` of the user's
//! own environment name the editor: nothing of an analyzed project does. No shell takes part.

use crate::agent::shell::confine_path;
use crate::app::App;
use crate::shared::programs;
use crate::terminals::{self, Kind, Launch, Opened, Place};
use crate::views::one_line;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::thread;

/// How to start the editor on one place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditorCommand {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    /// Whether the editor draws in the terminal, which an interface there has to give up meanwhile.
    pub in_terminal: bool,
}

impl EditorCommand {
    /// Start an editor that draws in a terminal in the terminal `kind`, in the folder `dir`. It
    /// waits until the editor has started, not until it ends.
    pub fn open_in(&self, kind: Kind, place: Place, dir: &Path) -> Result<Opened, String> {
        terminals::open(kind, &Launch::new(&self.program, self.args.clone()).in_folder(dir), place)
    }

    /// Start the editor. One that draws in the terminal is waited for.
    pub fn run(&self) -> Result<(), String> {
        let mut command = std::process::Command::new(&self.program);
        command.args(&self.args);
        crate::shared::environment::apply(&mut command);
        if !self.in_terminal {
            crate::shared::console::without_window(&mut command);
        }
        let failed = |e: std::io::Error| format!("{} did not start: {e}", self.program.display());
        if self.in_terminal {
            let status = command.status().map_err(failed)?;
            return status.success().then_some(()).ok_or_else(|| format!("the editor ended with {status}"));
        }
        let mut child =
            command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().map_err(failed)?;
        thread::spawn(move || child.wait());
        Ok(())
    }
}

/// What `VISUAL` names, or else `EDITOR`.
fn chosen_editor() -> Option<String> {
    ["VISUAL", "EDITOR"].into_iter().filter_map(|v| std::env::var(v).ok()).find(|v| !v.trim().is_empty())
}

/// The command that opens the folder `dir` with the chosen editor. One that cannot show a folder is
/// started without a name.
pub fn folder_editor(dir: &Path) -> Result<EditorCommand, String> {
    let chosen = chosen_editor().ok_or("set VISUAL or EDITOR to have an editor in the workspace")?;
    let mut editor = command(&chosen, dir, None, find)?;
    let name = editor.program.file_stem().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    let lists = !editor.in_terminal || ["vi", "vim", "nvim", "emacs", "hx", "helix"].contains(&name.as_str());
    if !lists {
        editor.args.pop();
    }
    Ok(editor)
}

/// The command that opens `file` with the chosen editor, when that one has a window of its own.
pub fn window_editor(file: &Path) -> Option<EditorCommand> {
    command(&chosen_editor()?, file, None, find).ok().filter(|editor| !editor.in_terminal)
}

/// The program that the first word of the editor names. A bare name is looked for on `PATH`
/// outside of the analyzed project, and a relative path is not taken.
fn find(word: &str) -> Option<PathBuf> {
    let path = Path::new(word);
    if path.is_absolute() {
        programs::startable(path)
    } else if path.components().count() == 1 {
        programs::on_path(word)
    } else {
        None
    }
}

/// The words of `text`, separated by spaces. Quotes keep what is between them in one word, and
/// nothing else is read the way a shell would read it.
fn words(text: &str) -> Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut quote = None;
    for c in text.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (None, '"' | '\'') => {
                quote = Some(c);
                word.get_or_insert_default();
            }
            (None, c) if c.is_whitespace() => words.extend(word.take()),
            _ => word.get_or_insert_default().push(c),
        }
    }
    if quote.is_some() {
        return Err("a quote in VISUAL or EDITOR is not closed".into());
    }
    words.extend(word);
    Ok(words)
}

/// The command that opens `file` at `line` with `editor`. That is a program, which may be a path
/// with spaces in it, or a program and its arguments, separated by spaces or kept together by
/// quotes. An editor whose way of taking a line is not known gets the file alone.
pub fn command(
    editor: &str,
    file: &Path,
    line: Option<u32>,
    find: impl Fn(&str) -> Option<PathBuf>,
) -> Result<EditorCommand, String> {
    let whole = editor.trim();
    let (first, program, rest) = match find(whole).filter(|_| !whole.is_empty()) {
        Some(program) => (whole.to_string(), program, Vec::new()),
        None => {
            let mut words = words(whole)?.into_iter();
            let first = words.next().ok_or("set VISUAL or EDITOR to open files")?;
            let program = find(&first).ok_or_else(|| format!("the editor {} was not found", one_line(&first)))?;
            (first, program, words.collect())
        }
    };
    let mut args: Vec<OsString> = rest.into_iter().map(OsString::from).collect();
    let name = Path::new(&first).file_stem().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    let at = |line: u32| {
        let mut place = file.as_os_str().to_os_string();
        place.push(format!(":{line}"));
        place
    };
    let mut in_terminal = true;
    match (name.as_str(), line) {
        ("vi" | "vim" | "nvim" | "nano" | "emacs" | "emacsclient" | "micro" | "hx" | "helix", line) => {
            args.extend(line.map(|l| format!("+{l}").into()));
            args.push(file.into());
        }
        ("code" | "code-insiders" | "codium" | "cursor" | "windsurf", line) => {
            in_terminal = false;
            match line {
                Some(line) => args.extend(["-g".into(), at(line)]),
                None => args.push(file.into()),
            }
        }
        ("subl" | "zed" | "zeditor", line) => {
            in_terminal = false;
            args.push(line.map_or_else(|| file.into(), at));
        }
        ("idea", line) => {
            in_terminal = false;
            args.extend(line.into_iter().flat_map(|l| ["--line".into(), OsString::from(l.to_string())]));
            args.push(file.into());
        }
        _ => args.push(file.into()),
    }
    Ok(EditorCommand { program, args, in_terminal })
}

impl App {
    /// Ask the interface to open the chosen place in the user's editor. It takes the command from
    /// [`App::editor_request`] and runs it.
    pub fn open_in_editor(&mut self) {
        let place = self.showing_findings().then(|| self.findings.place()).flatten();
        let Some(place) = place else {
            self.status = "there is no place to open".into();
            return;
        };
        let root = self.findings.root.clone();
        self.open_file_in_editor(root.as_deref(), &place.file, place.line);
    }

    /// The same for any file inside `root`.
    pub fn open_file_in_editor(&mut self, root: Option<&Path>, file: &str, line: Option<u32>) {
        let root = root.filter(|root| root.join(file).is_file());
        let Some(file) = root.and_then(|root| confine_path(root, file).ok()) else {
            self.status = "the file is not in the project folder, so it is not opened".into();
            return;
        };
        let Some(editor) = chosen_editor() else {
            self.status = "set VISUAL or EDITOR to open files".into();
            return;
        };
        match command(&editor, &file, line, find) {
            Ok(command) => self.editor_request = Some(command),
            Err(why) => self.status = one_line(&why),
        }
    }
}
