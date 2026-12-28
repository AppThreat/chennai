//! Ghostty, Rex and tmux for the window: an editor that draws in a terminal, and the terminal interface
//! on the project that is shown. Finding and opening a terminal run programs and read files, so
//! both are done on a thread, and the setting is read there each time it is needed.

use super::State;
use crate::args::{Args, absolute};
use chennai::bom::atom_gen::left_out_path;
use chennai::config::Config;
use chennai::findings::editor::EditorCommand;
use chennai::shared::{environment, sandbox};
use chennai::terminals::{self, Choice, Found, Kind, Launch, Opened, Place, Setting, Source};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

/// The machine, as far as terminals go. Tests give one of their own.
pub trait Terminals: Send + Sync {
    /// `CHENNAI_TERMINAL`.
    fn variable(&self) -> Option<String> {
        environment::var(terminals::VARIABLE)
    }

    /// The terminal that the window was started from.
    fn inside(&self) -> Option<Kind> {
        terminals::inside()
    }

    fn installed(&self) -> Vec<Found> {
        terminals::installed()
    }

    /// Why this system has neither terminal.
    fn unsupported(&self) -> Option<String> {
        terminals::unsupported()
    }

    fn preferred(&self, choice: Choice) -> Option<Kind> {
        terminals::preferred(choice)
    }

    fn open(&self, kind: Kind, launch: &Launch, place: Place) -> Result<Opened, String> {
        terminals::open(kind, launch, place)
    }

    /// The terminal interface on `project`, with the `chennai` that the library finds, or else the
    /// one that runs the workflows of the window, which is also looked for on the `PATH` of the
    /// login shell.
    fn terminal_interface(&self, project: &Path) -> Result<Launch, String> {
        Launch::terminal_interface(project).or_else(|why| {
            let program = super::projects::find_chennai().ok_or(why)?;
            Ok(Launch::terminal_interface_with(program, project))
        })
    }
}

/// The machine that the window runs on.
pub struct System;

impl Terminals for System {}

/// What the settings page says of the terminals.
pub struct Detected {
    /// The setting that counts, or why there is none.
    pub setting: Result<Setting, String>,
    /// Each terminal that is there, with the version that it names.
    pub found: Vec<(Kind, Option<String>)>,
    pub inside: Option<Kind>,
    /// The terminal that would be opened.
    pub used: Option<Kind>,
    pub unsupported: Option<String>,
}

/// The setting that counts, from the option, the variable and the text of the config file.
fn setting(terminals: &dyn Terminals, flag: Option<Choice>, file: &str) -> Result<Setting, String> {
    terminals::resolve(flag, terminals.variable().as_deref(), file)
}

/// Look at the machine for the settings page. It runs programs.
pub fn detect(terminals: &dyn Terminals, flag: Option<Choice>, file: &str) -> Detected {
    let setting = setting(terminals, flag, file);
    let unsupported = terminals.unsupported();
    let found = terminals.installed().into_iter().map(|f| (f.kind, f.version())).collect();
    let used = match (&setting, &unsupported) {
        (Ok(setting), None) => terminals.preferred(setting.choice),
        _ => None,
    };
    Detected { setting, found, inside: terminals.inside(), used, unsupported }
}

impl Detected {
    /// What wins over the file, what is there and what is done, in sentences.
    pub fn about(&self) -> String {
        let mut said = Vec::new();
        match &self.setting {
            Ok(setting) => {
                if matches!(setting.source, Source::Flag | Source::Variable) {
                    let (name, word) = (setting.source.name(), setting.choice.word());
                    said.push(format!("{name} is {word} and wins over the file."));
                }
                said.extend(setting.problem.as_ref().map(|why| format!("{why}.")));
            }
            Err(why) => said.push(format!("{why}.")),
        }
        if let Some(why) = &self.unsupported {
            said.push(format!("{why}."));
            return said.join(" ");
        }
        let names = self.found.iter().map(|(kind, version)| match version {
            Some(version) => format!("{} {version}", kind.title()),
            None => kind.title().to_string(),
        });
        let names: Vec<String> = names.collect();
        said.push(match names.is_empty() {
            true => "Ghostty, Rex and tmux were not found.".to_string(),
            false => format!("Found {}.", listed(&names)),
        });
        said.extend(self.inside.map(|kind| format!("The window was started from {}.", kind.title())));
        match (&self.setting, self.used) {
            (Ok(setting), _) if setting.choice == Choice::Off => said.push("No terminal is opened.".into()),
            (Ok(_), Some(kind)) => said.push(format!("{} is used.", kind.title())),
            _ => {}
        }
        said.join(" ")
    }
}

/// `a`, `a and b`, `a, b and c`.
fn listed(names: &[String]) -> String {
    match names {
        [all @ .., last] if !all.is_empty() => format!("{} and {last}", all.join(", ")),
        _ => names.concat(),
    }
}

/// What a job needs to know the terminal that counts.
struct Asked {
    flag: Option<Choice>,
    file: Option<PathBuf>,
    shell: Option<crate::environment::Ready>,
    terminals: std::sync::Arc<dyn Terminals>,
}

impl Asked {
    /// The terminal to open, or a sentence that says why there is none and what to do.
    fn kind(&self) -> Result<Kind, String> {
        // `CHENNAI_TERMINAL` may only be in the login shell.
        if let Some(shell) = &self.shell {
            shell.wait();
        }
        let file = self.file.as_ref().and_then(|f| std::fs::read_to_string(f).ok()).unwrap_or_default();
        let setting = setting(&*self.terminals, self.flag, &file)?;
        if let Some(why) = self.terminals.unsupported() {
            return Err(why);
        }
        self.terminals.preferred(setting.choice).ok_or_else(|| match setting.choice {
            Choice::Off => format!(
                "The terminal is off ({}). Choose another one in the settings.",
                setting.source.name()
            ),
            // tmux is only used when it is chosen, because it is seen in another terminal.
            _ => "Neither Ghostty nor Rex was found. Install one, or choose tmux in the settings.".into(),
        })
    }
}

/// The analysis that the window has open, which it holds locked, so that the terminal interface is
/// given a copy.
struct Atom {
    path: PathBuf,
    reports: PathBuf,
}

impl Atom {
    /// Copy it, with what atom says it left out, into a folder of its own. The terminal interface
    /// removes the copy when it ends, since it is named `session.atom`.
    fn copy(&self) -> Result<PathBuf, String> {
        static COPIES: AtomicU32 = AtomicU32::new(0);
        let folders = self.reports.join("terminal");
        // A project can come with a link here, to a folder that is not its own.
        chennai::agent::refuse_links(&folders)?;
        if folders.is_symlink() {
            return Err(format!("{} is a symbolic link; nothing was written", folders.display()));
        }
        // Those that a terminal interface has emptied.
        for entry in std::fs::read_dir(&folders).into_iter().flatten().flatten() {
            let ours = |name: &str| name.split('-').count() == 3 && name.chars().all(|c| c == '-' || c.is_ascii_digit());
            if entry.file_name().to_str().is_some_and(ours) {
                let _ = std::fs::remove_dir(entry.path());
            }
        }
        let number = COPIES.fetch_add(1, Ordering::SeqCst);
        let time = std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs());
        let folder = folders.join(format!("{time}-{}-{number}", std::process::id()));
        let to = folder.join("session.atom");
        let failed = |e: std::io::Error| format!("The analysis could not be copied for the terminal interface: {e}");
        std::fs::create_dir_all(&folder).map_err(failed)?;
        let left_out = left_out_path(&self.path);
        if left_out.is_file() {
            std::fs::copy(left_out, left_out_path(&to)).map_err(failed)?;
        }
        std::fs::copy(&self.path, &to).map_err(failed)?;
        Ok(to)
    }
}

fn discard(copy: &Path) {
    let _ = std::fs::remove_file(copy);
    let _ = std::fs::remove_file(left_out_path(copy));
    if let Some(folder) = copy.parent() {
        let _ = std::fs::remove_dir(folder);
    }
}

/// What the window was given that the terminal interface on its project needs.
struct Given {
    args: Args,
    /// Whether the project on screen is the one of the command line, which `--source` and
    /// `--reports-dir` belong to.
    named: bool,
}

impl Given {
    /// Add the options to `launch`, before the `--` that ends them. Nothing secret is among them.
    fn pass_on(&self, launch: &mut Launch) {
        let args = &self.args;
        let full = |path: &Path| OsString::from(absolute(path));
        let mut options: Vec<OsString> = Vec::new();
        let mut option = |name: &str, value: Option<OsString>| {
            if let Some(value) = value {
                options.extend([name.into(), value]);
            }
        };
        let named = |value: Option<&Path>| value.filter(|_| self.named).map(full);
        option("--source", named(args.source.as_deref().map(Path::new)));
        option("--reports-dir", named(args.reports_dir.as_deref()));
        option("--work-dir", args.work_dir.as_deref().map(full));
        // A name without a folder is left to be looked for.
        let engine = args.engine.as_ref().map(|e| match Path::new(e).exists() {
            true => full(Path::new(e)),
            false => e.into(),
        });
        option("--engine", engine);
        option("--terminal", args.terminal.map(|c| c.word().into()));
        let sandbox = args.sandbox.and_then(|m| <sandbox::Mode as clap::ValueEnum>::to_possible_value(&m));
        option("--sandbox", sandbox.map(|v| v.get_name().into()));
        option("--effort", args.effort.as_ref().map(Into::into));
        option("--system-prompt", args.system_prompt.as_deref().map(full));
        launch.args.splice(0..0, options);

        // In the environment, which only the program gets, and never on a command line.
        let key = args.api_key.as_ref().map(|key| {
            let config = Config::load_with_base_url(args.provider.as_deref(), None, None, None, false, None, false, None, None, None);
            (config.provider.key_variables()[0], key.clone())
        });
        let model = [
            ("CHENNAI_PROVIDER", &args.provider),
            ("CHENNAI_MODEL", &args.model),
            ("CHENNAI_BASE_URL", &args.base_url),
        ];
        let set = model.into_iter().filter_map(|(name, value)| Some((name, value.clone()?))).chain(key);
        for (name, value) in set {
            launch.env.retain(|(n, _)| n != name);
            launch.env.push((name.into(), value.into()));
        }
    }
}

impl State {
    fn asked(&self) -> Asked {
        Asked {
            flag: self.args.terminal,
            file: self.config_file(),
            shell: self.shell.clone(),
            terminals: self.terminals.clone(),
        }
    }

    /// Start an editor that draws in a terminal, in the folder of the project.
    pub(super) fn editor_in_terminal(&mut self, editor: EditorCommand, folder: Option<PathBuf>) {
        let asked = self.asked();
        let name = editor.program.file_name().unwrap_or_default().to_string_lossy().into_owned();
        self.jobs.run_for_window(
            move || {
                let kind = asked.kind().map_err(|why| {
                    format!("{name} draws in a terminal. Set VISUAL to an editor with a window, such as code. {why}")
                })?;
                let mut launch = Launch::new(editor.program, editor.args);
                if let Some(folder) = folder {
                    launch = launch.in_folder(folder);
                }
                let opened = asked.terminals.open(kind, &launch, Place::Window)?;
                Ok::<_, String>(format!("{name} {}", opened.said))
            },
            |s, said, tx| s.toast(said.unwrap_or_else(|why| why), tx),
        );
    }

    /// Start `chennai` on the project on screen in the terminal that is set.
    pub fn open_in_terminal_interface(&mut self) {
        let Some(path) = self.session().map(|s| s.path.clone()) else { return };
        let Some(driver) = self.driver() else { return };
        let app = &driver.app;
        let atom = PathBuf::from(&app.atom_path);
        let atom = (!app.non_atom && atom.is_file())
            .then(|| Atom { path: atom, reports: driver.reports_dir().to_path_buf() });
        let named = self.args.path.as_deref().and_then(|p| self.session_of(&absolute(p))) == self.index();
        let given = Given { args: self.args.clone(), named };
        let asked = self.asked();
        self.jobs.run_for_window(
            move || {
                let kind = asked.kind()?;
                let mut launch = asked.terminals.terminal_interface(&path)?;
                given.pass_on(&mut launch);
                let copy = atom.map(|atom| atom.copy()).transpose()?;
                if let Some(copy) = &copy {
                    launch.args.splice(0..0, ["--atom-copy".into(), copy.into()]);
                }
                let opened = asked.terminals.open(kind, &launch, Place::Window);
                if opened.is_err()
                    && let Some(copy) = &copy
                {
                    discard(copy);
                }
                Ok::<_, String>(format!("chennai {}", opened?.said))
            },
            |s, said, tx| s.toast(said.unwrap_or_else(|why| why), tx),
        );
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_link_of_the_project_leads_no_copy_and_no_clean_up_out_of_it() {
        let dir = tempfile::tempdir().unwrap();
        let (mine, reports) = (dir.path().join("mine"), dir.path().join("project/.chen/reports"));
        std::fs::create_dir_all(mine.join("1-2-3")).unwrap();
        std::fs::create_dir_all(&reports).unwrap();
        let path = dir.path().join("app.atom");
        std::fs::write(&path, "atom").unwrap();
        let atom = Atom { path, reports: reports.clone() };
        std::os::unix::fs::symlink(&mine, reports.join("terminal")).unwrap();
        assert!(atom.copy().unwrap_err().contains("symbolic link"));
        assert_eq!(std::fs::read_dir(&mine).unwrap().count(), 1);

        std::fs::remove_file(reports.join("terminal")).unwrap();
        for folder in ["1-2-3", "notes"] {
            std::fs::create_dir_all(reports.join("terminal").join(folder)).unwrap();
        }
        assert!(atom.copy().unwrap().is_file());
        assert!(!reports.join("terminal/1-2-3").exists() && reports.join("terminal/notes").exists());
    }
}
