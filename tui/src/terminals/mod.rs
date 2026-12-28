//! Opening chennai, or an editor, in Ghostty, Rex or tmux. Both interfaces use it.
//!
//! [`setting`] says what the user wants, [`inside`] and [`installed`] what is there, and [`open`]
//! starts a [`Launch`] in a window or in a split. Nothing of it is put on a command line but the
//! name of chennai and of a file that only the user can read, which holds the program, its
//! arguments, its folder and its environment. `chennai terminal-run` takes them from there.
//!
//! [`open`] waits until the program has started, so an interface calls it off its drawing thread.

pub mod background;
mod choice;
mod detect;
mod ghostty;
mod handover;
mod presence;
mod rex;
mod running;
pub mod status;
mod tmux;
mod workspace;

pub use choice::{Choice, FLAG, Setting, Source, VARIABLE, resolve, setting};
pub use detect::{Found, installed, inside, unsupported};
pub use handover::{OPENED_IN, RUN, run_if_asked, take_opened_in};
pub(crate) use presence::{held, private_file};
pub use presence::{OpenProject, Presence, Record};
pub use running::{Gone, Interface, attach_to, focus_in_rex, go, list, named, records};
pub use workspace::{CHENNAI_WIDTH, SHELL_HEIGHT, Workspace, open_workspace, workspace_terminal};

use detect::Host;
use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

/// A terminal that chennai can open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Ghostty,
    Rex,
    Tmux,
}

impl Kind {
    /// Those with windows come first, in the order in which one is chosen when both are there.
    pub const ALL: [Kind; 3] = [Kind::Ghostty, Kind::Rex, Kind::Tmux];

    /// Whether it has windows of its own. tmux is seen in another terminal, so it is only used
    /// when it is named.
    pub fn has_windows(self) -> bool {
        self != Kind::Tmux
    }

    /// The name that is shown.
    pub fn title(self) -> &'static str {
        match self {
            Kind::Ghostty => "Ghostty",
            Kind::Rex => "Rex",
            Kind::Tmux => "tmux",
        }
    }

    /// The word of the setting.
    pub fn word(self) -> &'static str {
        match self {
            Kind::Ghostty => "ghostty",
            Kind::Rex => "rex",
            Kind::Tmux => "tmux",
        }
    }
}

/// Where in the terminal a program appears.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    Window,
    /// A split at the right of the pane that this process runs in, or a window where there is none
    /// or the terminal cannot split from outside.
    Beside,
    /// In tmux, a session of its own for the terminal that this process has. Elsewhere, a window.
    Here,
}

/// A program to start in a terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Launch {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub cwd: PathBuf,
    /// The whole environment of the program, apart from what belongs to a terminal.
    pub env: Vec<(OsString, OsString)>,
    /// The name of the pane, where the terminal shows one.
    pub label: String,
    /// The project that the terminal interface is started on, where it is one.
    pub project: Option<PathBuf>,
    /// A shell or another program of the user rather than one of chennai: its pane closes with it,
    /// whatever its status, and it is not told that chennai opened it.
    pub plain: bool,
    /// The pane that opens does not take the keys from the one they are in.
    pub keep_focus: bool,
}

/// The folder of `project`, which can be a file.
fn folder_of(project: &Path) -> &Path {
    match project.is_dir() {
        true => project,
        false => project.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new(".")),
    }
}

impl Launch {
    /// `program` with `args`, in the folder and with the environment of this process.
    pub fn new(program: impl Into<PathBuf>, args: Vec<OsString>) -> Self {
        let program = program.into();
        let label = program.file_stem().map_or_else(|| "chennai".into(), |n| n.to_string_lossy().into_owned());
        let cwd = std::env::current_dir().unwrap_or_else(|_| ".".into());
        Launch { program, args, cwd, env: crate::shared::environment::vars_os(), label, project: None, plain: false, keep_focus: false }
    }

    pub fn in_folder(mut self, dir: impl Into<PathBuf>) -> Self {
        self.cwd = dir.into();
        self
    }

    /// Put the provider, the model and the key of a command line into the environment of the
    /// program, which only the program gets. None of them is on a command line.
    pub fn set_model(
        &mut self,
        provider: Option<&str>,
        model: Option<&str>,
        base_url: Option<&str>,
        api_key: Option<&str>,
    ) {
        let key = api_key.map(|key| {
            let config = crate::config::Config::load_with_base_url(
                provider, None, None, None, false, None, false, None, None, None,
            );
            (config.provider.key_variables()[0], key)
        });
        let named = [("CHENNAI_PROVIDER", provider), ("CHENNAI_MODEL", model), ("CHENNAI_BASE_URL", base_url)];
        for (name, value) in named.into_iter().filter_map(|(n, v)| Some((n, v?))).chain(key) {
            self.env.retain(|(n, _)| n != name);
            self.env.push((name.into(), value.into()));
        }
    }

    pub fn on(mut self, project: impl Into<PathBuf>) -> Self {
        self.project = Some(project.into());
        self
    }

    /// The terminal interface on `project`, with the `chennai` of this release: the one beside this
    /// program or beside the application that holds it, or else one on `PATH`.
    pub fn terminal_interface(project: &Path) -> Result<Self, String> {
        let folder = folder_of(project);
        let own = std::env::current_exe().ok();
        let beside = own.iter().flat_map(|exe| crate::shared::programs::own_folders(exe));
        let program = beside
            .into_iter()
            .find_map(|dir| crate::shared::programs::startable(&dir.join("chennai")))
            .or_else(|| crate::shared::programs::on_path_outside("chennai", &[folder.to_path_buf()]))
            .ok_or("chennai, the terminal interface, was not found next to this program or on PATH")?;
        Ok(Launch::terminal_interface_with(program, project))
    }

    /// The terminal interface on `project`, with this `chennai`.
    pub fn terminal_interface_with(program: impl Into<PathBuf>, project: &Path) -> Self {
        Launch::new(program, vec!["--".into(), project.into()]).in_folder(folder_of(project)).on(project)
    }
}

/// What was opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    /// A sentence for the user.
    pub said: String,
    /// The ID that the terminal has for the pane, where it gives one.
    pub pane: Option<String>,
    /// What [`attach`] shows in this terminal, for [`Place::Here`].
    pub attach: Option<String>,
}

/// The terminal that an interface with a window uses: the chosen one, and for `auto` the one it was
/// started from, or else an installed one.
pub fn preferred(choice: Choice) -> Option<Kind> {
    Host::system(None).preferred(choice)
}

/// The terminal that the terminal interface moves to, or none when it stays. `headless` is a run
/// that shows no interface, and `tty` whether both standard input and output are a terminal.
pub fn destination(choice: Choice, headless: bool, tty: bool) -> Option<Kind> {
    Host::system(None).destination(choice, headless, tty, handover::opened_in())
}

/// The terminal that an editor is opened beside the terminal interface in: the chosen one, when
/// chennai runs in it.
pub fn split(choice: Choice) -> Option<Kind> {
    Host::system(None).split(choice)
}

/// Whether an interface on a project that a Rex pane already has goes there instead: Rex is chosen,
/// or chennai was started in Rex and is left where it is.
pub fn looks_in_rex(choice: Choice, headless: bool, tty: bool) -> bool {
    Host::system(None).looks_in_rex(choice, headless, tty, handover::opened_in())
}

/// Start `launch` in the terminal `kind`, and wait until it has started.
pub fn open(kind: Kind, launch: &Launch, place: Place) -> Result<Opened, String> {
    Host::system(Some(&launch.cwd)).open(kind, launch, place)
}

/// The pane of tmux in which chennai already has `project` open.
pub fn running(project: &Path) -> Option<String> {
    let host = Host::system(Some(project));
    tmux::running(&host, &host.find(Kind::Tmux)?, project)
}

/// Show `pane` of tmux in this terminal. Returns only when that fails, with the reason.
pub fn attach(pane: &str) -> String {
    attach_with(&Host::system(None), pane)
}

fn attach_with(host: &Host, pane: &str) -> String {
    let Some(tmux) = host.find(Kind::Tmux) else { return "tmux was not found".into() };
    let mut command = tmux::attach(host, &tmux, pane);
    #[cfg(unix)]
    let error = std::os::unix::process::CommandExt::exec(&mut command);
    #[cfg(not(unix))]
    let error = match command.status() {
        Ok(status) => std::process::exit(status.code().unwrap_or(1)),
        Err(error) => error,
    };
    format!("tmux did not start: {error}")
}

impl Host {
    fn preferred(&self, choice: Choice) -> Option<Kind> {
        match choice {
            Choice::Off => None,
            Choice::Auto => {
                let windows = |kind: &Kind| kind.has_windows();
                self.outer().or_else(|| self.installed().iter().map(|f| f.kind).find(windows))
            }
            chosen => chosen.kind(),
        }
    }

    fn destination(&self, choice: Choice, headless: bool, tty: bool, opened_in: Option<Kind>) -> Option<Kind> {
        let remote = self.var("SSH_CONNECTION").or_else(|| self.var("SSH_TTY")).is_some();
        if headless || !tty || opened_in.is_some() {
            return None;
        }
        // tmux needs no window, so it is also there for the shell of another machine.
        choice.kind().filter(|kind| !self.runs_in(*kind) && !(remote && kind.has_windows()))
    }

    fn looks_in_rex(&self, choice: Choice, headless: bool, tty: bool, opened_in: Option<Kind>) -> bool {
        let remote = self.var("SSH_CONNECTION").or_else(|| self.var("SSH_TTY")).is_some();
        let wanted = choice == Choice::Rex || choice == Choice::Auto && self.inside() == Some(Kind::Rex);
        wanted && !headless && tty && !remote && opened_in.is_none()
    }

    fn split(&self, choice: Choice) -> Option<Kind> {
        choice.kind().filter(|kind| self.runs_in(*kind))
    }

    fn open(&self, kind: Kind, launch: &Launch, place: Place) -> Result<Opened, String> {
        if let Some(why) = self.unsupported() {
            return Err(why);
        }
        let found = self.find(kind).ok_or_else(|| format!("{} was not found", kind.title()))?;
        let handover = handover::Handover::write(kind, launch)?;
        let command = [self.exe.clone().into_os_string(), RUN.into(), handover.file.clone().into()];
        let opened = match kind {
            Kind::Rex => rex::open(self, &found, launch, place, &command),
            Kind::Ghostty => ghostty::open(self, &found, launch, place, &command),
            Kind::Tmux => tmux::open(self, &found, launch, place, &command),
        }?;
        // The program removes the file as the first thing, which proves that it has started.
        handover.taken(self.patience).map_err(|why| format!("{}: {why}", kind.title()))?;
        Ok(opened)
    }
}

/// Run `command` to its end, with `input` on its standard input, and end it after `limit`.
fn answer(mut command: Command, input: &str, limit: Duration) -> Result<Output, String> {
    let name = Path::new(command.get_program()).file_name().unwrap_or_default().to_string_lossy().into_owned();
    crate::shared::console::without_window(&mut command);
    let failed = |e: std::io::Error| format!("{name} did not run: {e}");
    let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(failed)?;
    if let Some(mut stdin) = child.stdin.take() {
        // One that ends without reading says why by its status.
        let _ = stdin.write_all(input.as_bytes());
    }
    let read = |mut pipe: Box<dyn Read + Send>| {
        std::thread::spawn(move || {
            let mut all = Vec::new();
            let _ = pipe.read_to_end(&mut all);
            all
        })
    };
    let stdout = child.stdout.take().map(|p| read(Box::new(p)));
    let stderr = child.stderr.take().map(|p| read(Box::new(p)));
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().map_err(failed)? {
            break status;
        }
        if start.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("{name} did not answer within {} seconds", limit.as_secs()));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let all = |part: Option<std::thread::JoinHandle<Vec<u8>>>| part.and_then(|p| p.join().ok()).unwrap_or_default();
    Ok(Output { status, stdout: all(stdout), stderr: all(stderr) })
}

/// The first line of what a program that failed wrote, made safe to show.
fn complaint(output: &Output) -> String {
    let said = String::from_utf8_lossy(&output.stderr);
    crate::shared::complaint(&said).unwrap_or_else(|| format!("it ended with {}", output.status))
}

#[cfg(test)]
mod tests;
