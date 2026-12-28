//! Which terminal chennai runs in, and which ones are on the machine. Everything is taken from a
//! [`Host`], so that the tests do not depend on the machine.

use super::Kind;
use crate::shared::programs;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum System {
    Mac,
    Linux,
    Windows,
}

/// The machine and the process, as far as opening a terminal goes.
#[derive(Debug, Clone)]
pub(super) struct Host {
    pub system: System,
    pub env: Vec<(OsString, OsString)>,
    /// The folders that hold applications.
    pub applications: Vec<PathBuf>,
    /// Folders that are looked into after `PATH`.
    pub folders: Vec<PathBuf>,
    /// Folders whose programs are not the user's, such as the project.
    pub kept_out: Vec<PathBuf>,
    /// This program.
    pub exe: PathBuf,
    /// The terminal device of this process.
    pub tty: Option<String>,
    /// How long a program that was opened has to start.
    pub patience: Duration,
    pub osascript: PathBuf,
    pub open: PathBuf,
    /// Options that name a tmux server other than that of the user, for the tests.
    pub tmux_server: Vec<OsString>,
}

impl Host {
    /// This process. `project` gives no program.
    pub fn system(project: Option<&Path>) -> Host {
        let system = match () {
            () if cfg!(target_os = "macos") => System::Mac,
            () if cfg!(windows) => System::Windows,
            () => System::Linux,
        };
        let env = crate::shared::environment::vars_os();
        let home = std::env::home_dir();
        let below_home = |dir: &str| home.as_ref().map(|h| h.join(dir));
        let applications = [Some("/Applications".into()), below_home("Applications")].into_iter().flatten().collect();
        let folders = match system {
            System::Linux => [Some("/usr/bin".into()), Some("/usr/local/bin".into()), below_home(".local/bin")]
                .into_iter()
                .flatten()
                .collect(),
            // An application is not started with the PATH of a shell.
            System::Mac => vec!["/opt/homebrew/bin".into(), "/usr/local/bin".into()],
            System::Windows => Vec::new(),
        };
        let kept_out = std::env::current_dir().ok().into_iter().chain(project.map(Path::to_path_buf));
        Host {
            system,
            env,
            applications,
            folders,
            kept_out: kept_out.chain(crate::shared::context::open_roots()).collect(),
            exe: std::env::current_exe().unwrap_or_else(|_| "chennai".into()),
            tty: tty(),
            patience: Duration::from_secs(10),
            osascript: "/usr/bin/osascript".into(),
            open: "/usr/bin/open".into(),
            tmux_server: Vec::new(),
        }
    }

    /// The value of a variable that is set and not empty.
    pub fn var(&self, name: &str) -> Option<&OsStr> {
        self.env.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_os_str()).filter(|v| !v.is_empty())
    }

    /// The environment for the command line of a terminal, without secrets: a server that it
    /// starts keeps this environment and gives it to every later pane. The program that is opened
    /// has its own from the handover.
    pub fn env_without_secrets(&self) -> impl Iterator<Item = (&OsString, &OsString)> {
        let secret = |name: &OsStr, value: &OsStr| {
            crate::agent::redact::is_secret_variable(&name.to_string_lossy(), &value.to_string_lossy())
        };
        self.env.iter().filter(move |(n, v)| !secret(n, v)).map(|(n, v)| (n, v))
    }

    /// Whether this process has a pane of tmux.
    fn in_tmux(&self) -> bool {
        let named = |name, is: fn(&str) -> bool| self.var(name).and_then(OsStr::to_str).is_some_and(is);
        self.var("TMUX").is_some()
            && self.var("TMUX_PANE").is_some()
            // The variables are left over in a terminal that was started from a pane.
            && (named("TERM_PROGRAM", |p| p == "tmux")
                || self.var("TERM_PROGRAM").is_none() && named("TERM", |t| t.starts_with("tmux") || t.starts_with("screen")))
    }

    /// The terminal that is nearest to this process.
    pub fn inside(&self) -> Option<Kind> {
        if self.in_tmux() { Some(Kind::Tmux) } else { self.outer() }
    }

    /// Whether this process runs in `kind`, also when tmux is in between.
    pub fn runs_in(&self, kind: Kind) -> bool {
        self.inside() == Some(kind) || self.outer() == Some(kind)
    }

    /// The terminal with the window that this process is seen in.
    pub fn outer(&self) -> Option<Kind> {
        let pane = self.var("REX_BLOCK").is_some();
        match self.var("TERM_PROGRAM")?.to_str()? {
            "rex" => pane.then_some(Kind::Rex),
            "ghostty" => Some(Kind::Ghostty),
            "tmux" | "screen" if pane => Some(Kind::Rex),
            "tmux" | "screen" => self.var("GHOSTTY_SURFACE_ID").map(|_| Kind::Ghostty),
            _ => None,
        }
    }

    pub fn unsupported(&self) -> Option<String> {
        (self.system == System::Windows).then(|| "chennai opens no other terminal on Windows".into())
    }

    /// The program of `name` on `PATH`, outside of the folders that are kept out.
    fn on_path(&self, name: &str) -> Option<PathBuf> {
        let path = self.var("PATH")?;
        let folders = self.kept_out.iter().fold(std::env::split_paths(path).collect(), |left: Vec<PathBuf>, root| {
            programs::outside(left.into_iter(), Some(root))
        });
        programs::in_folders(&std::env::join_paths(folders).ok()?, name, false)
    }

    fn in_extra_folders(&self, name: &str) -> Option<PathBuf> {
        self.folders.iter().find_map(|dir| programs::startable(&dir.join(name)))
    }

    /// The program of the terminal `kind`.
    pub fn find(&self, kind: Kind) -> Option<PathBuf> {
        let in_applications = |below: &str| self.applications.iter().map(|a| a.join(below)).find(|p| p.is_file());
        match (self.system, kind) {
            (System::Windows, _) => None,
            (_, Kind::Rex) => self
                .var("REX_BIN_DIR")
                .map(Path::new)
                .filter(|dir| dir.is_absolute())
                .and_then(|dir| programs::startable(&dir.join("rex")))
                .or_else(|| self.on_path("rex"))
                .or_else(|| match self.system {
                    System::Mac => in_applications("Rex.app/Contents/Helpers/Rex Server.rex/Contents/MacOS/rex"),
                    _ => self.in_extra_folders("rex"),
                }),
            (System::Mac, Kind::Ghostty) => in_applications("Ghostty.app/Contents/MacOS/ghostty"),
            (System::Linux, Kind::Ghostty) => self.on_path("ghostty"),
            (_, Kind::Tmux) => self.on_path("tmux").or_else(|| self.in_extra_folders("tmux")),
        }
    }

    pub fn installed(&self) -> Vec<Found> {
        Kind::ALL.into_iter().filter_map(|kind| Some(Found { kind, program: self.find(kind)? })).collect()
    }
}

/// A terminal that is on the machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub kind: Kind,
    pub program: PathBuf,
}

impl Found {
    /// The version that the program names, which it is run for.
    pub fn version(&self) -> Option<String> {
        let mut command = std::process::Command::new(&self.program);
        command.arg(match self.kind {
            Kind::Ghostty => "+version",
            Kind::Rex => "version",
            Kind::Tmux => "-V",
        });
        let output = super::answer(command, "", Duration::from_secs(10)).ok()?;
        version_in(&String::from_utf8_lossy(&output.stdout))
    }
}

/// The version in the first line, as in `Ghostty 1.4.0` and `rex 1.0.1`.
fn version_in(said: &str) -> Option<String> {
    let word = said.lines().next()?.split_whitespace().find(|w| w.starts_with(|c: char| c.is_ascii_digit()))?;
    Some(crate::views::one_line(word).to_string())
}

/// The terminals that are on this machine, in the order of [`Kind::ALL`].
pub fn installed() -> Vec<Found> {
    Host::system(None).installed()
}

/// The terminal that this process runs in.
pub fn inside() -> Option<Kind> {
    Host::system(None).inside()
}

/// Why this system has none of the terminals.
pub fn unsupported() -> Option<String> {
    Host::system(None).unsupported()
}

/// The device of the terminal on standard input or output.
fn tty() -> Option<String> {
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn ttyname(file: i32) -> *const std::ffi::c_char;
        }
        [0, 1].into_iter().find_map(|file| {
            // SAFETY: the call takes a number and gives nothing or a string that ends with a zero,
            // which is copied before anything else asks.
            let name = unsafe { ttyname(file) };
            (!name.is_null()).then(|| unsafe { std::ffi::CStr::from_ptr(name) }.to_str().ok().map(str::to_string))?
        })
    }
    #[cfg(not(unix))]
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_version_is_the_first_number_of_the_first_line() {
        assert_eq!(version_in("Ghostty 1.4.0\n\nVersion\n").as_deref(), Some("1.4.0"));
        assert_eq!(version_in("rex 1.0.1\ncommit: fd63\n").as_deref(), Some("1.0.1"));
        assert_eq!(version_in("nothing\n"), None);
    }
}
