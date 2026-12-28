//! The interfaces that run, as `chennai sessions` shows them, and going to one of them.

use super::detect::{Host, System};
use super::presence::{self, Record};
use super::{Kind, rex, tmux};
use crate::shared::programs::RealPath;
use serde::Serialize;
use std::path::{Path, PathBuf};

/// One interface that runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Interface {
    /// Counted from 1, the oldest first. It is that of this list, and can change with the next.
    pub number: usize,
    #[serde(flatten)]
    pub record: Record,
    /// Whether somebody looks at it, when the terminal says so.
    pub attached: Option<bool>,
}

impl Interface {
    /// The project that is looked at in it.
    pub fn project(&self) -> Option<&presence::OpenProject> {
        self.record.projects.get(self.record.current).or_else(|| self.record.projects.first())
    }
}

/// The records of the interfaces of this user that live, without asking any terminal.
pub fn records() -> Vec<Record> {
    presence::alive(&presence::folder())
}

/// The interfaces of this user that run in tmux and Rex.
pub fn list() -> Vec<Interface> {
    list_in(&Host::system(None), &presence::folder())
}

fn list_in(host: &Host, folder: &Path) -> Vec<Interface> {
    let records = presence::alive(folder);
    let found = records.into_iter().enumerate().map(|(n, record)| {
        let attached = match record.terminal {
            Kind::Tmux => host.find(Kind::Tmux).and_then(|t| tmux::attached(host, &t, &record)),
            Kind::Rex => host.find(Kind::Rex).and_then(|r| rex::attached(host, &r, &record.pane)),
            Kind::Ghostty => None,
        };
        Interface { number: n + 1, record, attached }
    });
    found.collect()
}

/// The interfaces that `target` names: by its number, or else by the path or the name of a project.
pub fn named<'a>(all: &'a [Interface], target: &str) -> Vec<&'a Interface> {
    if let Ok(number) = target.parse::<usize>() {
        return all.iter().filter(|i| i.number == number).collect();
    }
    let path = Path::new(target).real_path().ok();
    let fits = |project: &presence::OpenProject| {
        path.as_ref() == Some(&project.path) || project.path.file_name().is_some_and(|n| n == target)
    };
    all.iter().filter(|i| i.record.projects.iter().any(fits)).collect()
}

/// What going to an interface takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Gone {
    /// It is in front. A sentence for the user.
    There(String),
    /// This terminal has to show the pane of tmux, which [`attach_to`] does.
    Attach { pane: String, server: Option<PathBuf> },
}

/// Bring `interface` to the user. `tty` says whether this process has a terminal to show tmux in.
pub fn go(interface: &Interface, tty: bool) -> Result<Gone, String> {
    go_from(&Host::system(None), interface, tty)
}

fn go_from(host: &Host, interface: &Interface, tty: bool) -> Result<Gone, String> {
    let record = &interface.record;
    match record.terminal {
        Kind::Tmux => {
            let tmux = host.find(Kind::Tmux).ok_or("tmux was not found")?;
            tmux::go(host, &tmux, record, tty)
        }
        Kind::Rex => {
            let rex = host.find(Kind::Rex).ok_or("Rex was not found")?;
            rex::focus(host, &rex, &record.pane)?;
            let how = match host.system {
                System::Mac => "shown in Rex",
                _ => "focused in Rex",
            };
            Ok(Gone::There(how.into()))
        }
        Kind::Ghostty => Err("chennai cannot go to a pane of Ghostty".into()),
    }
}

/// Show `pane` of the tmux server at `server` in this terminal. Returns only when that fails.
pub fn attach_to(pane: &str, server: Option<&Path>) -> String {
    let mut host = Host::system(None);
    if let Some(server) = server {
        host.tmux_server = vec!["-S".into(), server.into()];
    }
    super::attach_with(&host, pane)
}

/// Go to the Rex pane that an interface has `project` open in, if one has. `None` when there is none,
/// or the pane cannot be focused.
pub fn focus_in_rex(project: &Path) -> Option<String> {
    let host = Host::system(Some(project));
    focus_in_rex_from(&host, &presence::folder(), project)
}

fn focus_in_rex_from(host: &Host, folder: &Path, project: &Path) -> Option<String> {
    let project = project.real_path().ok()?;
    let rex = host.find(Kind::Rex)?;
    let here = host.var("REX_BLOCK").and_then(|b| b.to_str());
    panes_with(presence::alive(folder), &project, here)
        .into_iter()
        .find(|pane| rex::focus(host, &rex, pane).is_ok())
}

/// The Rex panes of the interfaces that have `project` open, without the pane `here`.
fn panes_with(records: Vec<Record>, project: &Path, here: Option<&str>) -> Vec<String> {
    let fits = |r: &Record| {
        r.terminal == Kind::Rex && Some(r.pane.as_str()) != here && r.projects.iter().any(|p| p.path == project)
    };
    records.into_iter().filter(fits).map(|r| r.pane).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_start_goes_to_another_rex_pane_that_has_the_project() {
        let record = |terminal, pane: &str, project: &str| Record {
            pid: 1,
            since: 0,
            terminal,
            pane: pane.into(),
            server: None,
            projects: vec![presence::OpenProject { path: project.into(), findings: None, working: None }],
            current: 0,
        };
        let records = vec![
            record(Kind::Tmux, "%1", "/code/shop"),
            record(Kind::Rex, "here", "/code/shop"),
            record(Kind::Rex, "other", "/code/api"),
            record(Kind::Rex, "there", "/code/shop"),
        ];
        assert_eq!(panes_with(records, Path::new("/code/shop"), Some("here")), ["there"]);
    }
}
