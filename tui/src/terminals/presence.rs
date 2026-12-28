//! The terminal interfaces that run in tmux and Rex, so that `chennai sessions` can list them and a
//! second start can find the first.
//!
//! Each interface keeps one record of itself in a folder that only the user can read,
//! `~/.config/chennai/running`, and holds a lock on a file beside it for as long as it lives. A
//! record whose lock is free belongs to a program that has ended, however it ended, and is removed.

use super::Kind;
use super::detect::Host;
use crate::config::Config;
use crate::shared::programs::RealPath;
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread::JoinHandle;

/// The most of a record that is read.
const MAX_RECORD: u64 = 1 << 16;

/// One project that an interface has open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenProject {
    #[serde(serialize_with = "lossy")]
    pub path: PathBuf,
    /// The findings that are not set aside, once they are known.
    pub findings: Option<usize>,
    /// What runs, in a few words.
    pub working: Option<String>,
}

/// A name that is not UTF-8 is written with marks in it, so that the interface is still listed.
fn lossy<S: serde::Serializer>(path: &Path, to: S) -> Result<S::Ok, S::Error> {
    to.serialize_str(&path.to_string_lossy())
}

/// One interface, as it describes itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub pid: u32,
    /// Seconds since 1970.
    pub since: u64,
    pub terminal: Kind,
    /// The pane of tmux or the block of Rex that it runs in.
    pub pane: String,
    /// The socket of the tmux server.
    #[serde(default)]
    pub server: Option<PathBuf>,
    /// The projects of the interface, and which of them is looked at.
    pub projects: Vec<OpenProject>,
    #[serde(default)]
    pub current: usize,
}

/// The pane that this process runs in, where `chennai sessions` can reach it.
fn pane_of(host: &Host) -> Option<(Kind, String, Option<PathBuf>)> {
    let text = |name: &str| host.var(name).and_then(OsStr::to_str).map(str::to_string);
    match host.inside()? {
        Kind::Tmux => {
            let server = text("TMUX")?.split(',').next().filter(|s| !s.is_empty()).map(PathBuf::from);
            Some((Kind::Tmux, text("TMUX_PANE")?, server))
        }
        Kind::Rex => Some((Kind::Rex, text("REX_BLOCK")?, None)),
        Kind::Ghostty => None,
    }
}

/// The folder of the records of this user.
pub(super) fn folder() -> PathBuf {
    Config::config_dir().join("running")
}

fn private_folder(folder: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(folder)?;
    #[cfg(unix)]
    std::fs::set_permissions(folder, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    Ok(())
}

pub(crate) fn private_file(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

/// Whether some process holds a lock on the file at `path`.
pub(crate) fn held(path: &Path) -> bool {
    let Ok(file) = OpenOptions::new().read(true).write(true).open(path) else { return false };
    // A lock that is taken here is given back when the file is closed.
    matches!(file.try_lock(), Err(std::fs::TryLockError::WouldBlock))
}

/// The record of this interface, which is removed when this is dropped.
pub struct Presence {
    base: Record,
    last: Option<(Vec<OpenProject>, usize)>,
    send: Option<mpsc::Sender<Record>>,
    writer: Option<JoinHandle<()>>,
}

impl Presence {
    /// Begin the record of this process, or nothing where it runs in no terminal that is listed.
    pub fn start() -> Option<Presence> {
        let (terminal, pane, server) = pane_of(&Host::system(None))?;
        Presence::in_folder(&folder(), terminal, pane, server)
    }

    pub(super) fn in_folder(folder: &Path, terminal: Kind, pane: String, server: Option<PathBuf>) -> Option<Presence> {
        private_folder(folder).ok()?;
        static NUMBER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let number = NUMBER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let name = format!("{}-{number}", std::process::id());
        let lock = private_file(&folder.join(format!("{name}.lock"))).ok()?;
        lock.try_lock().ok()?;
        let since = std::time::UNIX_EPOCH.elapsed().unwrap_or_default().as_secs();
        let base = Record { pid: std::process::id(), since, terminal, pane, server, projects: Vec::new(), current: 0 };
        let (send, records) = mpsc::channel::<Record>();
        let folder = folder.to_path_buf();
        let writer = std::thread::spawn(move || {
            let file = folder.join(format!("{name}.json"));
            while let Ok(mut record) = records.recv() {
                // Only the latest of those that wait is of any interest.
                while let Ok(newer) = records.try_recv() {
                    record = newer;
                }
                // Told apart by their real paths, which are looked up here and not on the thread
                // that draws.
                for project in &mut record.projects {
                    if let Ok(real) = project.path.real_path() {
                        project.path = real;
                    }
                }
                let _ = write(&folder, &file, &record);
            }
            let _ = std::fs::remove_file(&file);
            drop(lock);
            let _ = std::fs::remove_file(folder.join(format!("{name}.lock")));
        });
        Some(Presence { base, last: None, send: Some(send), writer: Some(writer) })
    }

    /// Say what the interface has open. Nothing is written when that is what was said last.
    pub fn note(&mut self, projects: Vec<OpenProject>, current: usize) {
        let now = (projects, current);
        if self.last.as_ref() == Some(&now) {
            return;
        }
        let record = Record { projects: now.0.clone(), current: now.1, ..self.base.clone() };
        self.last = Some(now);
        if let Some(send) = &self.send {
            let _ = send.send(record);
        }
    }
}

impl Drop for Presence {
    fn drop(&mut self) {
        self.send = None;
        if let Some(writer) = self.writer.take() {
            let _ = writer.join();
        }
    }
}

fn write(folder: &Path, file: &Path, record: &Record) -> std::io::Result<()> {
    let text = serde_json::to_vec(record)?;
    // A temporary file is made readable by its owner alone.
    let mut new = tempfile::NamedTempFile::new_in(folder)?;
    new.write_all(&text)?;
    new.persist(file).map_err(|e| e.error)?;
    Ok(())
}

fn read(file: &Path) -> Option<Record> {
    use std::io::Read;
    let there = file.symlink_metadata().ok().filter(|m| m.is_file() && crate::shared::run::is_mine(m))?;
    let mut text = Vec::new();
    File::open(file).ok()?.take(MAX_RECORD.min(there.len())).read_to_end(&mut text).ok()?;
    serde_json::from_slice(&text).ok()
}

/// The records of the interfaces that live, the oldest first. What the ended ones left is removed.
pub(super) fn alive(folder: &Path) -> Vec<Record> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(folder).into_iter().flatten().flatten() {
        let lock = entry.path();
        if lock.extension().is_none_or(|e| e != "lock") {
            continue;
        }
        let file = lock.with_extension("json");
        if held(&lock) {
            found.extend(read(&file));
        } else if file.exists() {
            // A lock without a record can be of one that is just being made.
            let _ = std::fs::remove_file(&file);
            let _ = std::fs::remove_file(&lock);
        }
    }
    found.sort_by_key(|record| (record.since, record.pid));
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project(findings: Option<usize>) -> Vec<OpenProject> {
        vec![OpenProject { path: "/code/shop".into(), findings, working: None }]
    }

    fn wait(until: impl Fn() -> bool) {
        let start = std::time::Instant::now();
        while !until() {
            assert!(start.elapsed().as_secs() < 2, "not in time");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    #[test]
    fn a_record_lives_as_long_as_its_interface() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("running");
        let mut presence = Presence::in_folder(&folder, Kind::Rex, "block:1".into(), None).unwrap();
        presence.note(project(None), 0);
        presence.note(project(Some(2)), 0);
        wait(|| alive(&folder).first().is_some_and(|r| r.projects == project(Some(2))));
        #[cfg(unix)]
        for entry in std::fs::read_dir(&folder).unwrap() {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(entry.unwrap().metadata().unwrap().permissions().mode() & 0o777, 0o600);
        }
        drop(presence);
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0);
    }

    #[test]
    fn what_an_ended_program_left_is_removed_and_not_listed() {
        let dir = tempfile::tempdir().unwrap();
        let record = Record {
            pid: 1, since: 5, terminal: Kind::Tmux, pane: "%1".into(), server: None, projects: project(None), current: 0,
        };
        std::fs::write(dir.path().join("1-0.lock"), "").unwrap();
        std::fs::write(dir.path().join("1-0.json"), serde_json::to_vec(&record).unwrap()).unwrap();
        assert_eq!(alive(dir.path()), []);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn a_pane_is_that_of_tmux_or_rex() {
        let mut host = Host::system(None);
        let set = |host: &mut Host, vars: &[(&str, &str)]| {
            host.env = vars.iter().map(|(n, v)| (n.into(), v.into())).collect();
        };
        set(&mut host, &[("TMUX", "/t/default,1,0"), ("TMUX_PANE", "%3"), ("TERM_PROGRAM", "tmux")]);
        assert_eq!(pane_of(&host), Some((Kind::Tmux, "%3".into(), Some("/t/default".into()))));
        set(&mut host, &[("TERM_PROGRAM", "rex"), ("REX_BLOCK", "block:9")]);
        assert_eq!(pane_of(&host), Some((Kind::Rex, "block:9".into(), None)));
        set(&mut host, &[("TERM_PROGRAM", "ghostty")]);
        assert_eq!(pane_of(&host), None);
    }
}
