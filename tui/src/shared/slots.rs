//! How many heavy things happen at once: analyzers and atom builds, which fill the memory of a
//! machine, and calls of the model, which a provider limits.
//!
//! An interface with several sessions calls [`share`]. Its programs and the runs of chennai that
//! it starts then take their places from the same folder of lock files, which the operating
//! system frees when a process ends however it ends. Without it a command that runs alone
//! analyzes as it always did, and only the model calls of this process are counted.

use std::fs::File;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// The variables that a run of chennai which was started by another reads.
const FOLDER: &str = "CHENNAI_SLOTS";
const ANALYZERS: &str = "CHENNAI_SLOTS_ANALYZERS";
const MODEL_CALLS: &str = "CHENNAI_SLOTS_MODEL_CALLS";

/// Model calls at once where nothing else was said.
pub const MODEL_CALLS_AT_ONCE: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Analyzer,
    Model,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Analyzer => "analyzer",
            Kind::Model => "model",
        }
    }
}

struct Limit {
    /// Where the lock files are, when the places are shared with other processes.
    folder: Option<PathBuf>,
    analyzers: usize,
    model_calls: usize,
    /// The places that this process holds, of each kind.
    taken: [AtomicUsize; 2],
}

static LIMIT: OnceLock<Limit> = OnceLock::new();
static WAITING: [AtomicUsize; 2] = [AtomicUsize::new(0), AtomicUsize::new(0)];

fn limit() -> &'static Limit {
    LIMIT.get_or_init(|| {
        let number = |name| std::env::var(name).ok().and_then(|v: String| v.parse::<usize>().ok());
        Limit {
            folder: std::env::var_os(FOLDER).map(PathBuf::from).filter(|f| f.is_dir()),
            analyzers: number(ANALYZERS).unwrap_or(usize::MAX).max(1),
            model_calls: number(MODEL_CALLS).unwrap_or(MODEL_CALLS_AT_ONCE).max(1),
            taken: Default::default(),
        }
    })
}

/// Limit this process and what it starts to `analyzers` heavy analyses and `model_calls` calls of
/// the model at once. Only the first call counts, and only before the first place is taken.
pub fn share(analyzers: usize, model_calls: usize) {
    let folder = crate::shared::run::temp_dir("slots").ok().map(tempfile::TempDir::keep);
    let limit = Limit { folder, analyzers: analyzers.max(1), model_calls: model_calls.max(1), taken: Default::default() };
    let _ = LIMIT.set(limit);
}

/// What a run of chennai that is started by this one needs in its environment.
pub(crate) fn environment() -> Vec<(&'static str, String)> {
    let limit = limit();
    let Some(folder) = &limit.folder else { return Vec::new() };
    vec![
        (FOLDER, folder.to_string_lossy().into_owned()),
        (ANALYZERS, limit.analyzers.to_string()),
        (MODEL_CALLS, limit.model_calls.to_string()),
    ]
}

/// How many callers of this process wait for a place.
pub fn waiting(kind: Kind) -> usize {
    WAITING[kind as usize].load(Ordering::Relaxed)
}

/// A taken place, which is free again when this is dropped.
#[derive(Debug)]
pub struct Slot<'a> {
    taken: &'a AtomicUsize,
    /// Locked for as long as it is open.
    _file: Option<File>,
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.taken.fetch_sub(1, Ordering::SeqCst);
    }
}

fn try_take(limit: &Limit, kind: Kind) -> Option<Slot<'_>> {
    let most = match kind {
        Kind::Analyzer => limit.analyzers,
        Kind::Model => limit.model_calls,
    };
    let taken = &limit.taken[kind as usize];
    // A place of this process first, since two threads can lock one file both.
    taken.try_update(Ordering::SeqCst, Ordering::SeqCst, |n| (n < most).then_some(n + 1)).ok()?;
    let mut slot = Slot { taken, _file: None };
    // Without a limit there is nothing to share.
    if most == usize::MAX {
        return Some(slot);
    }
    let Some(folder) = &limit.folder else { return Some(slot) };
    for n in 0..most {
        let path = folder.join(format!("{}-{n}", kind.name()));
        match File::options().create(true).truncate(false).write(true).open(path) {
            Ok(file) if file.try_lock().is_ok() => {
                slot._file = Some(file);
                return Some(slot);
            }
            Ok(_) => {}
            // A folder that cannot be written to must not stop the work.
            Err(_) => return Some(slot),
        }
    }
    None
}

/// Wait for a place. `None` when `given_up` says that the caller no longer wants it.
pub fn take(kind: Kind, given_up: impl Fn() -> bool) -> Option<Slot<'static>> {
    take_from(limit(), kind, given_up)
}

fn take_from(limit: &Limit, kind: Kind, given_up: impl Fn() -> bool) -> Option<Slot<'_>> {
    if let Some(slot) = try_take(limit, kind) {
        return Some(slot);
    }
    WAITING[kind as usize].fetch_add(1, Ordering::SeqCst);
    let slot = loop {
        if given_up() {
            break None;
        }
        std::thread::sleep(Duration::from_millis(100));
        if let Some(slot) = try_take(limit, kind) {
            break Some(slot);
        }
    };
    WAITING[kind as usize].fetch_sub(1, Ordering::SeqCst);
    slot
}

/// The place of a heavy analysis. The error says that the session that asked was closed.
pub(crate) fn analyzer() -> Result<Slot<'static>, String> {
    take(Kind::Analyzer, crate::shared::run::scope_is_over).ok_or_else(|| "stopped before the analysis began".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_taken_place_is_waited_for_and_given_up_on() {
        let folder = tempfile::tempdir().unwrap();
        let limit = Limit {
            folder: Some(folder.path().into()),
            analyzers: 1,
            model_calls: 1,
            taken: Default::default(),
        };
        // Another process holds the only place of the folder.
        let other = File::options().create(true).write(true).truncate(false).open(folder.path().join("analyzer-0"));
        let other = other.unwrap();
        other.try_lock().unwrap();
        assert!(take_from(&limit, Kind::Analyzer, || true).is_none());
        drop(other);
        // A program that another test starts just now holds the file too, until it runs.
        let start = std::time::Instant::now();
        let late = || start.elapsed() > Duration::from_secs(10);
        let first = take_from(&limit, Kind::Analyzer, late).expect("the place is free");
        assert!(try_take(&limit, Kind::Analyzer).is_none());
        drop(first);
        let start = std::time::Instant::now();
        assert!(take_from(&limit, Kind::Analyzer, || start.elapsed() > Duration::from_secs(10)).is_some());
    }
}
