//! The engines of an interface: two sessions that have one atom open share its engine, since the
//! engine locks the atom and each holds it in memory. An engine ends when the last session that
//! holds it lets go.

use crate::engine::Engine;
use crate::model::{OpenInfo, Summary};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, Weak};

#[derive(Debug, Clone, PartialEq, Eq)]
struct Key {
    atom: PathBuf,
    /// Which file that is, so that an atom which was made again gets an engine of its own.
    file: (u64, u64),
    source: Option<String>,
}

impl Key {
    fn of(atom: &Path, source: Option<&str>) -> Key {
        let found = std::fs::metadata(atom).ok();
        #[cfg(unix)]
        let file = found.map(|m| {
            use std::os::unix::fs::MetadataExt;
            (m.dev(), m.ino())
        });
        #[cfg(not(unix))]
        let file = found.map(|m| {
            let made = m.created().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok());
            (m.len(), made.map_or(0, |d| d.as_nanos() as u64))
        });
        let atom = std::path::absolute(atom).unwrap_or_else(|_| atom.to_path_buf());
        Key { atom, file: file.unwrap_or_default(), source: source.map(String::from) }
    }
}

#[derive(Default)]
struct Held {
    engine: Weak<Mutex<Engine>>,
    summary: Summary,
}

/// One for each atom. It is held while its engine starts, so that a second session waits for that
/// engine and does not start another.
type Place = Arc<Mutex<Held>>;

static PLACES: Mutex<Vec<(Key, Place)>> = Mutex::new(Vec::new());

fn place(key: Key) -> Place {
    let mut places = PLACES.lock().unwrap_or_else(PoisonError::into_inner);
    // A place that nobody waits at and whose engine has ended is done with.
    places.retain(|(_, place)| {
        Arc::strong_count(place) > 1 || place.try_lock().map_or(true, |held| held.engine.strong_count() > 0)
    });
    if let Some((_, place)) = places.iter().find(|(k, _)| *k == key) {
        return place.clone();
    }
    let place = Place::default();
    places.push((key, place.clone()));
    place
}

/// The engine that has `atom` open, or a new one of `command` that may read `reads`.
pub(crate) fn atom(
    atom: &Path,
    source: Option<&str>,
    command: &Path,
    reads: &[&Path],
) -> Result<(Arc<Mutex<Engine>>, Summary), String> {
    open(atom, source, || {
        let mut engine =
            Engine::spawn(command, Some(atom), reads).map_err(|e| format!("engine spawn failed: {e}"))?;
        let place = match source {
            Some(source) => json!({ "path": atom, "sourceRoot": source }),
            None => json!({ "path": atom }),
        };
        engine.request::<OpenInfo>("open", place).map_err(|e| {
            let path = atom.to_string_lossy();
            crate::startup::locked_or(&e.to_string(), &path).unwrap_or_else(|| format!("engine open failed: {e}"))
        })?;
        let summary = engine
            .request::<Summary>("summary", json!({}))
            .map_err(|e| format!("engine summary failed: {e}"))?;
        Ok((engine, summary))
    })
}

/// The engine that has `atom` open, or the one that `start` makes. A start that is given up ends
/// with the scope that asked for it. An engine that has started does not, so that it does not end
/// with the session that asked first while another uses it.
pub(crate) fn open(
    atom: &Path,
    source: Option<&str>,
    start: impl FnOnce() -> Result<(Engine, Summary), String>,
) -> Result<(Arc<Mutex<Engine>>, Summary), String> {
    let place = place(Key::of(atom, source));
    let mut held = place.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(engine) = held.engine.upgrade() {
        return Ok((engine, held.summary.clone()));
    }
    let (engine, summary) = start()?;
    engine.outlive_scope();
    let engine = Arc::new(Mutex::new(engine));
    *held = Held { engine: Arc::downgrade(&engine), summary: summary.clone() };
    Ok((engine, summary))
}
