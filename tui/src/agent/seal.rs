//! Seals on the state chennai keeps inside an analyzed project.
//!
//! Facts and audit state live under `<project>/.chen/`, where the project itself can put files.
//! A project could ship its own "facts", or a record saying that every stage has finished and
//! nothing was found. Each file chennai writes there therefore has a seal beside it, made with a
//! key that stays in the user's home directory, and a file without a valid seal is not read.
//!
//! Several threads and processes may work on one project. A file and its seal are written by one of
//! them at a time, and whoever changes what a file holds keeps [`lock`] on it from reading it to
//! writing it. The lock files are in the user's home directory too.

use crate::shared::places;
use crate::shared::programs::RealPath;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Names another file to keep the key in, for example on a volume that a container mounts.
pub const KEY_FILE_VAR: &str = "CHENNAI_STATE_KEY_FILE";

/// Write `content` to `path` together with its seal.
///
/// Without a key the content is still written, since reports and profiles are useful to a person,
/// but it will not be read back.
pub fn write(path: &Path, content: &str) -> Result<(), String> {
    refuse_links(path)?;
    write_sealed(path, content).map_err(|e| format!("write {}: {e}", path.display()))
}

/// [`write`] for a place where a planted link is replaced and not refused.
///
/// The seal of the old content stays beside the one of the new content until the new content is in
/// place, so that the pair can be read whenever the process is killed.
pub(crate) fn write_sealed(path: &Path, content: &str) -> std::io::Result<()> {
    use super::report::write_file;
    let _one_writer = lock_file("write", path);
    let Some(new) = seal(path, content) else { return write_file(path, content) };
    let old = read_once(path).and_then(|old| seal(path, &old)).filter(|old| *old != new);
    let beside = seal_path(path);
    if let Some(old) = old {
        write_file(&beside, &format!("{new}\n{old}"))?;
        write_file(path, content)?;
        write_file(&beside, &new)
    } else {
        write_file(path, content)?;
        write_file(&beside, &new)
    }
}

/// The content of `path`, when chennai wrote it there for this user.
pub fn read(path: &Path) -> Option<String> {
    read_once(path).or_else(|| {
        // The content may have been read before a writer replaced it and the seal after.
        seal_path(path).is_file().then(|| {
            let _no_writer = lock_file("write", path);
            read_once(path)
        })?
    })
}

fn read_once(path: &Path) -> Option<String> {
    let content = read_plain(path).ok()?;
    let stored = read_plain(&seal_path(path)).ok()?;
    let expected = seal(path, &content)?;
    stored.lines().any(|seal| seal.trim() == expected).then_some(content)
}

/// Held by one thread of one process at a time.
pub(crate) struct Lock(std::fs::File);

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// Keep others from changing `path` until the lock is dropped: take it, read the file again, merge
/// into what it holds now, and write. A thread holds one such lock at a time.
///
/// `None` when the user has no folder that a lock file can be made in.
pub(crate) fn lock(path: &Path) -> Option<Lock> {
    lock_file("change", path)
}

/// Let one analysis of `path` run at a time, which may take long. It has a lock file of its own,
/// so that it holds back no other change. The wait ends with an error when the scope of the thread
/// is ended, so that closing a project does not wait for an analysis that another makes.
pub(crate) fn lock_analysis(path: &Path) -> Result<Option<Lock>, String> {
    let place = path.real_path().unwrap_or_else(|_| path.to_path_buf());
    let digest = Sha256::digest(place.to_string_lossy().as_bytes());
    let name = format!("analysis-{}", digest.iter().take(16).map(|b| format!("{b:02x}")).collect::<String>());
    let Some(file) = lock_path(&name) else { return Ok(None) };
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(Some(Lock(file))),
            Err(std::fs::TryLockError::Error(_)) => return Ok(None),
            Err(std::fs::TryLockError::WouldBlock) if crate::shared::run::scope_is_over() => {
                return Err("the project was closed while another analysis of it ran".into());
            }
            Err(std::fs::TryLockError::WouldBlock) => std::thread::sleep(std::time::Duration::from_millis(50)),
        }
    }
}

/// Many files share one of a few lock files, so that none has to be removed. The two kinds do not
/// share one, since a write happens while the lock for a change is held.
fn lock_file(kind: &str, path: &Path) -> Option<Lock> {
    let place = path.parent().and_then(|p| p.real_path().ok()).zip(path.file_name()).map(|(p, n)| p.join(n));
    let stripe = Sha256::digest(place.as_deref().unwrap_or(path).to_string_lossy().as_bytes())[0] % 64;
    open_lock(&format!("{kind}-{stripe}"))
}

fn open_lock(name: &str) -> Option<Lock> {
    let file = lock_path(name)?;
    file.lock().ok()?;
    Some(Lock(file))
}

/// The lock file of that name, not locked yet.
fn lock_path(name: &str) -> Option<std::fs::File> {
    let open = |folder: PathBuf| {
        std::fs::create_dir_all(&folder).ok()?;
        std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(folder.join(name)).ok()
    };
    user_folder("locks").and_then(open).or_else(|| open(std::env::temp_dir().join("chennai-locks")))
}

/// The most that is read of a file in an analyzed project.
const MAX_FILE: u64 = 256 * 1024 * 1024;

/// The text of a file that the project could have put there. A link is not followed, and a pipe or a
/// device, which may never end, is not opened.
pub fn read_plain(path: &Path) -> std::io::Result<String> {
    let metadata = path.symlink_metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_FILE {
        return Err(std::io::Error::other("it is not a plain file, or too large"));
    }
    std::fs::read_to_string(path)
}

/// Whether `path` exists and [`read`] refuses it.
pub fn is_foreign(path: &Path) -> bool {
    path.exists() && read(path).is_none()
}

/// Accept `path` as it is now, on the word of the user.
pub fn accept(path: &Path) -> Result<(), String> {
    let content = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if key().is_none() {
        return Err("there is no key to seal it with: the home directory cannot be written".into());
    }
    write(path, &content)
}

/// Delete `path` and its seal.
pub fn remove(path: &Path) -> std::io::Result<()> {
    let _one_writer = lock_file("write", path);
    std::fs::remove_file(path)?;
    let _ = std::fs::remove_file(seal_path(path));
    Ok(())
}

fn seal_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".seal");
    path.with_file_name(name)
}

/// The seal covers the place as well, so that a sealed file cannot be moved to another project.
fn seal(path: &Path, content: &str) -> Option<String> {
    let place = path.parent()?.real_path().ok()?.join(path.file_name()?);
    let key = key()?;
    let mut inner = Sha256::new();
    inner.update(key);
    inner.update((place.as_os_str().len() as u64).to_le_bytes());
    inner.update(place.to_string_lossy().as_bytes());
    inner.update(content.as_bytes());
    let mut outer = Sha256::new();
    outer.update(key);
    outer.update(inner.finalize());
    Some(outer.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Refuse to write through a link below a state root, which a project can put into its `.chen`.
pub fn refuse_links(path: &Path) -> Result<(), String> {
    // The farther of `.chen` and the root that has a record, so that a record that a project put
    // below its `.chen` cannot keep a link above it from being seen.
    let chen = path.ancestors().position(|p| p.file_name().is_some_and(|n| n == ".chen"));
    let recorded = path.ancestors().position(|p| p.join(places::RECORD).symlink_metadata().is_ok());
    let depth = chen.max(recorded).unwrap_or(0);
    let seal = seal_path(path);
    for part in path.ancestors().take(depth + 1).chain([seal.as_path()]) {
        if part.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(format!("{} is a symbolic link; nothing was written", part.display()));
        }
    }
    Ok(())
}

/// The folder `name` beside the key, in which chennai keeps what belongs to the user and to no
/// project.
pub(crate) fn user_folder(name: &str) -> Option<PathBuf> {
    if cfg!(test) {
        return Some(std::env::temp_dir().join("chennai-tests").join(name));
    }
    Some(key_file()?.parent()?.join(name))
}

fn key() -> Option<&'static [u8; 32]> {
    static KEY: OnceLock<Option<[u8; 32]>> = OnceLock::new();
    KEY.get_or_init(|| if cfg!(test) { Some([7; 32]) } else { load_key(&key_file()?) }).as_ref()
}

/// The seed of the key that signs the facts this user shares. It is derived, so that the state key
/// stays in this file and a seal can never pass for a signature. `None` without a state key.
pub(crate) fn signing_seed() -> Option<[u8; 32]> {
    let mut hash = Sha256::new();
    hash.update(b"chennai-memory-signing-v1\0");
    hash.update(key()?);
    Some(hash.finalize().into())
}

fn key_file() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os(KEY_FILE_VAR).filter(|p| !p.is_empty()) {
        return Some(path.into());
    }
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
    let own = Path::new(&home).join(".config").join("chennai").join("state.key");
    if own.is_file() || places::can_make(&own) {
        return Some(own);
    }
    // A home folder that cannot be written has no key. It is kept where chennai may write, which is
    // never inside a project.
    Some(places::key_folder()?.join("state.key"))
}

/// Read the key, making it on first use. Of two processes that start together, one creates the
/// file and the other reads it.
fn load_key(path: &Path) -> Option<[u8; 32]> {
    if !path.exists() {
        std::fs::create_dir_all(path.parent()?).ok()?;
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).ok()?;
        let mut temp = crate::shared::run::file_in(path.parent()?).ok()?;
        temp.write_all(&key).ok()?;
        let _ = temp.persist_noclobber(path);
    }
    std::fs::read(path).ok()?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_was_sealed_here_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let (own, foreign) = (dir.path().join("own.json"), dir.path().join("foreign.json"));
        write(&own, "mine").unwrap();
        assert_eq!(read(&own).as_deref(), Some("mine"));

        std::fs::write(&foreign, "theirs").unwrap();
        assert!(is_foreign(&foreign));
        std::fs::copy(seal_path(&own), seal_path(&foreign)).unwrap();
        assert!(is_foreign(&foreign), "a seal copied from another file does not fit");

        std::fs::write(&own, "changed").unwrap();
        assert!(is_foreign(&own));
        accept(&own).unwrap();
        assert_eq!(read(&own).as_deref(), Some("changed"));
        remove(&own).unwrap();
        assert!(!is_foreign(&own) && !seal_path(&own).exists());
    }

    #[test]
    fn a_seal_does_not_fit_in_another_project() {
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        write(&a.path().join("f"), "x").unwrap();
        for name in ["f", "f.seal"] {
            std::fs::copy(a.path().join(name), b.path().join(name)).unwrap();
        }
        assert!(is_foreign(&b.path().join("f")));
    }

    #[test]
    fn the_key_is_made_once_and_kept_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("state.key");
        let key = load_key(&path).unwrap();
        assert_ne!(key, [0; 32]);
        assert_eq!(load_key(&path), Some(key));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_planted_file_is_neither_written_through_nor_waited_for() {
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name);
        std::fs::create_dir(at(".chen")).unwrap();
        std::fs::write(at("a.py"), "code").unwrap();
        std::fs::hard_link(at("a.py"), at(".chen/state.json")).unwrap();
        std::fs::hard_link(at("a.py"), at(".chen/state.json.seal")).unwrap();
        write(&at(".chen/state.json"), "{}").unwrap();
        assert_eq!(std::fs::read_to_string(at("a.py")).unwrap(), "code");
        std::os::unix::fs::symlink("/dev/zero", at(".chen/endless.json")).unwrap();
        assert_eq!(read(&at(".chen/endless.json")), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_below_chen_is_not_written_through() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let chen = dir.path().join("project").join(".chen");
        std::fs::create_dir_all(&chen).unwrap();
        std::os::unix::fs::symlink(&outside, chen.join("agent-state")).unwrap();
        assert!(write(&chen.join("agent-state").join("findings.json"), "x").is_err());
        assert!(std::fs::read_dir(&outside).unwrap().next().is_none());
    }

    #[test]
    fn the_wait_for_an_analysis_ends_with_the_scope_of_the_thread() {
        let dir = tempfile::tempdir().unwrap();
        let _held = lock_analysis(dir.path()).unwrap();
        let scope = crate::shared::run::Scope::default();
        let (theirs, path) = (scope.clone(), dir.path().to_path_buf());
        let waiting = std::thread::spawn(move || theirs.run(|| lock_analysis(&path).map(drop)));
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(!waiting.is_finished());
        scope.end();
        assert!(waiting.join().unwrap().is_err());
    }
}
