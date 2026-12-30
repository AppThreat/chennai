//! Which SBOMs and slices of a reports folder chennai had made itself.
//!
//! A project can come with an SBOM that leaves packages out. The digests of what cdxgen wrote for
//! chennai are therefore kept in a sealed file beside it, and a file without one there counts as
//! the project's.

use crate::agent::seal;
use crate::depscan::kept::digest;
use std::collections::BTreeMap;
use std::path::Path;
use std::time::SystemTime;

/// The sealed file with the names and digests, in the folder of the files.
pub const RECORD: &str = "sbom-made.json";

type Digests = BTreeMap<String, String>;

/// The SBOMs and slices that lie in `folder`, with when they were written.
fn files(folder: &Path) -> BTreeMap<String, Option<SystemTime>> {
    let entries = std::fs::read_dir(folder).into_iter().flatten().flatten();
    entries
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter_map(|e| Some((e.file_name().into_string().ok()?, e.metadata().ok()?.modified().ok())))
        .filter(|(name, _)| name.ends_with(".cdx.json") || name.ends_with(".slices.json"))
        .collect()
}

/// What was in a folder before cdxgen wrote into it.
pub struct Before(BTreeMap<String, Option<SystemTime>>);

impl Before {
    pub fn of(folder: &Path) -> Before {
        Before(files(folder))
    }

    /// Note what was written into `folder` since. A file that cdxgen left as it was stays the project's.
    pub fn note(self, folder: &Path) {
        let path = folder.join(RECORD);
        let _one = seal::lock(&path);
        let mut made = read(folder);
        for (name, time) in files(folder) {
            if self.0.get(&name).is_some_and(|before| *before == time) {
                continue;
            }
            if let Ok(content) = std::fs::read(folder.join(&name)) {
                made.insert(name, digest(&content));
            }
        }
        if let Ok(text) = serde_json::to_string_pretty(&made)
            && let Err(why) = seal::write(&path, &text)
        {
            crate::shared::remark(&format!("The SBOM will count as one of the project: {why}"));
        }
    }
}

/// The digests of what chennai had made in `folder`. None behind a link, which could lead to what was
/// made for another project.
pub fn read(folder: &Path) -> Digests {
    let path = folder.join(RECORD);
    if seal::refuse_links(&path).is_err() {
        return Digests::new();
    }
    seal::read(&path).and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_default()
}

/// Whether `content` is what chennai had made in the file of that name.
pub fn is_own(made: &Digests, name: &str, content: &[u8]) -> bool {
    made.get(name).is_some_and(|noted| *noted == digest(content))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_was_written_since_is_our_own() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path();
        std::fs::write(folder.join("theirs.slices.json"), "{}").unwrap();
        let before = Before::of(folder);
        std::fs::write(folder.join("sbom-js-build.cdx.json"), "ours").unwrap();
        before.note(folder);
        let made = read(folder);
        assert!(is_own(&made, "sbom-js-build.cdx.json", b"ours"));
        assert!(!is_own(&made, "sbom-js-build.cdx.json", b"changed"));
        assert!(!is_own(&made, "theirs.slices.json", b"{}"));

        // The project cannot say it itself.
        let text = format!(r#"{{"theirs.slices.json":"{}"}}"#, digest(b"{}"));
        std::fs::write(folder.join(RECORD), text).unwrap();
        assert!(read(folder).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn what_was_made_for_another_project_is_not_our_own_here() {
        let dir = tempfile::tempdir().unwrap();
        let theirs = dir.path().join("a/.chen/chennai-reports");
        std::fs::create_dir_all(&theirs).unwrap();
        let before = Before::of(&theirs);
        std::fs::write(theirs.join("sbom-build.cdx.json"), "x").unwrap();
        before.note(&theirs);
        assert_eq!(read(&theirs).len(), 1);
        std::fs::create_dir_all(dir.path().join("b/.chen")).unwrap();
        let link = dir.path().join("b/.chen/chennai-reports");
        std::os::unix::fs::symlink(&theirs, &link).unwrap();
        assert!(read(&link).is_empty());
    }
}
