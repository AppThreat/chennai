//! The fingerprint that names a finding across runs, and the reading of source lines behind it.

use crate::shared::programs::RealPath;
use super::cwe::cwe_family;
use super::finding::{Finding, Location};
use super::shell::confine_path;
use sha2::{Digest, Sha256};
use std::path::Path;

/// Source files larger than this are not read for a fingerprint.
const MAX_SOURCE_BYTES: u64 = 16 * 1024 * 1024;

/// `v1:` and 32 hex digits over the CWE family, the sink file, and the code at the source and at
/// the sink. The title and line numbers take no part, and neither does the enclosing method: only
/// a proven finding knows it, and a finding keeps its name whether or not a run proves it.
///
/// A proven finding is read at the ends of its witness, so a claim that is a line or two off
/// names the same finding. Without any code for the sink, the proof's reference stands in for
/// it, which keeps apart evidence records about one binary.
pub fn fingerprint(finding: &Finding, root: Option<&str>) -> String {
    let witness = finding.proof.witness.as_ref();
    let source_step = witness.and_then(|w| w.steps.first());
    let sink_step = witness.and_then(|w| w.steps.last());

    let end = |location: &Location, step: Option<&super::proof::FlowStep>| {
        let (file, line) = match step {
            Some(s) => (s.file.as_str(), s.line),
            None => (location.file.as_str(), location.line),
        };
        let code = line
            .and_then(|line| source_line(root?, file, line))
            .or_else(|| step.map(|s| s.code.clone()))
            .unwrap_or_default();
        (relative_file(root, file), collapse_whitespace(&code))
    };
    let (_, source_code) = end(&finding.source, source_step);
    let (sink_file, mut sink_code) = end(&finding.sink, sink_step);
    if sink_code.is_empty() {
        sink_code = finding.proof.reference.clone();
    }

    let family = finding.cwe.as_deref().map(cwe_family).unwrap_or_default();
    let parts = [family.as_str(), &sink_file, &source_code, &sink_code];
    let digest = Sha256::digest(parts.join("\0").as_bytes());
    let hex: String = digest.iter().take(16).map(|b| format!("{b:02x}")).collect();
    format!("v1:{hex}")
}

/// `file` with `/` separators, relative to the source root when it names a file inside it.
pub fn relative_file(root: Option<&str>, file: &str) -> String {
    let inside = root.and_then(|root| {
        let canonical_root = Path::new(root).real_path().ok()?;
        let path = confine_path(Path::new(root), file).ok()?;
        let relative = path.strip_prefix(canonical_root).ok()?;
        Some(relative.to_string_lossy().into_owned())
    });
    let file = inside.unwrap_or_else(|| file.to_string()).replace('\\', "/");
    file.strip_prefix("./").unwrap_or(&file).to_string()
}

/// Line `line` (from 1) of a file inside the source root. A path that leaves the root, through
/// `..` or a symlink, is not read.
fn source_line(root: &str, file: &str, line: u32) -> Option<String> {
    let path = confine_path(Path::new(root), file).ok()?;
    let metadata = path.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > MAX_SOURCE_BYTES {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    let text = bytes.split(|b| *b == b'\n').nth(line.checked_sub(1)? as usize)?;
    Some(String::from_utf8_lossy(text).into_owned())
}

pub(crate) fn collapse_whitespace(code: &str) -> String {
    code.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_lines_are_only_read_inside_the_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("a.py"), "one\ntwo\n").unwrap();
        std::fs::write(dir.path().join("secret"), "key\n").unwrap();
        let root = root.to_str().unwrap();

        assert_eq!(source_line(root, "a.py", 2).as_deref(), Some("two"));
        assert_eq!(source_line(root, "a.py", 0), None);
        assert_eq!(source_line(root, "../secret", 1), None);
        assert_eq!(source_line(root, dir.path().join("secret").to_str().unwrap(), 1), None);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.path().join("secret"), Path::new(root).join("link")).unwrap();
            assert_eq!(source_line(root, "link", 1), None);
        }
    }

    #[test]
    fn files_are_named_relative_to_the_root() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/a.py"), "").unwrap();
        let root = dir.path().to_str().unwrap();

        let absolute = dir.path().join("src/a.py");
        assert_eq!(relative_file(Some(root), absolute.to_str().unwrap()), "src/a.py");
        assert_eq!(relative_file(Some(root), "./src/a.py"), "src/a.py");
        assert_eq!(relative_file(Some(root), "elsewhere\\b.cs"), "elsewhere/b.cs");
    }
}
