//! Copies of a project to try a patch on, and the patch as a diff.
//!
//! Everything happens in copies below a temporary directory, so the user's checkout, its index and
//! its list of worktrees stay as they are.

use crate::shared::programs::RealPath;
use crate::agent::change::is_output;
use crate::agent::shell::git_text;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Component, Path};
use std::process::Stdio;
use crate::shared::run::{Launch, Tool};

const MAX_COPIED_FILES: usize = 100_000;
const MAX_COPIED_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_CHANGED_FILES: usize = 10;
const MAX_CHANGED_LINES: usize = 300;
/// Directories that are not source code. They are left out when no git index says what is.
const NOT_SOURCE: [&str; 6] = [".git", ".chen", "node_modules", "target", ".venv", "__pycache__"];

/// Copy the files of a project: what git tracks or would track, else every file. Symlinks are left
/// out, so nothing in a copy leads out of it. Returns the relative names.
pub fn copy_project(from: &Path, to: &Path) -> Result<Vec<String>, String> {
    copy_files(from, to, project_files(from)?)
}

/// The relative names of the files of a project: what git tracks or would track, else every file.
pub fn project_files(from: &Path) -> Result<Vec<String>, String> {
    let listed = git_text(from, &["ls-files", "-z", "--cached", "--others", "--exclude-standard"]).ok();
    match listed.filter(|l| !l.is_empty()) {
        Some(list) => Ok(list.split('\0').filter(|f| !f.is_empty()).map(String::from).collect()),
        None => walk(from, &NOT_SOURCE),
    }
}

/// Copy a copy. What is source was settled when the first one was made, so nothing is left out.
pub fn copy_again(from: &Path, to: &Path) -> Result<Vec<String>, String> {
    copy_files(from, to, walk(from, &[])?)
}

fn copy_files(from: &Path, to: &Path, files: Vec<String>) -> Result<Vec<String>, String> {
    std::fs::create_dir_all(to).map_err(|e| format!("{}: {e}", to.display()))?;
    let mut copied = Vec::new();
    let mut bytes = 0;
    for file in files {
        if is_output(&file) || !is_plain(&file) || copied.last() == Some(&file) {
            continue;
        }
        let source = from.join(&file);
        let regular = source.symlink_metadata().is_ok_and(|m| m.is_file());
        // A file below a linked directory is not in the project either.
        let inside = source.real_path().is_ok_and(|p| p == from.join(&file));
        if !regular || !inside {
            continue;
        }
        let target = to.join(&file);
        std::fs::create_dir_all(target.parent().unwrap_or(to)).map_err(|e| format!("{file}: {e}"))?;
        bytes += std::fs::copy(&source, &target).map_err(|e| format!("{file}: {e}"))?;
        copied.push(file);
        if copied.len() > MAX_COPIED_FILES || bytes > MAX_COPIED_BYTES {
            return Err("the project is too large to copy for a patch".into());
        }
    }
    Ok(copied)
}

/// The files below `root`, named the way git does, with `/` on every system.
fn walk(root: &Path, without: &[&str]) -> Result<Vec<String>, String> {
    let mut files = Vec::new();
    let mut directories = vec![root.to_path_buf()];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(&directory).map_err(|e| e.to_string())?.flatten() {
            let Ok(kind) = entry.file_type() else { continue };
            if kind.is_dir() && !without.iter().any(|n| entry.file_name() == *n) {
                directories.push(entry.path());
            } else if kind.is_file()
                && let Ok(path) = entry.path().strip_prefix(root)
                && let Some(parts) = path.iter().map(|part| part.to_str()).collect::<Option<Vec<_>>>()
            {
                files.push(parts.join("/"));
            }
            if files.len() > MAX_COPIED_FILES {
                return Err("the project is too large to copy for a patch".into());
            }
        }
    }
    files.sort();
    Ok(files)
}

/// A relative path without `..`, and without characters that a diff header would have to quote.
fn is_plain(file: &str) -> bool {
    !file.is_empty()
        && !file.chars().any(|c| c.is_control() || c == '"' || c == '\\')
        && Path::new(file).components().all(|c| matches!(c, Component::Normal(_)))
}

/// Files that steer tools or people and that a fix of source code has no reason to touch.
fn is_off_limits(file: &str) -> bool {
    let first = file.split('/').next().unwrap_or(file);
    let name = file.rsplit('/').next().unwrap_or(file).to_lowercase();
    (first.starts_with('.') && file.contains('/'))
        || name.starts_with(".git")
        || matches!(name.as_str(), "claude.md" | "agents.md" | "gemini.md" | "codeowners")
}

/// Replace text in the files of the copy `root`. Returns the names of the changed files.
pub fn apply_edits(root: &Path, edits: &Value) -> Result<Vec<String>, String> {
    let edits = edits.as_array().filter(|e| !e.is_empty()).ok_or("edits has to be a list with at least one edit")?;
    let mut contents: BTreeMap<String, String> = BTreeMap::new();
    for edit in edits {
        let text = |key: &str| edit.get(key).and_then(Value::as_str);
        let file = text("file").unwrap_or_default().trim_start_matches("./").to_string();
        let (old, new) = (text("old").unwrap_or_default(), text("new").ok_or("an edit needs `new`")?);
        if !is_plain(&file) {
            return Err(format!("`{file}` is not a path relative to the source root"));
        }
        if is_off_limits(&file) {
            return Err(format!("{file} is not a file that a fix may change"));
        }
        let path = root.join(&file);
        let current = match contents.get(&file) {
            Some(text) => Some(text.clone()),
            None if path.exists() => {
                Some(std::fs::read_to_string(&path).map_err(|e| format!("{file}: {e}"))?)
            }
            None => None,
        };
        let changed = match (current, old) {
            (None, "") => new.to_string(),
            (None, _) => return Err(format!("{file} does not exist; leave `old` empty to create it")),
            (Some(_), "") => return Err(format!("{file} exists, so `old` has to be the text to replace")),
            (Some(text), old) => match text.matches(old).count() {
                1 => text.replacen(old, new, 1),
                0 => return Err(format!("`old` is not in {file}; copy it exactly, without line numbers")),
                n => return Err(format!("`old` is in {file} {n} times; add lines around it to make it unique")),
            },
        };
        contents.insert(file, changed);
    }
    if contents.len() > MAX_CHANGED_FILES {
        return Err(format!("a patch may change at most {MAX_CHANGED_FILES} files"));
    }
    for (file, text) in &contents {
        let path = root.join(file);
        std::fs::create_dir_all(path.parent().unwrap_or(root)).map_err(|e| format!("{file}: {e}"))?;
        std::fs::write(&path, text).map_err(|e| format!("{file}: {e}"))?;
    }
    Ok(contents.into_keys().collect())
}

/// How the lines of one file moved.
#[derive(Debug, Clone, Default)]
pub struct Moved(Vec<[u32; 4]>);

impl Moved {
    /// The lines that stand where `line` stood: itself, moved, or what replaced it. Empty when it
    /// was removed.
    pub fn now(&self, line: u32) -> std::ops::Range<u32> {
        let mut offset = 0i64;
        for [old, old_count, new, new_count] in &self.0 {
            if *old_count > 0 && (*old..old + old_count).contains(&line) {
                return *new..new + new_count;
            }
            // A hunk without old lines stands after line `old`.
            let after = if *old_count == 0 { line > *old } else { line >= old + old_count };
            if after {
                offset += i64::from(*new_count) - i64::from(*old_count);
            }
        }
        let line = u32::try_from(i64::from(line) + offset).unwrap_or(line);
        line..line + 1
    }

    /// Whether the patch wrote this line, or removed something next to it.
    pub fn wrote(&self, line: u32) -> bool {
        self.0.iter().any(|[_, _, new, count]| {
            if *count == 0 { (*new..=new + 1).contains(&line) } else { (*new..new + count).contains(&line) }
        })
    }
}

/// The difference between two copies.
#[derive(Debug, Clone, Default)]
pub struct Diff {
    /// The patch, for `git apply` or `patch -p1` at the source root.
    pub text: String,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub moved: BTreeMap<String, Moved>,
}

impl Diff {
    /// `before` and `after` are directories next to each other below `work`.
    pub fn between(work: &Path, before: &str, after: &str, files: &[String]) -> Result<Diff, String> {
        let mut diff = Diff::default();
        for file in files {
            let old = if work.join(before).join(file).exists() { format!("{before}/{file}") } else { "/dev/null".into() };
            let new = format!("{after}/{file}");
            let text = no_index(work, &old, &new, "3")?;
            let (header, hunks) = text.split_at(text.find("\n@@ ").unwrap_or(text.len()));
            let names = [(format!("a/{before}/"), "a/"), (format!("b/{after}/"), "b/"), (format!("a/{after}/"), "a/")];
            let header = names.iter().fold(header.to_string(), |h, (long, short)| {
                h.replace(&format!("{long}{file}"), &format!("{short}{file}"))
            });
            diff.text.push_str(&header);
            diff.text.push_str(hunks);
            let mut moved = Moved::default();
            let mut body = false;
            for line in no_index(work, &old, &new, "0")?.lines() {
                if let Some(hunk) = line.strip_prefix("@@ ") {
                    body = true;
                    moved.0.extend(numbers(hunk));
                } else if body && let Some(text) = line.strip_prefix('+') {
                    diff.added.push(text.to_string());
                } else if body && let Some(text) = line.strip_prefix('-') {
                    diff.removed.push(text.to_string());
                }
            }
            diff.moved.insert(file.clone(), moved);
        }
        if diff.added.is_empty() && diff.removed.is_empty() {
            return Err("the edits change nothing".into());
        }
        if diff.added.len() + diff.removed.len() > MAX_CHANGED_LINES {
            return Err(format!("a patch may change at most {MAX_CHANGED_LINES} lines"));
        }
        Ok(diff)
    }

    /// The lines of `file` that stand where `line` stood.
    pub fn now(&self, file: &str, line: u32) -> std::ops::Range<u32> {
        self.moved.get(file).map_or(line..line + 1, |m| m.now(line))
    }
}

fn no_index(work: &Path, old: &str, new: &str, context: &str) -> Result<String, String> {
    let output = Launch::new(Tool::Git, Path::new("git"))
        .reads(work)
        .current_dir(work)
        .args(["-c", "core.quotePath=false", "-c", "core.autocrlf=false", "diff", "--no-index", "--no-color"])
        .args(["--no-ext-diff", "--no-textconv", "--text", "--src-prefix=a/", "--dst-prefix=b/"])
        .args([&format!("--unified={context}"), "--", old, new])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("failed to run git: {e}"))?;
    // The status is 1 when the files differ.
    match output.status.code() {
        Some(0 | 1) => Ok(String::from_utf8_lossy(&output.stdout).into_owned()),
        _ => Err(format!("git: {}", String::from_utf8_lossy(&output.stderr).trim())),
    }
}

/// The numbers of a hunk header, such as `-3,2 +3,4 @@ def f():`.
fn numbers(hunk: &str) -> Option<[u32; 4]> {
    let mut parts = hunk.split(' ');
    let mut pair = |sign: char| {
        let part = parts.next()?.strip_prefix(sign)?;
        let (start, count) = part.split_once(',').unwrap_or((part, "1"));
        Some((start.parse().ok()?, count.parse().ok()?))
    };
    let ((old, old_count), (new, new_count)) = (pair('-')?, pair('+')?);
    Some([old, old_count, new, new_count])
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn work(files: &[(&str, &str)]) -> tempfile::TempDir {
        let work = tempfile::tempdir().unwrap();
        for side in ["base", "new"] {
            for (file, text) in files {
                let path = work.path().join(side).join(file);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, text).unwrap();
            }
        }
        work
    }

    #[test]
    fn a_patch_applies_with_git_and_keeps_track_of_lines() {
        let work = work(&[("src/a.py", "one\ntwo\nthree\nfour\n-- a/base/x\n")]);
        let edits = json!([
            {"file": "src/a.py", "old": "one\n", "new": "zero\none\n"},
            {"file": "src/a.py", "old": "three\n", "new": "3\n3b\n"},
            {"file": "src/a.py", "old": "-- a/base/x\n", "new": "-- a/base/y\n"},
            {"file": "src/new.py", "new": "x = 1\n"},
        ]);
        let files = apply_edits(&work.path().join("new"), &edits).unwrap();
        assert_eq!(files, ["src/a.py", "src/new.py"]);
        let diff = Diff::between(work.path(), "base", "new", &files).unwrap();
        assert_eq!(crate::fix::form::only_lines(&diff.text), Ok(()));
        assert_eq!(diff.now("src/a.py", 2), 3..4);
        assert_eq!(diff.now("src/a.py", 3), 4..6);
        assert_eq!(diff.now("src/a.py", 4), 6..7);
        assert_eq!(diff.now("other.py", 4), 4..5);
        assert!(diff.moved["src/a.py"].wrote(1) && !diff.moved["src/a.py"].wrote(3));

        std::fs::write(work.path().join("p.patch"), &diff.text).unwrap();
        let applied = std::process::Command::new("git")
            .current_dir(work.path().join("base"))
            .args(["-c", "core.autocrlf=false", "apply", "../p.patch"])
            .output()
            .unwrap();
        assert!(applied.status.success(), "{}\n{}", diff.text, String::from_utf8_lossy(&applied.stderr));
        let read = |side: &str, file: &str| std::fs::read(work.path().join(side).join(file)).unwrap();
        for file in &files {
            assert_eq!(read("base", file), read("new", file));
        }
    }

    #[test]
    fn removed_lines_have_no_place() {
        let work = work(&[("a.py", "one\ntwo\nthree\n")]);
        let files = apply_edits(&work.path().join("new"), &json!([{"file": "a.py", "old": "two\n", "new": ""}])).unwrap();
        let diff = Diff::between(work.path(), "base", "new", &files).unwrap();
        assert!(diff.now("a.py", 2).is_empty());
        assert_eq!(diff.now("a.py", 3), 2..3);
    }

    #[test]
    fn edits_stay_inside_the_project_and_are_exact() {
        let work = work(&[("a.py", "x\nx\n")]);
        let root = work.path().join("new");
        for (edit, why) in [
            (json!({"file": "../a.py", "new": ""}), "not a path"),
            (json!({"file": "/etc/x", "new": ""}), "not a path"),
            (json!({"file": ".github/workflows/ci.yml", "new": "x"}), "may change"),
            (json!({"file": "docs/AGENTS.md", "new": "x"}), "may change"),
            (json!({"file": "a.py", "old": "x", "new": "y"}), "2 times"),
            (json!({"file": "a.py", "old": "z", "new": "y"}), "not in"),
            (json!({"file": "a.py", "new": "y"}), "exists"),
            (json!({"file": "b.py", "old": "x", "new": "y"}), "does not exist"),
        ] {
            let error = apply_edits(&root, &json!([edit])).unwrap_err();
            assert!(error.contains(why), "{edit}: {error}");
        }
        assert_eq!(std::fs::read_to_string(root.join("a.py")).unwrap(), "x\nx\n");
    }

    #[cfg(unix)]
    #[test]
    fn a_copy_has_no_links_and_no_output_of_chennai() {
        let project = tempfile::tempdir().unwrap();
        let root = project.path().real_path().unwrap();
        std::fs::write(root.join("a.py"), "x").unwrap();
        std::fs::write(root.join("app.atom"), "x").unwrap();
        std::fs::create_dir(root.join(".chen")).unwrap();
        std::fs::write(root.join(".chen/x"), "x").unwrap();
        std::os::unix::fs::symlink("/etc/hosts", root.join("link")).unwrap();
        let to = tempfile::tempdir().unwrap();
        assert_eq!(copy_project(&root, to.path()).unwrap(), ["a.py"]);
        assert!(!to.path().join("link").exists());
    }

    #[test]
    fn a_second_copy_holds_what_the_first_one_does() {
        let first = tempfile::tempdir().unwrap();
        let root = first.path().real_path().unwrap();
        std::fs::create_dir_all(root.join("src/target")).unwrap();
        std::fs::write(root.join("src/target/h.py"), "x").unwrap();
        std::fs::write(root.join("a.py"), "x").unwrap();
        let to = tempfile::tempdir().unwrap();
        assert_eq!(copy_again(&root, to.path()).unwrap(), ["a.py", "src/target/h.py"]);
    }
}
