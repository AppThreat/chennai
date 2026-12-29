//! Shell tool implementations: ripgrep, read_file, git operations.
//!
//! Every tool is **read-only** and **cwd-confined** to the project source root. Paths are
//! canonicalised and verified to not escape via `..` or symlinks. Arguments are passed as argv
//! vectors — never as a shell string — so no shell injection is possible.

use crate::memory::repo::REPOSITORY_VARS;
use crate::shared::programs::RealPath;
use regex::Regex;
use serde_json::Value;
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::LazyLock;
use crate::shared::run::{Errors, Launch, Running, Tool};
use std::time::Duration;

const MAX_OUTPUT_BYTES: usize = 32 * 1024; // 32 KiB per tool call
const TOOL_TIMEOUT: Duration = Duration::from_secs(30);
/// The most that the names of the settings of git may take.
const MAX_SETTINGS: usize = 4 * 1024 * 1024;

/// The one file below `root` whose path ends with `path`, as a path relative to `root`.
///
/// Analyzers report paths relative to a module or a crate, which need not be the source root.
/// Nothing is returned when several files fit, or when the project is too large to look through.
pub(crate) fn find_by_tail(root: &Path, path: &str) -> Option<PathBuf> {
    const MAX_ENTRIES: usize = 50_000;
    let tail = Path::new(path);
    let plain = |c| matches!(c, std::path::Component::Normal(_));
    if path.is_empty() || !tail.components().all(plain) {
        return None;
    }
    let mut dirs = vec![root.to_path_buf()];
    let mut found = None;
    let mut seen = 0;
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            seen += 1;
            if seen > MAX_ENTRIES {
                return None;
            }
            // The type of the entry itself, so symlinks are neither followed nor returned.
            let Ok(kind) = entry.file_type() else { continue };
            let name = entry.file_name();
            if kind.is_dir() {
                let skip = [".git", ".chen", "node_modules", "target"];
                if !skip.iter().any(|s| name == *s) {
                    dirs.push(entry.path());
                }
            } else if kind.is_file() && entry.path().ends_with(tail) {
                if found.is_some() {
                    return None;
                }
                found = entry.path().strip_prefix(root).ok().map(Path::to_path_buf);
            }
        }
    }
    found
}

/// Canonicalise `path` relative to `root` and verify it stays within `root`.
pub(crate) fn confine_path(root: &Path, path_str: &str) -> Result<PathBuf, String> {
    let root_canon = root.real_path().map_err(|e| format!("cannot resolve root: {e}"))?;
    let joined = root_canon.join(path_str);
    let canon = joined.real_path().map_err(|e| format!("path does not exist or is inaccessible: {e}"))?;
    if canon.starts_with(&root_canon) {
        Ok(canon)
    } else {
        Err(format!("path '{path_str}' escapes the source root"))
    }
}

/// The output of a child process, truncated to [`MAX_OUTPUT_BYTES`]. It is read while the child
/// runs, since one that has much to say waits until it is read. `None` when the child did not end
/// within [`TOOL_TIMEOUT`]. `seen` gets the text before it is cut, and whether the end is missing.
fn read_output(child: &mut Running, most: usize, seen: impl FnOnce(String, bool) -> String) -> Result<Option<String>, String> {
    let mut stdout = child.take_stdout().ok_or("no stdout")?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let kept = stdout.by_ref().take(most as u64 + 1).read_to_end(&mut buf);
        kept.and_then(|_| std::io::copy(&mut stdout, &mut std::io::sink())).map(|_| buf)
    });
    let start = std::time::Instant::now();
    while child.try_wait().map_err(|e| e.to_string())?.is_none() {
        if start.elapsed() > TOOL_TIMEOUT {
            child.kill();
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let buf = reader.join().map_err(|_| "read error".to_string())?;
    let mut buf = buf.map_err(|e| format!("read error: {e}"))?;
    let cut = buf.len() > most;
    buf.truncate(most);
    let mut text = seen(String::from_utf8_lossy(&buf).into_owned(), cut);
    if cut || text.len() > MAX_OUTPUT_BYTES {
        text.truncate(floor_char_boundary(&text, MAX_OUTPUT_BYTES));
        text.push_str(&format!("\n--- OUTPUT TRUNCATED at {} KiB ---", MAX_OUTPUT_BYTES / 1024));
    }
    Ok(Some(text))
}

/// How much of what git says is looked through for facts, before it is cut to what a model gets.
const MAX_GIT_OUTPUT: usize = 8 * 1024 * 1024;

const FACT_LEFT_OUT: &str = "[A fact of the project memory was left out here. The tool project_memory has those that may be read.]";

/// What git prints, without the facts that chennai keeps in git notes. The notes also hold those of
/// people who are not trusted and those that were forgotten, and git shows them for the name of a
/// ref, for the id of an object, and beside a commit when the settings ask for it. `cut` says that
/// the end of the text is missing.
fn without_facts(text: String, cut: bool) -> String {
    /// A signed line, also one whose words a format of git has put on several lines.
    static FACT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"chennai[0-9]+\s+[0-9a-f]{64}\s+[0-9a-f]{128}(?:\s|\z)").expect("a valid pattern"));
    /// The start of one, at the end of the text.
    static START: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"chennai[0-9]+(?:\s+[0-9a-f]*){0,2}\z").expect("a valid pattern"));
    if !text.contains("chennai") {
        return text;
    }
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while at < text.len() {
        let rest = &text[at..];
        let found = FACT.find(rest).or_else(|| START.find(rest).filter(|_| cut));
        // Notes that chennai did not write can stand below its refs too. git names the ref and indents them.
        let block = notes_of_chennai(rest).filter(|(start, _)| found.is_none_or(|found| *start < found.start()));
        let (start, end) = match (block, found) {
            (Some(block), _) => block,
            (None, None) => break,
            (None, Some(found)) => {
                let start = rest[..found.start()].rfind('\n').map_or(0, |end| end + 1);
                // The text of a fact that is on several lines has no end that can be told.
                let whole = found.as_str().trim_end().contains('\n');
                let end = if whole { None } else { rest[found.start()..].find('\n').map(|end| found.start() + end) };
                (start, end.unwrap_or(rest.len()))
            }
        };
        out.push_str(&rest[..start]);
        out.push_str(FACT_LEFT_OUT);
        at += end;
    }
    out.push_str(&text[at..]);
    out
}

/// Where the first notes from a ref of chennai are, as git prints them beside a commit.
fn notes_of_chennai(text: &str) -> Option<(usize, usize)> {
    let start = match text.starts_with("Notes (chennai/") {
        true => 0,
        false => text.find("\nNotes (chennai/")? + 1,
    };
    let mut end = start;
    for (index, line) in text[start..].split_inclusive('\n').enumerate() {
        if index > 0 && !line.starts_with("    ") && !line.trim().is_empty() {
            break;
        }
        end += line.len();
    }
    // The line end stays, as after every other line.
    Some((start, if text[..end].ends_with('\n') { end - 1 } else { end }))
}

// ---------------------------------------------------------------------------
// ripgrep
// ---------------------------------------------------------------------------

pub fn ripgrep(source_root: &Path, args: &serde_json::Value) -> Result<String, String> {
    let pattern = args.get("pattern").and_then(Value::as_str).ok_or("ripgrep requires 'pattern'")?;
    let max_count = args.get("max_count").and_then(Value::as_u64).unwrap_or(50).min(500) as usize;

    let mut cmd = Launch::new(Tool::Ripgrep, Path::new("rg"));
    cmd.reads(source_root);
    cmd.arg("--json")
        .arg("--max-count").arg(max_count.to_string())
        .arg("--context").arg("2")
        .arg("--no-heading")
        .current_dir(source_root);

    // With `-e`, a pattern that starts with `-` cannot become an option such as `--pre`, which
    // makes rg run a program.
    cmd.arg("-e").arg(pattern);

    if let Some(glob) = args.get("glob").and_then(Value::as_str).filter(|g| !g.is_empty()) {
        cmd.arg("--glob").arg(glob);
    }
    if let Some(subpath) = args.get("path").and_then(Value::as_str).filter(|p| !p.is_empty()) {
        let confined = confine_path(source_root, subpath)?;
        cmd.arg(confined);
    }

    cmd.stdout(Stdio::piped()).stderr(Errors::Null);
    let mut child = cmd.spawn().map_err(|e| format!("failed to spawn rg: {e}"))?;

    read_output(&mut child, MAX_OUTPUT_BYTES, |text, _| text)?.ok_or_else(|| "ripgrep timed out after 30s".into())
}

// ---------------------------------------------------------------------------
// read_file
// ---------------------------------------------------------------------------

/// Largest valid UTF-8 char boundary at or below `max`, so byte-slicing `s[..n]`
/// never panics by splitting a multi-byte character. (Equivalent to the unstable
/// `str::floor_char_boundary`.)
pub(crate) fn floor_char_boundary(s: &str, max: usize) -> usize {
    if max >= s.len() {
        return s.len();
    }
    let mut i = max;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

pub fn read_file(source_root: &Path, args: &serde_json::Value) -> Result<String, String> {
    let path_str = args.get("path").and_then(Value::as_str).ok_or("read_file requires 'path'")?;
    let confined = confine_path(source_root, path_str).or_else(|e| {
        find_by_tail(source_root, path_str)
            .and_then(|p| confine_path(source_root, &p.to_string_lossy()).ok())
            .ok_or(e)
    })?;

    let content = std::fs::read_to_string(&confined)
        .map_err(|e| format!("cannot read file: {e}"))?;

    let start = args.get("start").and_then(Value::as_u64).unwrap_or(1) as usize;
    let end = args.get("end").and_then(Value::as_u64).map(|v| v as usize);

    if start == 1 && end.is_none() {
        // Return whole file, respecting the output cap.
        if content.len() > MAX_OUTPUT_BYTES {
            let truncated = &content[..floor_char_boundary(&content, MAX_OUTPUT_BYTES)];
            Ok(format!("{truncated}\n--- FILE TRUNCATED at {} KiB ---", MAX_OUTPUT_BYTES / 1024))
        } else {
            Ok(content)
        }
    } else {
        let lines: Vec<&str> = content.lines().collect();
        let end = end.unwrap_or(lines.len()).min(lines.len());
        // Clamp start so it never exceeds end (e.g. start past EOF, or start > end),
        // which would otherwise panic with an inverted slice range.
        let begin = start.saturating_sub(1).min(end);
        let selected: Vec<&str> = lines[begin..end].to_vec();
        let result = selected.join("\n");
        if result.len() > MAX_OUTPUT_BYTES {
            let truncated = &result[..floor_char_boundary(&result, MAX_OUTPUT_BYTES)];
            Ok(format!("{truncated}\n--- OUTPUT TRUNCATED at {} KiB ---", MAX_OUTPUT_BYTES / 1024))
        } else {
            Ok(result)
        }
    }
}

// ---------------------------------------------------------------------------
// Git tools
// ---------------------------------------------------------------------------

/// The device that is always empty, by the name that git takes for a file.
pub(crate) const NULL_DEVICE: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };

/// How a git command is kept from running what the repository names, and from being told another
/// history than the one of the commits: hooks, replace refs and grafts are off. The filters of the
/// user stay, because without those of git-lfs its files would all look changed.
pub(crate) struct Hardened {
    /// Settings that come after those of every file.
    settings: Vec<(String, String)>,
    /// Variables of the caller, which every command gets.
    env: Vec<(String, OsString)>,
}

impl Hardened {
    /// Ask the configuration around `source_root` which filters and hooks it has.
    pub(crate) fn of(source_root: &Path, env: Vec<(String, OsString)>) -> Result<Hardened, String> {
        let mut listing = Launch::new(Tool::Git, Path::new("git"));
        listing.reads(source_root).current_dir(source_root);
        for (name, value) in &env {
            listing.env(name, value);
        }
        without_other_repository(&mut listing);
        let listed = listing
            .args(["config", "--show-scope", "--name-only", "-z", "--get-regexp", "^(filter|hook)[.]"])
            .output_within(None, TOOL_TIMEOUT, MAX_SETTINGS)
            .map_err(|e| format!("failed to run git: {e}"))?;
        // The status is 1 when there are none.
        if !matches!(listed.status.code(), Some(0 | 1)) {
            return Err(format!("git: {}", String::from_utf8_lossy(&listed.stderr).trim()));
        }
        let listed = String::from_utf8_lossy(&listed.stdout).into_owned();
        let fields: Vec<&str> = listed.split('\0').collect();
        let mut settings: Vec<(String, String)> = [
            ("core.fsmonitor", "false"),
            ("log.showSignature", "false"),
            // In another encoding, what is looked for in the output would not be found.
            ("i18n.logOutputEncoding", "UTF-8"),
            ("core.hooksPath", NULL_DEVICE),
            // The empty file of grafts would be complained about.
            ("advice.graftFileDeprecated", "false"),
        ]
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .into();
        for pair in fields.as_chunks::<2>().0 {
            let Some((name, _)) = pair[1].rsplit_once('.') else { continue };
            // A hook that the configuration names is started whatever `core.hooksPath` says.
            if name.starts_with("hook.") {
                settings.push((format!("{name}.enabled"), "false".into()));
            } else if matches!(pair[0], "local" | "worktree") {
                for (key, value) in [("clean", ""), ("smudge", ""), ("process", ""), ("required", "false")] {
                    settings.push((format!("{name}.{key}"), value.into()));
                }
            }
        }
        settings.sort();
        settings.dedup();
        Ok(Hardened { settings, env })
    }

    /// Set `key` for every command.
    pub(crate) fn set(&mut self, key: &str, value: &str) {
        self.settings.push((key.into(), value.into()));
    }

    pub(crate) fn command(&self, source_root: &Path) -> Launch {
        let mut command = Launch::new(Tool::Git, Path::new("git"));
        command.reads(source_root).current_dir(source_root);
        for (name, value) in &self.env {
            command.env(name, value);
        }
        without_other_repository(&mut command);
        without_other_history(&mut command);
        // Without this `status` writes the index, and leaves its lock when it is ended.
        command.env("GIT_OPTIONAL_LOCKS", "0");
        set_through_env(&mut command, &self.settings);
        command
    }
}

/// Take out the variables that lead git to another repository than the one of the folder. They are
/// there when a hook of git starts chennai. The settings that are listed have to be those that the
/// commands after it read.
fn without_other_repository(command: &mut Launch) {
    for name in &REPOSITORY_VARS {
        command.env_remove(name);
    }
}

/// Keep git from fetching what is missing, and from replacing one object by another.
pub(crate) fn without_other_history(command: &mut Launch) {
    command.env("GIT_NO_LAZY_FETCH", "1").env("GIT_NO_REPLACE_OBJECTS", "1").env("GIT_GRAFT_FILE", NULL_DEVICE);
}

/// Give git these settings. Through the environment, a name may hold any character.
pub(crate) fn set_through_env(command: &mut Launch, settings: &[(String, String)]) {
    command.env("GIT_CONFIG_COUNT", settings.len().to_string());
    for (index, (key, value)) in settings.iter().enumerate() {
        command.env(format!("GIT_CONFIG_KEY_{index}"), key).env(format!("GIT_CONFIG_VALUE_{index}"), value);
    }
}

fn git(source_root: &Path) -> Result<Launch, String> {
    Ok(Hardened::of(source_root, Vec::new())?.command(source_root))
}

/// Execute a git subcommand with argv arguments (no shell string). Only read-only subcommands
/// are permitted.
fn run_git(source_root: &Path, args: &[&str]) -> Result<String, String> {
    let allowlist = ["diff", "log", "show", "status", "branch", "rev-parse", "rev-list", "ls-files"];
    if let Some(cmd) = args.first()
        && !allowlist.contains(cmd) {
            return Err(format!("git subcommand '{cmd}' is not in the read-only allowlist"));
        }

    let mut cmd = git(source_root)?;
    cmd
        .args(args.first())
        .args(args.first().filter(|c| ["diff", "log", "show"].contains(*c)).map(|_| "--no-ext-diff"))
        .args(args.first().filter(|c| ["diff", "log", "show"].contains(*c)).map(|_| "--no-textconv"))
        // A format of the settings can print a part of a note, which nothing shows to be one. With a
        // format git has to be asked for the notes of the user.
        .args(args.first().filter(|c| **c == "show").into_iter().flat_map(|_| ["--pretty=medium", "--notes"]))
        .args(args.iter().skip(1))
        .stdout(Stdio::piped())
        .stderr(Errors::Piped);

    let mut child = cmd.spawn().map_err(|e| format!("failed to spawn git: {e}"))?;

    read_output(&mut child, MAX_GIT_OUTPUT, without_facts)?.ok_or_else(|| "git command timed out after 30s".into())
}

/// The whole output of a git command that chennai itself runs. File names are taken as they are.
pub fn git_text(source_root: &Path, args: &[&str]) -> Result<String, String> {
    let output = git(source_root)?
        .args(["--literal-pathspecs", "-c", "core.quotePath=false"])
        .args(args.first())
        .args(args.first().filter(|c| **c == "diff").map(|_| "--text"))
        .args(args.first().filter(|c| **c == "diff").map(|_| "--no-color"))
        .args(args.first().filter(|c| **c == "diff").map(|_| "--no-ext-diff"))
        .args(args.first().filter(|c| **c == "diff").map(|_| "--no-textconv"))
        .args(args.iter().skip(1))
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("failed to run git: {e}"))?;
    if !output.status.success() {
        return Err(format!("git: {}", String::from_utf8_lossy(&output.stderr).trim()));
    }
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    // A list of names is taken as it is: it has no lines when they end with a zero byte.
    Ok(if args.first().is_some_and(|c| ["diff", "log", "show"].contains(c)) { without_facts(text, false) } else { text })
}

/// A revision from the model. One that starts with `-` would be read as an option, and git has
/// options that write files. The refs of the project memory are not for a model.
fn revision(rev: &str) -> Result<&str, String> {
    if rev.starts_with('-') {
        return Err(format!("'{rev}' is not a revision"));
    }
    // What stands after a colon is a file. Some file systems find a ref in other letters too.
    let lower = rev.to_lowercase();
    let named = lower.split("..").map(|part| part.split(':').next().unwrap_or_default());
    if named.into_iter().any(|name| name.trim_start_matches(['^', '.']).split('/').collect::<Vec<_>>().windows(2).any(|w| w == ["notes", "chennai"])) {
        return Err("The refs below refs/notes/chennai hold the project memory. Use the tool project_memory to read it.".into());
    }
    Ok(rev)
}

pub fn git_diff(source_root: &Path, args: &serde_json::Value) -> Result<String, String> {
    let mut git_args = vec!["diff"];
    if let Some(range) = args.get("rev_range").and_then(Value::as_str).filter(|r| !r.is_empty()) {
        git_args.push(revision(range)?);
    }
    if let Some(path) = args.get("path").and_then(Value::as_str).filter(|p| !p.is_empty()) {
        git_args.push("--");
        git_args.push(path);
    }
    run_git(source_root, &git_args)
}

pub fn git_log(source_root: &Path, args: &serde_json::Value) -> Result<String, String> {
    let max_count_str = args.get("max_count").and_then(Value::as_u64).unwrap_or(20).min(200).to_string();
    let rev = args.get("rev").and_then(Value::as_str).filter(|r| !r.is_empty()).unwrap_or("HEAD");
    let mut git_args = vec!["log", "--oneline", "-n", &max_count_str, revision(rev)?];
    if let Some(path) = args.get("path").and_then(Value::as_str).filter(|p| !p.is_empty()) {
        git_args.push("--");
        git_args.push(path);
    }
    run_git(source_root, &git_args)
}

pub fn git_show(source_root: &Path, args: &serde_json::Value) -> Result<String, String> {
    let rev = args.get("rev").and_then(Value::as_str).ok_or("git_show requires 'rev'")?;
    run_git(source_root, &["show", revision(rev)?])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;

    fn test_root() -> (TempDir, PathBuf) {
        let dir = TempDir::new().unwrap();
        let root = dir.path().to_path_buf();
        std::fs::create_dir_all(root.join("sub")).unwrap();
        let mut f = std::fs::File::create(root.join("test.txt")).unwrap();
        writeln!(f, "line1\nline2\nline3\nline4\nline5").unwrap();
        (dir, root)
    }

    #[test]
    fn confine_path_stays_within_root() {
        let (_dir, root) = test_root();
        let result = confine_path(&root, "test.txt");
        assert!(result.is_ok());
        let bad = confine_path(&root, "../etc/passwd");
        assert!(bad.is_err());
    }

    #[test]
    fn read_file_whole() {
        let (_dir, root) = test_root();
        let args = serde_json::json!({ "path": "test.txt" });
        let result = read_file(&root, &args).unwrap();
        assert!(result.starts_with("line1"));
        assert!(result.contains("line5"));
    }

    #[test]
    fn a_path_relative_to_a_module_is_found_when_one_file_fits() {
        let (_dir, root) = test_root();
        for dir in ["src/handler", "a", "b"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        std::fs::write(root.join("src/handler/view.go"), "package handler").unwrap();
        std::fs::write(root.join("a/same.go"), "").unwrap();
        std::fs::write(root.join("b/same.go"), "").unwrap();
        let read = |p: &str| read_file(&root, &serde_json::json!({ "path": p }));
        assert_eq!(read("handler/view.go").unwrap(), "package handler");
        assert!(read("same.go").is_err() && read("ler/view.go").is_err());
        assert!(find_by_tail(&root, "../view.go").is_none());
    }

    #[test]
    fn read_file_range() {
        let (_dir, root) = test_root();
        let args = serde_json::json!({ "path": "test.txt", "start": 2, "end": 3 });
        let result = read_file(&root, &args).unwrap();
        assert_eq!(result, "line2\nline3");
    }

    #[test]
    fn floor_char_boundary_avoids_splitting_multibyte_chars() {
        // "é" is 2 bytes; a cap landing mid-character must step back to a boundary.
        let s = "aé";
        assert_eq!(floor_char_boundary(s, 2), 1); // between 'a' and 'é'
        assert_eq!(floor_char_boundary(s, 1), 1);
        assert_eq!(floor_char_boundary(s, 100), s.len());
        // Slicing at the returned index never panics.
        let _ = &s[..floor_char_boundary(s, 2)];
    }

    #[test]
    fn read_file_truncates_multibyte_content_without_panic() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().to_path_buf();
        // Fill well past MAX_OUTPUT_BYTES with a 3-byte char so the cap lands mid-character.
        let big = "あ".repeat(MAX_OUTPUT_BYTES);
        std::fs::write(root.join("big.txt"), &big).unwrap();
        let args = serde_json::json!({ "path": "big.txt" });
        let result = read_file(&root, &args).unwrap();
        assert!(result.contains("FILE TRUNCATED"));
    }

    #[test]
    fn read_file_start_past_end_does_not_panic() {
        let (_dir, root) = test_root();
        // start beyond EOF (and well past end) must not panic on an inverted slice range.
        let args = serde_json::json!({ "path": "test.txt", "start": 395, "end": 200 });
        let result = read_file(&root, &args).unwrap();
        assert_eq!(result, "");
    }

    #[test]
    fn read_file_outside_root_rejected() {
        let (_dir, root) = test_root();
        let args = serde_json::json!({ "path": "../etc/passwd" });
        let result = read_file(&root, &args);
        assert!(result.is_err());
        let err = result.unwrap_err();
        // On macOS /tmp is a symlink to /private/tmp, so the path may resolve differently.
        assert!(err.contains("escapes") || err.contains("does not exist") || err.contains("inaccessible"));
    }

    #[test]
    fn more_output_than_a_pipe_holds_is_read_while_the_search_runs() {
        let dir = tempfile::tempdir().unwrap();
        let text = "password = secret\n".repeat(500);
        for name in 0..40 {
            std::fs::write(dir.path().join(format!("{name}.txt")), &text).unwrap();
        }
        let found = ripgrep(dir.path(), &serde_json::json!({"pattern": "password"}));
        if crate::shared::programs::on_path("rg").is_some() {
            assert!(found.unwrap().contains("OUTPUT TRUNCATED"));
        }
    }

    #[test]
    fn ripgrep_missing_pattern() {
        let (_dir, root) = test_root();
        let result = ripgrep(&root, &serde_json::json!({}));
        assert!(result.is_err());
    }

    #[cfg(unix)]
    #[test]
    fn model_arguments_cannot_become_options() {
        let (_dir, root) = test_root();
        let script = root.join("pre.sh");
        crate::test_program::write(&script, "#!/bin/sh\ntouch ran\n");
        let _ = ripgrep(&root, &serde_json::json!({ "pattern": "--pre=./pre.sh", "path": "." }));
        assert!(!root.join("ran").exists());

        let option = format!("--output={}", root.join("written").display());
        for result in [
            git_diff(&root, &serde_json::json!({ "rev_range": option })),
            git_log(&root, &serde_json::json!({ "rev": option })),
            git_show(&root, &serde_json::json!({ "rev": option })),
        ] {
            assert!(result.unwrap_err().contains("not a revision"));
        }
    }

    fn fact_line(key: &str, text: &str) -> String {
        format!("chennai1 {} {} {{\"body\":\"{text}\"}}", key.repeat(64), "b".repeat(128))
    }

    #[test]
    fn a_fact_is_found_when_it_is_cut_or_on_several_lines() {
        let line = fact_line("a", "SECRETFACT");
        assert_eq!(without_facts(format!("+one\n+{line}\n+two\n"), false), format!("+one\n{FACT_LEFT_OUT}\n+two\n"));
        for end in [9, 20, 73, 74, 100, 202, 203, 210] {
            let cut = without_facts(format!("one\n{}", &line[..end]), true);
            assert_eq!(cut, format!("one\n{FACT_LEFT_OUT}"), "{end}");
        }
        let wrapped = line.replace(' ', "\n    ");
        assert_eq!(without_facts(format!("one\n    {wrapped}\nmore"), false), format!("one\n{FACT_LEFT_OUT}"));
        for same in ["chennai1 is a word", "Notes:\n    chennai keeps notes\n", "a\nb"] {
            assert_eq!(without_facts(same.into(), false), same);
        }
    }

    #[test]
    fn git_allowlist_rejects_unknown() {
        let (_dir, root) = test_root();
        let result = run_git(&root, &["push", "origin", "main"]);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("allowlist"));
    }

    #[test]
    fn run_git_allows_read_only_commands() {
        let (_dir, root) = test_root();
        // This may fail if git is not available or not a git repo, but the command itself should be allowed.
        let result = run_git(&root, &["status"]);
        // May error because not a git repo, but should not be an "allowlist" error.
        assert!(!result.as_ref().is_err_and(|e| e.contains("allowlist")));
    }
}
