//! The fixes that earlier runs of `chennai patch` wrote for a finding, as they are read for a
//! preview. Nothing here changes the project.
//!
//! The reports of a project are inside it, where the project can put files of its own. What a run
//! found out about a patch counts only when `patches.json` has the seal of this user and the patch
//! is the one that it describes.

pub mod command;
pub(crate) mod form;
mod page;
#[cfg(test)]
mod tests;

pub use page::Page;

use crate::agent::markdown::visible;
use crate::agent::seal;
use crate::diff;
use crate::findings::read_code;
use crate::highlight::{self, Kind};
use crate::views::one_line;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// The most proposals that a page lists, and the most of one patch file that is read.
const MOST: usize = 20;
const MAX_PATCH: u64 = 4 << 20;
const MAX_WHY: usize = 12;

pub type File = diff::File<Kind>;

/// What the run that wrote a patch concluded about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Verified,
    Reviewed,
    Rejected,
    NotReviewed,
}

impl Verdict {
    fn of(word: &str) -> Option<Verdict> {
        match word {
            "verified" => Some(Verdict::Verified),
            "reviewed" => Some(Verdict::Reviewed),
            "rejected" => Some(Verdict::Rejected),
            "not_reviewed" => Some(Verdict::NotReviewed),
            _ => None,
        }
    }

    pub fn words(self) -> &'static str {
        match self {
            Verdict::Verified => "verified",
            Verdict::Reviewed => "reviewed",
            Verdict::Rejected => "rejected",
            Verdict::NotReviewed => "not reviewed",
        }
    }

    /// What the state means.
    pub fn means(self) -> &'static str {
        match self {
            Verdict::Verified => "The analyzer no longer finds the path, and a second agent found nothing against it.",
            Verdict::Reviewed => "A second agent found nothing against it. The analyzer cannot confirm it.",
            Verdict::Rejected => "Do not apply it as it is.",
            Verdict::NotReviewed => "The checks of code found nothing against it, and no second agent gave an answer.",
        }
    }
}

/// One patch.
#[derive(Debug, Clone)]
pub struct Proposal {
    pub number: usize,
    /// Whether a run of this user wrote it as it is.
    pub trusted: bool,
    /// None when the file that says it cannot be trusted.
    pub verdict: Option<Verdict>,
    pub title: String,
    pub explanation: String,
    /// Why it has its state, one sentence each. Nothing when it is not trusted.
    pub why: Vec<String>,
    /// The patch file.
    pub path: PathBuf,
    pub files: Vec<File>,
    /// What a person has to know before applying it.
    pub warnings: Vec<String>,
    /// The command that applies it, or why there is none.
    pub command: Result<String, String>,
}

#[derive(Debug, Clone, Default)]
pub struct Loaded {
    /// The newest run first.
    pub proposals: Vec<Proposal>,
    /// What is said when there is no patch, such as why an agent proposed none.
    pub notes: Vec<String>,
}

/// Whether `path` is a folder itself and no link to one.
fn real_dir(path: &Path) -> bool {
    path.symlink_metadata().is_ok_and(|m| m.is_dir())
}

/// The folders with patches of the finding `id` below the reports of a project: its own, and
/// those of the runs of workflows, the newest first.
fn folders(reports: &Path, id: &str) -> Vec<PathBuf> {
    let id: String = id.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').collect();
    if id.is_empty() {
        return Vec::new();
    }
    let below = |folder: &Path| {
        let patches = folder.join("patches");
        let own = patches.join(&id);
        (real_dir(&patches) && real_dir(&own)).then_some(own)
    };
    let runs = reports.join(crate::hub::workflow::RUNS);
    let mut names: Vec<PathBuf> = match real_dir(&runs) {
        true => std::fs::read_dir(&runs).into_iter().flatten().flatten().map(|e| e.path()).collect(),
        false => Vec::new(),
    };
    // The name of a run folder begins with its time.
    names.sort_by(|a, b| b.cmp(a));
    let found = names.iter().filter(|run| real_dir(run)).filter_map(|run| below(run));
    let mut found: Vec<PathBuf> = below(reports).into_iter().chain(found).collect();
    // What was written last comes first.
    let written = |folder: &PathBuf| folder.join("patches.json").symlink_metadata().and_then(|m| m.modified()).ok();
    found.sort_by_key(|folder| std::cmp::Reverse(written(folder)));
    found
}

/// The patches of the finding `id` below `reports`, for the project in `root`.
pub fn load(reports: &Path, root: Option<&Path>, id: &str) -> Loaded {
    read_folders(&folders(reports, id), root)
}

/// The patches of the run in the folder `run`.
pub fn load_run(run: &Path, root: Option<&Path>) -> Loaded {
    let patches = run.join("patches");
    let found: Vec<PathBuf> = match real_dir(&patches) {
        true => std::fs::read_dir(&patches).into_iter().flatten().flatten().map(|e| e.path()).collect(),
        false => Vec::new(),
    };
    read_folders(&found.into_iter().filter(|f| real_dir(f)).collect::<Vec<_>>(), root)
}

/// The patches of one folder, as a run writes it.
#[cfg(test)]
pub(crate) fn load_folder(folder: &Path, root: &Path) -> Loaded {
    read_folders(&[folder.to_path_buf()], Some(root))
}

fn read_folders(folders: &[PathBuf], root: Option<&Path>) -> Loaded {
    let mut out = Loaded::default();
    for folder in folders {
        read_folder(folder, root, &mut out);
    }
    // What the project may have brought comes after what a run of this user wrote.
    out.proposals.sort_by_key(|p| !p.trusted);
    out.proposals.truncate(MOST);
    out
}

fn text(value: &Value, key: &str) -> String {
    one_line(&visible(value.get(key).and_then(Value::as_str).unwrap_or_default())).to_string()
}

fn texts(value: Option<&Value>) -> impl Iterator<Item = String> {
    let all = value.and_then(Value::as_array).into_iter().flatten();
    all.filter_map(Value::as_str).take(MAX_WHY).map(|s| one_line(&visible(s)).to_string())
}

pub(crate) fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

fn read_folder(folder: &Path, root: Option<&Path>, out: &mut Loaded) {
    let list = folder.join("patches.json");
    let (json, sealed) = match seal::read(&list) {
        Some(json) => (json, true),
        None => match plain(&list) {
            Ok(bytes) => (String::from_utf8_lossy(&bytes).into_owned(), false),
            Err(_) => return,
        },
    };
    let Ok(outcome) = serde_json::from_str::<Value>(&json) else {
        out.notes.push("A patches.json could not be read.".into());
        return;
    };
    let patches = outcome.get("patches").and_then(Value::as_array);
    if patches.is_none_or(Vec::is_empty) {
        let note = text(&outcome, "note");
        if !note.is_empty() {
            out.notes.push(format!("A run proposed no patch: {note}"));
        }
        return;
    }
    // A project can bring any number of them.
    if !sealed && out.proposals.iter().filter(|p| !p.trusted).count() >= MOST {
        return;
    }
    for patch in patches.into_iter().flatten().take(MOST) {
        if let Some(proposal) = proposal(folder, patch, sealed, root) {
            out.proposals.push(proposal);
        }
    }
}

/// The bytes of a plain file that is not too large.
fn plain(path: &Path) -> Result<Vec<u8>, String> {
    let metadata = path.symlink_metadata().map_err(|e| e.to_string())?;
    if !metadata.is_file() || metadata.len() > MAX_PATCH {
        return Err("it is not a plain file, or too large".into());
    }
    std::fs::read(path).map_err(|e| e.to_string())
}

fn proposal(folder: &Path, patch: &Value, sealed: bool, root: Option<&Path>) -> Option<Proposal> {
    let name = patch.get("file").and_then(Value::as_str)?;
    // A name, so that nothing outside of the folder is read.
    if Path::new(name).file_name().is_none_or(|n| n != name) || !name.ends_with(".patch") {
        return None;
    }
    let path = folder.join(name);
    let mut warnings = Vec::new();
    let bytes = match plain(&path) {
        Ok(bytes) => bytes,
        Err(why) => {
            warnings.push(format!("The patch file could not be read: {why}."));
            Vec::new()
        }
    };
    let expected = patch.get("digest").and_then(Value::as_str);
    let trusted = sealed && expected.is_some_and(|d| d == digest(&bytes));
    if !trusted {
        warnings.push(match sealed {
            true => "The patch file was changed after chennai wrote it, so its checks do not count.".into(),
            false => "This chennai did not write this patch for you, or it was written before patches were \
                      sealed. It may have come with the project, so read all of it."
                .into(),
        });
    }
    let utf8 = String::from_utf8(bytes);
    let not_text = utf8.is_err();
    let content = utf8.unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
    if diff::holds_hidden(&content) {
        warnings.push("The patch holds characters that are not seen as what they are; they are written out here.".into());
    }
    let files = diff::parse(&content, |name, code| {
        let marks = highlight::highlight(name, &code);
        marks.into_iter().map(|line| line.into_iter().map(|m| (m.start..m.end, m.kind)).collect()).collect()
    });
    if files.iter().any(|f| f.cut) {
        warnings.push("Some of the patch is too long to be drawn. Open the file to see all of it.".into());
    }
    if let Some(root) = root {
        warnings.extend(changes(root, patch, &content));
    }
    let form = form::only_lines(&content);
    if let Err(what) = &form
        && !content.is_empty()
    {
        warnings.push(format!("The patch does more than what is shown here: {what}. Read the patch file."));
    }
    let command = match (root, not_text || content.is_empty()) {
        _ if form.is_err() && !not_text && !content.is_empty() => {
            Err("No command is written for a patch that does more than change lines.".into())
        }
        (None, _) => Err("The folder with the source code is not known.".into()),
        (_, true) => Err("The patch cannot be read as text.".into()),
        (Some(root), false) => command::apply(root, &path),
    };
    let verdict = Verdict::of(patch.get("state").and_then(Value::as_str).unwrap_or_default()).filter(|_| trusted);
    let patch_says = trusted.then_some(patch);
    let mut why: Vec<String> = texts(patch_says.and_then(|p| p.get("reasons"))).collect();
    if let Some(review) = patch_says.and_then(|p| p.get("review")).filter(|r| r.get("accepted") == Some(&Value::Bool(true))) {
        why.push(format!("The reviewer: {}", text(review, "reason")));
    }
    why.extend(texts(patch_says.and_then(|p| p.pointer("/checks/notes"))).map(|note| format!("Checked: {note}")));
    Some(Proposal {
        number: patch.get("number").and_then(Value::as_u64).unwrap_or(0).min(999) as usize,
        trusted,
        verdict,
        title: text(patch, "title"),
        explanation: text(patch, "explanation"),
        why,
        path,
        files,
        warnings,
        command,
    })
}

/// What has happened to the files of the project since the patch was made, or does not fit.
fn changes(root: &Path, patch: &Value, content: &str) -> Vec<String> {
    let before = patch.get("before").and_then(Value::as_object);
    let mut out = Vec::new();
    for (name, hunks) in hunks_of(content) {
        let shown = one_line(&visible(&name)).to_string();
        let known = before.and_then(|b| b.get(&name)).and_then(Value::as_str);
        if hunks.iter().all(|h| h.old.is_empty()) {
            if root.join(&name).symlink_metadata().is_ok() {
                out.push(format!("{shown} exists now; the patch creates it."));
            }
            continue;
        }
        // The same reader that shows code: nothing outside of the project is read.
        let lines = match read_code(root, &name) {
            Ok(lines) => lines,
            Err(why) => {
                out.push(format!("{shown}: {why}"));
                continue;
            }
        };
        let changed = known.is_some_and(|d| {
            crate::agent::shell::confine_path(root, &name)
                .ok()
                .and_then(|path| plain(&path).ok())
                .is_some_and(|bytes| digest(&bytes) != d)
        });
        let has = |block: &[String]| !block.is_empty() && lines.windows(block.len()).any(|w| w == block);
        let fits = |h: &Hunk| {
            let at = h.at.saturating_sub(1);
            lines.get(at..at + h.old.len()).is_some_and(|w| w == h.old.as_slice())
        };
        if hunks.iter().all(fits) {
            if changed {
                out.push(format!("{shown} has changed since the patch was made. The lines that it changes have not."));
            }
        } else if hunks.iter().all(|h| has(&h.old)) {
            out.push(format!(
                "{shown} has changed since the patch was made: the lines that it changes have moved."
            ));
        } else if hunks.iter().all(|h| has(&h.new)) {
            out.push(format!("{shown} already has the lines that the patch adds. It may have been applied."));
        } else {
            out.push(format!("{shown} has changed since the patch was made, and git apply will refuse it."));
        }
    }
    out
}

struct Hunk {
    /// The first line in the old file.
    at: usize,
    old: Vec<String>,
    new: Vec<String>,
}

/// The pieces of each file of a unified diff, with their lines as [`read_code`] gives them.
fn hunks_of(content: &str) -> Vec<(String, Vec<Hunk>)> {
    let mut out: Vec<(String, Vec<Hunk>)> = Vec::new();
    let mut lines = content.lines().peekable();
    let mut old_name = String::new();
    while let Some(line) = lines.next() {
        let name = |rest: &str| {
            let rest = rest.split('\t').next().unwrap_or_default().trim();
            rest.strip_prefix("a/").or_else(|| rest.strip_prefix("b/")).unwrap_or(rest).to_string()
        };
        if let Some(rest) = line.strip_prefix("--- ") {
            old_name = name(rest);
        } else if let Some(rest) = line.strip_prefix("+++ ") {
            let new = name(rest);
            let file = if old_name == "/dev/null" { new } else { std::mem::take(&mut old_name) };
            out.push((file, Vec::new()));
        } else if let Some(counts) = line.strip_prefix("@@ -") {
            let mut parts = counts.split(' ');
            let range = |part: Option<&str>| {
                let part = part.unwrap_or_default().trim_start_matches('+');
                let (at, count) = part.split_once(',').unwrap_or((part, "1"));
                (at.parse::<usize>().unwrap_or(0), count.parse::<usize>().unwrap_or(0))
            };
            let ((at, mut old_left), (_, mut new_left)) = (range(parts.next()), range(parts.next()));
            let mut hunk = Hunk { at, old: Vec::new(), new: Vec::new() };
            while (old_left > 0 || new_left > 0)
                && let Some(line) = lines.next()
            {
                let code = line.get(1..).unwrap_or_default().trim_end_matches('\r').replace('\t', "    ");
                let code = one_line(&code).to_string();
                match line.chars().next() {
                    Some('-') => {
                        hunk.old.push(code);
                        old_left = old_left.saturating_sub(1);
                    }
                    Some('+') => {
                        hunk.new.push(code);
                        new_left = new_left.saturating_sub(1);
                    }
                    Some('\\') => {}
                    _ => {
                        hunk.old.push(code.clone());
                        hunk.new.push(code);
                        (old_left, new_left) = (old_left.saturating_sub(1), new_left.saturating_sub(1));
                    }
                }
            }
            if let Some((_, hunks)) = out.last_mut() {
                hunks.push(hunk);
            }
        }
    }
    out
}
