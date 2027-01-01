//! The source files of a project: whether an analysis is still about them, and which of them it
//! leaves out.

use super::is_test;
use crate::agent::scope::{copied_folder, is_dependency};
use crate::agent::markdown::{clip, visible};
use crate::agent::seal;
use crate::agent::shell::confine_path;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

/// Larger projects are analyzed every time, and their files are not compared.
const MAX_ENTRIES: usize = 200_000;
/// Larger files are not searched as text.
const MAX_BYTES: u64 = 1024 * 1024;
/// Directories with installed packages or data of tools.
const SKIPPED: &[&str] = &["node_modules", "site-packages", "venv"];
/// What the last scan analyzed, in the reports directory.
const STAMP: &str = "scan-stamp";
/// The most files that a sentence names.
const MAX_NAMED: usize = 5;

/// The name of a language, what `-l` of atom or the table of the analyzers calls it, and its file endings.
const LANGUAGES: &[(&str, &str, &[&str])] = &[
    ("C and C++", "cpp", &["c", "cc", "cpp", "cxx"]),
    ("C# and Visual Basic", "dotnet", &["cs", "vb"]),
    ("Go", "go", &["go"]),
    ("Java", "java", &["java"]),
    ("JavaScript and TypeScript", "js", &["js", "jsx", "mjs", "cjs", "ts", "tsx", "vue"]),
    ("Kotlin", "kotlin", &["kt", "kts"]),
    ("PHP", "php", &["php"]),
    ("Python", "py", &["py"]),
    ("Ruby", "rb", &["rb"]),
    ("Rust", "rust", &["rs"]),
    ("Scala", "scala", &["scala"]),
];

fn language(file: &str) -> Option<&'static str> {
    let extension = Path::new(file).extension()?.to_str()?;
    LANGUAGES.iter().find(|(_, _, extensions)| extensions.contains(&extension)).map(|(name, ..)| *name)
}

/// Whether `file` is in the language with this name. A header belongs to C.
pub(super) fn is_in(file: &str, name: &str) -> bool {
    let header = [".h", ".hh", ".hpp"].iter().any(|e| file.ends_with(e));
    language(file) == Some(name) || (header && name == "C and C++") || (file.ends_with(".mts") || file.ends_with(".cts")) && name.starts_with("JavaScript")
}

/// Each file of a project with its size and time.
pub(super) type Files = BTreeMap<String, (u64, u128)>;

/// The files below `root` with their size and time, without those of tools. None when there are too many.
pub(super) fn files(root: &Path, reports_dir: &Path) -> Option<Files> {
    let mut found = BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    let mut seen = 0;
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            seen += 1;
            if seen > MAX_ENTRIES {
                return None;
            }
            let (path, name) = (entry.path(), entry.file_name().to_string_lossy().into_owned());
            if name.starts_with('.') || SKIPPED.contains(&name.as_str()) || path == reports_dir {
                continue;
            }
            // `file_type` does not follow links, so a link to a parent cannot loop.
            let Ok(kind) = entry.file_type() else { continue };
            if kind.is_dir() {
                pending.push(path);
            } else if let Ok(relative) = path.strip_prefix(root) {
                // Named as in the reports, also on Windows.
                found.insert(relative.to_string_lossy().replace('\\', "/"), state(&path));
            }
        }
    }
    Some(found)
}

/// Whether a source file is one to analyze: no test, no installed package and nothing generated.
pub(super) fn is_own(root: Option<&str>, file: &str) -> bool {
    let generated = file.contains(".min.") || file.ends_with(".d.ts") || file.contains(".config.");
    !generated && !is_test(file) && !is_dependency(root, file)
}

/// The number of own source files in each language. None when there are too many files.
fn counted(root: &Path, reports_dir: &Path) -> Option<BTreeMap<&'static str, usize>> {
    let files = files(root, reports_dir)?;
    let root = root.to_str();
    let mut counts = BTreeMap::new();
    // A script for Gradle is no Kotlin program.
    for name in files.keys().filter(|f| !f.ends_with(".kts") && is_own(root, f)).filter_map(|f| language(f)) {
        *counts.entry(name).or_default() += 1;
    }
    Some(counts)
}

/// [`counted`], and nothing for a project that is too large.
pub fn counts(root: &Path, reports_dir: &Path) -> BTreeMap<&'static str, usize> {
    counted(root, reports_dir).unwrap_or_default()
}

/// The languages of a project with the name that the analyzers use, by falling number of files.
pub fn languages(root: &Path, reports_dir: &Path) -> Vec<(&'static str, &'static str)> {
    // Too many files to look at all of them, so the build files have to name the language.
    let Some(counts) = counted(root, reports_dir) else {
        let id = crate::bom::detect_language(root);
        let id = id.as_deref().or(crate::bom::atom_gen::detect_language(root));
        let id = id.map(|id| if id == "ts" { "js" } else { id });
        return LANGUAGES.iter().filter(|l| Some(l.1) == id).map(|l| (l.0, l.1)).collect();
    };
    let mut found: Vec<_> = LANGUAGES.iter().filter(|l| counts.contains_key(l.0)).map(|l| (l.0, l.1)).collect();
    found.sort_by_key(|(name, _)| std::cmp::Reverse(counts[name]));
    found
}

/// The files that belong to the project itself, without those of tests and dependencies. None when there
/// are too many files to look at.
pub fn own_files(root: &Path, reports_dir: &Path) -> Option<Vec<String>> {
    let files = files(root, reports_dir)?;
    let root = root.to_str();
    Some(files.into_keys().filter(|f| is_own(root, f)).collect())
}

/// Why the text of a file was not read.
#[derive(Debug, PartialEq, Eq)]
pub enum Unread {
    /// It is too large.
    Large,
    /// It is no file, or a link that leaves the project or leads nowhere.
    Elsewhere,
    /// It cannot be opened.
    Closed,
}

/// The text of a file below `root`.
pub fn text(root: &Path, file: &str) -> Result<String, Unread> {
    let path = confine_path(root, file).map_err(|_| Unread::Elsewhere)?;
    let metadata = path.metadata().map_err(|_| Unread::Elsewhere)?;
    if !metadata.is_file() {
        return Err(Unread::Elsewhere);
    }
    if metadata.len() > MAX_BYTES {
        return Err(Unread::Large);
    }
    std::fs::read(path).map(|b| String::from_utf8_lossy(&b).into_owned()).map_err(|_| Unread::Closed)
}

/// Whether an analyzer reads files with this ending.
pub fn is_source(file: &str) -> bool {
    language(file).is_some()
}

/// The files called `name`, without those of tests and dependencies. None when there are too many files.
pub fn named(root: &Path, reports_dir: &Path, name: &str) -> Option<Vec<String>> {
    let mut files = own_files(root, reports_dir)?;
    files.retain(|f| f.rsplit('/').next() == Some(name));
    Some(files)
}

/// The folders in which `is_copy` says yes for source files that no package manager installed.
pub fn copies(root: &Path, reports_dir: &Path, is_copy: impl Fn(&str) -> bool) -> Vec<(String, usize)> {
    let mut found: BTreeMap<String, usize> = BTreeMap::new();
    for file in files(root, reports_dir).unwrap_or_default().into_keys() {
        if language(&file).is_some() && !is_test(&file) && is_copy(&file)
            && let Some(folder) = copied_folder(&file)
        {
            *found.entry(folder.to_string()).or_default() += 1;
        }
    }
    found.into_iter().collect()
}

/// Whether a file below `root` was saved, added or removed after `since`, without what [`files`]
/// leaves out. `None` when there are more than `most` entries to look at. A file that was removed
/// from `root` itself is not seen, since the folder of a project changes for other reasons too.
pub fn saved_after(root: &Path, reports_dir: &Path, since: std::time::SystemTime, most: usize) -> Option<bool> {
    let newer = |metadata: std::io::Result<std::fs::Metadata>| {
        metadata.and_then(|m| m.modified()).is_ok_and(|time| time > since)
    };
    let mut pending = vec![root.to_path_buf()];
    let mut seen = 0;
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            seen += 1;
            if seen > most {
                return None;
            }
            let (path, name) = (entry.path(), entry.file_name().to_string_lossy().into_owned());
            if name.starts_with('.') || SKIPPED.contains(&name.as_str()) || path == reports_dir {
                continue;
            }
            let Ok(kind) = entry.file_type() else { continue };
            // A link says nothing about the code that it leads to.
            if kind.is_symlink() {
                continue;
            }
            // The time of a folder says that something was added to it or taken from it.
            if newer(entry.metadata()) {
                return Some(true);
            }
            if kind.is_dir() {
                pending.push(path);
            }
        }
    }
    Some(false)
}

/// The size and time of a file. A link is not followed: a project can hold one that leads to a
/// device or to a file that others write, and the files of the project are compared by themselves.
fn state(path: &Path) -> (u64, u128) {
    let Ok(metadata) = path.symlink_metadata() else { return (0, 0) };
    let time = metadata.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok());
    (metadata.len(), time.map_or(0, |t| t.as_nanos()))
}

/// What an analysis was made from.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Made {
    /// The folder of the project.
    pub folder: String,
    /// The folder below it that was analyzed, with `/`. Empty for the project itself.
    pub directory: String,
    /// The part and the program that analyzed it, or nothing where the program is not installed.
    pub analyzer: String,
    /// [`code`] and the title of the part.
    pub code: String,
}

#[derive(Serialize, Deserialize)]
struct Stamp {
    #[serde(flatten)]
    made: Made,
    /// The analysis files as they were written.
    results: String,
}

/// How an analysis compares with the code.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Current,
    /// This chennai did not make it for this user, or an earlier one did.
    Unknown,
    /// It was made for the project in another folder.
    Moved,
    Code,
    Analyzer,
    Results,
}

fn digest(results: &[PathBuf]) -> String {
    let results: Vec<_> = results.iter().map(|p| (p.file_name(), state(p))).collect();
    format!("{:x?}", Sha256::digest(format!("{results:?}")).as_slice())
}

/// The state of the code, before it is analyzed.
pub fn code(root: &Path, reports_dir: &Path) -> Option<String> {
    let files = files(root, reports_dir)?;
    Some(format!("{:x?}", Sha256::digest(format!("{} {files:?}", env!("CARGO_PKG_VERSION"))).as_slice()))
}

/// The state of one file that is analyzed by itself.
pub fn code_of(file: &Path) -> String {
    format!("{:x?}", Sha256::digest(format!("{} {:?}", env!("CARGO_PKG_VERSION"), state(file))).as_slice())
}

/// The file of `reports_dir` that says what its analysis was made from.
pub(crate) fn stamp_path(reports_dir: &Path) -> PathBuf {
    reports_dir.join(STAMP)
}

/// What the last analysis in `reports_dir` was made from. The stamp has a seal, so an analysis
/// that came with the project does not count.
pub fn stamped(reports_dir: &Path) -> Option<Made> {
    let text = seal::read(&reports_dir.join(STAMP))?;
    serde_json::from_str::<Stamp>(&text).ok().map(|s| s.made)
}

/// Whether `results` are what an analysis of `made` wrote into `reports_dir`.
pub fn compare(made: &Made, reports_dir: &Path, results: &[PathBuf]) -> Verdict {
    let path = reports_dir.join(STAMP);
    let parse = |text: String| serde_json::from_str::<Stamp>(&text).ok();
    let Some(stamp) = seal::read(&path).and_then(parse) else {
        // A seal does not fit in another place, so a moved project is told by what the stamp says.
        let moved = seal::read_plain(&path).ok().and_then(parse).is_some_and(|s| s.made.folder != made.folder);
        return if moved { Verdict::Moved } else { Verdict::Unknown };
    };
    let other = |a: &str, b: &str| a != b;
    if other(&stamp.made.folder, &made.folder) {
        Verdict::Moved
    } else if other(&stamp.made.code, &made.code) || other(&stamp.made.directory, &made.directory) {
        Verdict::Code
    } else if !made.analyzer.is_empty() && other(&stamp.made.analyzer, &made.analyzer) {
        Verdict::Analyzer
    } else if !results.iter().any(|r| r.is_file()) || stamp.results != digest(results) {
        Verdict::Results
    } else {
        Verdict::Current
    }
}

pub fn remember(made: &Made, reports_dir: &Path, results: &[PathBuf]) {
    let stamp = Stamp { made: made.clone(), results: digest(results) };
    // Without a stamp the next run analyzes the project again.
    if let Ok(text) = serde_json::to_string(&stamp) {
        let _ = seal::write(&reports_dir.join(STAMP), &text);
    }
}

/// Which files the analyses of a project are about.
#[derive(Default)]
pub struct Analyzed {
    /// The files they name.
    pub files: BTreeSet<String>,
    /// All files with these endings.
    pub endings: BTreeSet<&'static str>,
    /// What the analyzer says about files it left out.
    pub reasons: BTreeMap<String, String>,
}

/// The source files that an analysis does not have, in sentences, and whether some of them are in a
/// language that it covers. `others` is why there is no analysis of another language.
pub fn missing(root: &Path, reports_dir: &Path, analyzed: &Analyzed, others: &str) -> (Vec<String>, bool) {
    let Some(files) = files(root, reports_dir) else {
        return (vec!["The project has too many files to say which of them were analyzed.".into()], false);
    };
    let covered: BTreeSet<&str> = analyzed
        .files
        .iter()
        .filter_map(|n| language(n))
        .chain(analyzed.endings.iter().filter_map(|e| language(&format!("a.{e}"))))
        .collect();
    let mut left: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let root_text = root.to_str();
    for file in files.keys() {
        let Some(language) = language(file) else { continue };
        let known = analyzed.files.contains(file)
            || analyzed.endings.iter().any(|e| file.ends_with(&format!(".{e}")));
        // Tests, installed packages and generated files are left out on purpose.
        if !known && is_own(root_text, file) {
            left.entry(language).or_default().push(file);
        }
    }
    let mut own = false;
    let sentences = left
        .into_iter()
        .map(|(language, files)| {
            let named = files.iter().take(MAX_NAMED).copied().collect::<Vec<_>>().join(", ");
            let more = files.len().saturating_sub(MAX_NAMED);
            let more = if more > 0 { format!(" and {more} more") } else { String::new() };
            let why = if covered.contains(language) {
                own = true;
                let said = files.iter().find_map(|f| Some((f, analyzed.reasons.get(*f)?)));
                match said {
                    Some((file, why)) => format!("the analyzer left them out (it says for {file}: {})", clip(&visible(why), 160)),
                    None => "the analyzer has nothing about them, for example because they could not be parsed".into(),
                }
            } else {
                others.to_string()
            };
            format!("{} file(s) in {language} were not analyzed, because {why}: {named}{more}.", files.len())
        })
        .collect();
    (sentences, own)
}
