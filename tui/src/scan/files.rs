//! The source files of a project: whether an analysis is still about them, and which of them it
//! leaves out.

use super::is_test;
use crate::agent::scope::is_dependency;
use crate::agent::seal;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

/// Larger projects are analyzed every time, and their files are not compared.
const MAX_ENTRIES: usize = 200_000;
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

/// The files below `root` with their size and time, without those of tools. None when there are too many.
fn files(root: &Path, reports_dir: &Path) -> Option<BTreeMap<String, (u64, u128)>> {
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

/// The language that most source files are in, for a project without a file that names it.
pub fn main_language(root: &Path, reports_dir: &Path) -> Option<&'static str> {
    let files = files(root, reports_dir)?;
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let root = root.to_str();
    for name in files.keys().filter(|f| !is_dependency(root, f)).filter_map(|f| language(f)) {
        *counts.entry(name).or_default() += 1;
    }
    let (name, _) = counts.into_iter().max_by_key(|(name, n)| (*n, std::cmp::Reverse(*name)))?;
    LANGUAGES.iter().find(|(known, ..)| *known == name).map(|(_, id, _)| *id)
}

fn state(path: &Path) -> (u64, u128) {
    let Ok(metadata) = path.metadata() else { return (0, 0) };
    let time = metadata.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok());
    (metadata.len(), time.map_or(0, |t| t.as_nanos()))
}

/// What identifies the code and the analysis files `results` made from it.
fn stamp(code: &str, results: &[PathBuf]) -> String {
    let results: Vec<_> = results.iter().map(|p| (p, state(p))).collect();
    format!("{code} {:x?}", Sha256::digest(format!("{results:?}")).as_slice())
}

/// The state of the code, before it is analyzed.
pub fn code(root: &Path, reports_dir: &Path) -> Option<String> {
    let files = files(root, reports_dir)?;
    Some(format!("{:x?}", Sha256::digest(format!("{} {files:?}", env!("CARGO_PKG_VERSION"))).as_slice()))
}

/// Whether `results` are what the last scan made from the same code. The stamp has a seal, so an
/// analysis that came with the project does not count.
pub fn is_current(code: Option<&str>, reports_dir: &Path, results: &[PathBuf]) -> bool {
    let read = || seal::read(&reports_dir.join(STAMP));
    code.is_some_and(|code| results.iter().any(|r| r.is_file()) && read() == Some(stamp(code, results)))
}

pub fn remember(code: Option<&str>, reports_dir: &Path, results: &[PathBuf]) {
    // Without a stamp the next scan analyzes the project again.
    if let Some(code) = code {
        let _ = seal::write(&reports_dir.join(STAMP), &stamp(code, results));
    }
}

/// Which files an analysis is about.
pub enum Analyzed {
    /// The files it names.
    Files(BTreeSet<String>),
    /// All files with these endings.
    Endings(&'static [&'static str]),
}

/// The source files that an analysis does not have, in sentences, and whether some of them are in a
/// language that it covers.
pub fn missing(root: &Path, reports_dir: &Path, analyzed: &Analyzed) -> (Vec<String>, bool) {
    let Some(files) = files(root, reports_dir) else {
        return (vec!["The project has too many files to say which of them were analyzed.".into()], false);
    };
    let covered: BTreeSet<&str> = match analyzed {
        Analyzed::Files(names) => names.iter().filter_map(|n| language(n)).collect(),
        Analyzed::Endings(endings) => endings.iter().filter_map(|e| language(&format!("a.{e}"))).collect(),
    };
    let mut left: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let root_text = root.to_str();
    for file in files.keys() {
        let Some(language) = language(file) else { continue };
        let known = match analyzed {
            Analyzed::Files(names) => names.contains(file),
            Analyzed::Endings(endings) => endings.iter().any(|e| file.ends_with(&format!(".{e}"))),
        };
        // Tests, installed packages and generated files are left out on purpose.
        let generated = file.contains(".min.") || file.ends_with(".d.ts") || file.contains(".config.");
        if !known && !generated && !is_test(file) && !is_dependency(root_text, file) {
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
                "the analyzer has nothing about them, for example because they could not be parsed"
            } else {
                "a scan covers the main language of a project only"
            };
            format!("{} file(s) in {language} were not analyzed, because {why}: {named}{more}.", files.len())
        })
        .collect();
    (sentences, own)
}
