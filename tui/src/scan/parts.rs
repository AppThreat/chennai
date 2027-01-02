//! The parts of a project that are analyzed one after the other: one for each language, and for Rust
//! one for each workspace.

use super::files;
use crate::agent::finding::Location;
use crate::agent::proof::{Analyzer as Prover, Claim, Proof};
use crate::agent::scope::is_dependency;
use crate::analysis::{Analyzer, BackendCtx};
use crate::bom;
use crate::shared::backend::Backend;
use crate::shared::facts::Fact;
use crate::shared::flow_proof::Flows;
use crate::shared::programs;
use crate::views::{Shown, View};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use crate::shared::run::{Launch, Tool};

/// The directory for the results of all parts but the first, in the reports directory.
const DIRECTORY: &str = "parts";
/// The most Cargo workspaces to analyze.
const MAX_WORKSPACES: usize = 50;

pub struct Part {
    /// The name of the language, for people.
    pub name: &'static str,
    /// What the analyzer calls the language.
    pub language: &'static str,
    /// The analyzer, or `None` for atom.
    pub analyzer: Option<&'static Analyzer>,
    /// The directory to analyze, relative to the project, with `/`. Empty for the project itself.
    pub directory: String,
    /// Where the results of this part are.
    pub reports_dir: PathBuf,
}

impl Part {
    /// Whether `file` of the project is analyzed with this part.
    pub fn holds(&self, file: &str) -> bool {
        let inside = self.directory.is_empty() || file.strip_prefix(&self.directory).is_some_and(|rest| rest.starts_with('/'));
        inside && files::is_in(file, self.name)
    }

    pub fn title(&self) -> String {
        match self.directory.as_str() {
            "" => self.name.to_string(),
            directory => format!("{} in {directory}", self.name),
        }
    }
}

/// The parts of the project in `source`. The language that its build files name comes first, and the
/// others follow by their number of files. Returned with what no part has, and why.
pub fn parts(source: &Path, reports_dir: &Path) -> (Vec<Part>, Option<(String, String)>) {
    let mut languages = files::languages(source, reports_dir);
    let named = bom::detect_language(source);
    let for_atom = bom::atom_gen::detect_language(source);
    let by_analyzer = named.as_deref().filter(|l| Analyzer::for_language(l).is_some());
    // atom has a language of its own for TypeScript, and the files are counted as JavaScript.
    let first = by_analyzer.or(for_atom).map(|l| if l == "ts" { "js" } else { l });
    if let Some(at) = languages.iter().position(|(_, id)| Some(*id) == first) {
        let main = languages.remove(at);
        languages.insert(0, main);
    }
    let mut parts: Vec<Part> = Vec::new();
    let mut left = None;
    for (name, id) in languages {
        let language = if id == "js" && for_atom == Some("ts") { "ts" } else { id };
        let directories = if id == "rust" {
            let (found, rest) = workspaces(source, reports_dir, MAX_WORKSPACES);
            left = rest;
            found
        } else {
            vec![String::new()]
        };
        for directory in directories {
            let place = match directory.as_str() {
                "" => id.to_string(),
                directory => format!("{id}-{}", directory.replace('/', "-")),
            };
            let own = if parts.is_empty() { reports_dir.to_path_buf() } else { reports_dir.join(DIRECTORY).join(place) };
            parts.push(Part { name, language, analyzer: Analyzer::for_language(id), directory, reports_dir: own });
        }
    }
    (parts, left)
}

/// The directories of the Cargo workspaces of a project, relative to it. A crate that is in no
/// workspace is one by itself. Returned with those that are left out, and why.
fn workspaces(source: &Path, reports_dir: &Path, limit: usize) -> (Vec<String>, Option<(String, String)>) {
    let Some(mut manifests) = files::named(source, reports_dir, "Cargo.toml") else {
        let left = "Rust outside of the workspace in the top directory".to_string();
        return (vec![String::new()], Some((left, "the project has too many files to look for others".into())));
    };
    // A workspace lies above its members.
    manifests.sort_by_key(|m| (m.matches('/').count(), m.clone()));
    let mut known: BTreeSet<PathBuf> = BTreeSet::new();
    let (mut found, mut left) = (Vec::new(), Vec::new());
    for manifest in manifests {
        let path = source.join(&manifest);
        if known.contains(&path) {
            continue;
        }
        let directory = manifest.strip_suffix("Cargo.toml").unwrap_or("").trim_end_matches('/').to_string();
        if found.len() == limit {
            left.push(directory);
            continue;
        }
        known.extend(members(&path));
        found.push(directory);
    }
    if found.is_empty() {
        found.push(String::new());
    }
    // The first one answers the questions of an agent, so without one at the top it is the largest.
    if found.len() > 1 && !found.iter().any(String::is_empty) {
        let own = files::own_files(source, reports_dir).unwrap_or_default();
        let size = |directory: &String| {
            own.iter().filter(|f| f.ends_with(".rs") && Path::new(f).starts_with(directory)).count()
        };
        found.sort_by_cached_key(|directory| std::cmp::Reverse(size(directory)));
    }
    let count = left.len();
    let names = left.into_iter().take(10).collect::<Vec<_>>().join(", ");
    let rest = (count > 0).then(|| {
        let more = if count > 10 { format!(" and {} more", count - 10) } else { String::new() };
        (format!("Rust in {names}{more}"), format!("a scan looks at no more than {limit} Cargo workspaces"))
    });
    (found, rest)
}

/// The manifests of the crates in the workspace of `manifest`.
fn members(manifest: &Path) -> Vec<PathBuf> {
    let Some(cargo) = programs::on_path("cargo") else { return Vec::new() };
    let folder = manifest.parent().unwrap_or(manifest);
    let output = Launch::new(Tool::Cargo, &cargo)
        .reads(folder)
        .args(["metadata", "--no-deps", "--offline", "--format-version", "1", "--manifest-path"])
        .arg(manifest)
        // Cargo reads settings from the current directory upwards, and the project must not give any.
        .current_dir(std::env::temp_dir())
        .output();
    let reply = output.ok().and_then(|o| serde_json::from_slice::<Value>(&o.stdout).ok()).unwrap_or_default();
    let packages = reply["packages"].as_array().into_iter().flatten();
    packages.filter_map(|p| p["manifest_path"].as_str().map(PathBuf::from)).collect()
}

/// The folders with source files that count as copies of other projects by their name alone, with
/// the number of files.
pub fn copies(source: &Path, reports_dir: &Path) -> Vec<(String, usize)> {
    let root = source.to_str();
    files::copies(source, reports_dir, |file| is_dependency(root, file))
}

/// A report about a directory inside of the project, with the names of files relative to the project.
pub struct Inside {
    pub report: BackendCtx,
    pub directory: String,
}

impl Inside {
    fn name(&self, file: &mut String) {
        let is_relative = Path::new(file.as_str()).is_relative() && !file.starts_with('/');
        if is_relative && !file.is_empty() {
            *file = format!("{}/{file}", self.directory);
        }
    }
}

impl Backend for Inside {
    fn summary(&self) -> String {
        self.report.summary()
    }
    fn query(&self, kind: &str, pattern: Option<&str>, limit: usize) -> String {
        format!("Names of files are relative to {}/.\n{}", self.directory, self.report.query(kind, pattern, limit))
    }
    fn backend_name(&self) -> &'static str {
        self.report.backend_name()
    }
    fn tool_definitions(&self) -> Vec<Value> {
        self.report.tool_definitions()
    }
    fn system_prompt(&self, summary: &str, bom: Option<&str>, components: Option<&str>, history: Option<&str>) -> String {
        self.report.system_prompt(summary, bom, components, history)
    }
    fn prove(&self, claim: Claim<'_>, reference: Option<&str>) -> Proof {
        let prefix = format!("{}/", self.directory);
        let own = |place: &Location| {
            let file = place.file.strip_prefix(&prefix).unwrap_or(&place.file).to_string();
            Location { file, ..place.clone() }
        };
        let (source, sink) = (own(claim.source), own(claim.sink));
        self.report.prove(Claim { source: &source, sink: &sink }, reference)
    }
    fn flows(&self) -> Option<Flows> {
        let mut flows = self.report.flows()?;
        for step in flows.paths.iter_mut().flat_map(|p| &mut p.steps) {
            self.name(&mut step.file);
        }
        Some(flows)
    }
    fn view(&self, view: View) -> Shown {
        self.report.view(view)
    }
    fn facts(&self) -> Vec<Fact> {
        let mut facts = self.report.facts();
        facts.iter_mut().for_each(|f| self.name(&mut f.file));
        facts
    }
    fn analyzer(&self) -> Prover {
        self.report.analyzer()
    }
    fn clone_box(&self) -> Box<dyn Backend> {
        Box::new(Inside { report: self.report.clone_box(), directory: self.directory.clone() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_largest_crate_is_first_unless_there_is_one_at_the_top() {
        let dir = tempfile::tempdir().unwrap();
        for (name, count) in [("a", 1), ("b", 3), ("c", 2)] {
            std::fs::create_dir_all(dir.path().join(name).join("src")).unwrap();
            std::fs::write(dir.path().join(name).join("Cargo.toml"), "[workspace]\n").unwrap();
            (0..count).for_each(|n| std::fs::write(dir.path().join(name).join(format!("src/m{n}.rs")), "").unwrap());
        }
        assert_eq!(workspaces(dir.path(), Path::new("/none"), 9).0, ["b", "c", "a"]);
        std::fs::write(dir.path().join("Cargo.toml"), "[workspace]\n").unwrap();
        assert_eq!(workspaces(dir.path(), Path::new("/none"), 9).0, ["", "a", "b", "c"]);
    }

    #[test]
    fn crates_beyond_the_limit_are_named() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["a", "b", "c"] {
            std::fs::create_dir_all(dir.path().join(name)).unwrap();
            std::fs::write(dir.path().join(name).join("Cargo.toml"), "[workspace]\n").unwrap();
        }
        let (found, left) = workspaces(dir.path(), Path::new("/none"), 2);
        assert_eq!(found, ["a", "b"]);
        assert_eq!(left.unwrap().0, "Rust in c");
        assert_eq!(workspaces(dir.path(), Path::new("/none"), 3).1, None);
    }
}
