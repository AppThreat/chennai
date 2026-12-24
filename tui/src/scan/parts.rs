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
use std::process::Command;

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
    pub fn title(&self) -> String {
        match self.directory.as_str() {
            "" => self.name.to_string(),
            directory => format!("{} in {directory}", self.name),
        }
    }
}

/// The parts of the project in `source`. The language that its build files name comes first, and the
/// others follow by their number of files.
pub fn parts(source: &Path, reports_dir: &Path) -> Vec<Part> {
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
    for (name, id) in languages {
        let language = if id == "js" && for_atom == Some("ts") { "ts" } else { id };
        let directories = if id == "rust" { workspaces(source, reports_dir) } else { vec![String::new()] };
        for directory in directories {
            let place = match directory.as_str() {
                "" => id.to_string(),
                directory => format!("{id}-{}", directory.replace('/', "-")),
            };
            let own = if parts.is_empty() { reports_dir.to_path_buf() } else { reports_dir.join(DIRECTORY).join(place) };
            parts.push(Part { name, language, analyzer: Analyzer::for_language(id), directory, reports_dir: own });
        }
    }
    parts
}

/// The directories of the Cargo workspaces of a project, relative to it. A crate that is in no
/// workspace is one by itself.
fn workspaces(source: &Path, reports_dir: &Path) -> Vec<String> {
    let mut manifests = files::named(source, reports_dir, "Cargo.toml");
    // A workspace lies above its members.
    manifests.sort_by_key(|m| (m.matches('/').count(), m.clone()));
    let mut known: BTreeSet<PathBuf> = BTreeSet::new();
    let mut found = Vec::new();
    for manifest in manifests {
        let path = source.join(&manifest);
        if known.contains(&path) || found.len() == MAX_WORKSPACES {
            continue;
        }
        known.extend(members(&path));
        found.push(manifest.strip_suffix("Cargo.toml").unwrap_or("").trim_end_matches('/').to_string());
    }
    if found.is_empty() { vec![String::new()] } else { found }
}

/// The manifests of the crates in the workspace of `manifest`.
fn members(manifest: &Path) -> Vec<PathBuf> {
    let Some(cargo) = programs::on_path("cargo") else { return Vec::new() };
    let output = Command::new(cargo)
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
        self.report.query(kind, pattern, limit)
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
