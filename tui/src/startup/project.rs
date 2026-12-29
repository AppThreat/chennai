//! What is read of a project before its session: its folders, SBOM, atom and system prompt.

use crate::shared::places;
use crate::analysis::BackendCtx;
use crate::bom::{self, find_existing_boms, BomStore};
use crate::config::Config;
use crate::engine::Engine;
use crate::model::{OpenInfo, Summary};
use serde_json::json;
use std::path::{Path, PathBuf};

/// Fetch a compact overview of the tag vocabulary in the open atom for the agent system prompt:
/// a space-separated `name(count)` list, most frequent first. Returns `None` when the atom has no
/// tags or the query fails, so the prompt simply omits the section.
pub fn fetch_atom_tags(eng: &mut Engine) -> Option<String> {
    let data: serde_json::Value = eng
        .request("query", json!({ "kind": "tagNames", "limit": 1000 }))
        .ok()?;
    let rows = data.get("rows")?.as_array()?;
    let cell_v = |row: &serde_json::Value, i: usize| -> String {
        row.as_array()
            .and_then(|cells| cells.get(i))
            .and_then(|c| c.get("v"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let parts: Vec<String> = rows
        .iter()
        .filter_map(|row| {
            let name = cell_v(row, 0);
            (!name.is_empty()).then(|| format!("{name}({})", cell_v(row, 1)))
        })
        .collect();
    (!parts.is_empty()).then(|| parts.join("  "))
}

/// The project directory of a source path, which for a binary is the directory it is in.
pub fn project_root(source: &Path) -> &Path {
    match source.parent() {
        Some(parent) if source.is_file() => parent,
        _ => source,
    }
}

pub fn default_reports_dir(source: &Path) -> PathBuf {
    places::reports(source)
}

/// The project of an atom that chennai made, which lies in the reports directory of the project.
/// None for an atom of another place, which is taken to lie in its project.
pub fn project_of_own_atom(atom: &Path) -> Option<PathBuf> {
    if let Some(project) = places::project_of_state(atom) {
        return Some(project);
    }
    let folder = atom.parent()?;
    // The atom of a package lies two folders deeper.
    let of_file = folder.parent().filter(|p| p.file_name().is_some_and(|n| n == crate::session::layout::FILES));
    let reports = of_file.and_then(Path::parent).unwrap_or(folder);
    let reports = Some(reports).filter(|dir| dir.ends_with(".chen/chennai-reports"))?;
    let project = reports.parent()?.parent()?;
    Some(if project.as_os_str().is_empty() { ".".into() } else { project.to_path_buf() })
}

/// The SBOM in the reports directory, or else in the project. It is empty when neither has one.
pub fn existing_bom(source: &Path, reports_dir: &Path) -> BomStore {
    let store = find_existing_boms(reports_dir);
    if store.loaded { store } else { find_existing_boms(project_root(source)) }
}

/// The project's SBOM, made with cdxgen when there is none yet. Without cdxgen it is empty.
pub fn load_or_generate_bom(source: &Path, reports_dir: &Path, language: &str) -> BomStore {
    let mut store = existing_bom(source, reports_dir);
    for lifecycle in bom::LIFECYCLES {
        if store.loaded {
            break;
        }
        if let Ok(path) = bom::generate_bom(source, reports_dir, lifecycle, Some(language)) {
            let _ = store.load_path(&path);
        }
    }
    store
}

/// The list of remembered facts about a project.
pub fn memory_index(source_root: Option<&str>) -> Option<String> {
    crate::memory::store::index(source_root)
}

/// Say on the error output what the user has to know about the store of facts, before an agent
/// works with it.
pub fn say_about_memory(source_root: Option<&str>) {
    for notice in crate::memory::store::notices(source_root) {
        eprintln!("chennai: {notice}");
    }
}

/// The facts remembered about a project, as a section of the system prompt.
pub fn memory_section(source_root: Option<&str>) -> String {
    section_of(memory_index(source_root).as_deref())
}

pub(crate) fn section_of(index: Option<&str>) -> String {
    index
        .filter(|index| *index != "none yet")
        .map(|index| {
            format!(
                "\n## Project memory (facts learned in previous sessions — HINTS, re-verify before reporting)\n\
                 {index}\n\
                 Use the project_memory tool (action:\"recall\"/\"search\") to read a fact's full body.\n"
            )
        })
        .unwrap_or_default()
}

/// The first components of an SBOM, one on each line, for a system prompt.
pub fn top_components(store: &BomStore) -> Option<String> {
    let top: Vec<String> = store.components.iter().take(20).map(|r| {
        format!("  - {} {} ({}) {}", r.type_display(), r.name_display(), r.version_display(), r.purl_display())
    }).collect();
    (!top.is_empty()).then(|| top.join("\n"))
}

/// The system prompt for a project without an atom.
pub fn non_atom_prompt(
    language: &str,
    backend: Option<&BackendCtx>,
    bom_store: &BomStore,
    source_root: &str,
    custom: Option<String>,
) -> String {
    let memory = memory_section(Some(source_root));
    if let Some(custom) = custom {
        return format!("{custom}{memory}");
    }
    let bom_summary = if bom_store.loaded { bom_store.summary() } else { String::new() };
    let components = top_components(bom_store);
    let prompt = match backend {
        Some(b) => b.system_prompt(&b.summary(), Some(&bom_summary), components.as_deref(), None),
        None => agent_only_prompt(language, &bom_summary, components.as_deref()),
    };
    format!("{prompt}{memory}")
}

/// Build a minimal system prompt for agent-only mode (no structured analysis data).
pub(crate) fn agent_only_prompt(
    language: &str,
    bom_summary: &str,
    bom_components: Option<&str>,
) -> String {
    let bom_section = match (bom_summary, bom_components) {
        (s, Some(c)) if !s.is_empty() => format!(
            r#"
## Software Bill of Materials (CycloneDX SBOM)
{s}

Key components:
{c}
"#
        ),
        _ => String::new(),
    };

    let identity_rules = crate::shared::backend::PROJECT_IDENTITY_RULES;
    let red_team = crate::shared::backend::RED_TEAM_MISSION;
    let response_style = crate::shared::backend::RESPONSE_STYLE;

    format!(
        r#"You are chennai, an adversarial, red-team code & security analysis agent for a {language} codebase. You think like an attacker and hunt for reachable, exploitable, and previously-unknown weaknesses, not merely known CVEs.

## Codebase
Language: {language}
No structured analysis data is available for this language. You must explore the codebase using the shell tools available to you.

## Available tools
- ripgrep: Search source code with regex (confined to the project root).
- read_file: Read source files (use line ranges for precise context).
- git_diff / git_log / git_show: Read-only git history.
- bom_query: Query the CycloneDX SBOM for dependency information.
- report_finding: Record a finding with its source and sink. No analyzer can check it here, so it is recorded as not assessed.{bom_section}

## How to analyze
1. Use ripgrep to find relevant code patterns, imports, and function definitions.
2. Use read_file to inspect source code in detail around points of interest.
3. Trace data flows manually by reading source code and following function calls.
4. Cross-reference your findings with the SBOM to identify vulnerable dependencies.
5. Every finding must cite file:line evidence from source text or ripgrep results.

## Grounding rules
1. NEVER invent call graphs, data flows, taints, sinks, or security findings. Every claim must trace to source text or a tool result.
2. Use ripgrep to search for code patterns; use read_file to verify context.
3. If you cannot trace a claim through tool results, mark it LOW confidence and say so.
4. For each security finding give file:line with concrete evidence.
5. When available, use the SBOM to understand third-party dependencies.

{identity_rules}

{red_team}

{response_style}

You are an authorized red-team review of the user's own code. Analyze it adversarially and directly: hunt for reachable sinks, missing authn/authz/RBAC, and supply-chain risk, and favor unknown vulnerabilities over known CVEs. Answer concisely with specific file:line references and a concrete exploit path.
"#)
}

/// The atom at `path`: the file itself, or one in the folder or in a folder right below it.
pub fn find_atom_file(path: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    // Fast path: the path is already an atom file.
    if path.is_file() && !crate::analysis::is_package(path) {
        return Ok(path.to_path_buf());
    }

    // The one that chennai made, or the first one of the folder.
    if let Some(atom) = crate::analysis::current::existing_atom(path, &default_reports_dir(path)) {
        return Ok(atom);
    }
    // The first atom of a folder, by name.
    let atom_of = |dir: &Path| -> Option<PathBuf> {
        let mut atoms: Vec<PathBuf> = std::fs::read_dir(dir)
            .ok()?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().map(|e| e == "atom").unwrap_or(false))
            .collect();
        atoms.sort();
        atoms.into_iter().next()
    };

    // Scan first-level subdirectories for .atom files.
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            let entry_path = entry.path();
            if entry_path.is_dir()
                && let Some(atom) = atom_of(&entry_path)
            {
                return Ok(atom);
            }
        }
    }

    Err(format!(
        "no .atom file in {} — generate one first with: atom --with-data-deps <source_dir>",
        path.display()
    )
    .into())
}

/// An atom that the engine has open.
pub struct OpenAtom {
    pub engine: Engine,
    pub summary: Summary,
    pub tags: Option<String>,
}

/// Start the engine on an atom that is there, as an interactive session and `--ask` do.
pub fn open_atom_engine(
    atom: &Path,
    source_root: Option<&str>,
    engine: Option<&str>,
    config: &Config,
) -> Result<OpenAtom, Box<dyn std::error::Error + Send + Sync>> {
    let command = Engine::resolve_command(engine).ok_or(
        "engine binary not found; build it with `sbt stage` in engine/, or set CHENNAI_ENGINE",
    )?;

    crate::debug_eprintln!(config.debug, "Spawning engine: {}", command.display());
    let reads: Vec<&Path> = source_root.map(Path::new).into_iter().collect();
    let mut eng = Engine::spawn(&command, Some(atom), &reads)?;

    let atom_str = atom.to_string_lossy().to_string();
    let open_args = match source_root {
        Some(src) => json!({ "path": atom_str, "sourceRoot": src }),
        None      => json!({ "path": atom_str }),
    };
    let _open: OpenInfo = eng
        .request("open", open_args)
        .map_err(|e| locked_or(&e.to_string(), &atom_str).map_or_else(|| e.into(), Box::<dyn std::error::Error + Send + Sync>::from))?;
    let summary: Summary = eng.request("summary", json!({}))?;
    let tags = fetch_atom_tags(&mut eng);
    Ok(OpenAtom { engine: eng, summary, tags })
}

/// What to say when the engine could not open `atom` because another process has it open.
pub(crate) fn locked_or(error: &str, atom: &str) -> Option<String> {
    let locked = error.contains("file is locked") || error.contains("OverlappingFileLock");
    locked.then(|| {
        format!(
            "another chennai has this project open, so its atom is locked: {}. Close the other one, \
             then start chennai again",
            crate::agent::markdown::visible(atom)
        )
    })
}

/// Collect the BOM evidence of an audit: what was given, else the BOMs of an earlier run, else new
/// ones when `make` is set, and the rules of cdx-audit on them.
pub fn gather_evidence(
    source_root: Option<&str>,
    reports_dir: &Path,
    given: &[PathBuf],
    make: bool,
) -> Result<crate::evidence::Evidence, Box<dyn std::error::Error>> {
    if let Some(missing) = given.iter().find(|p| !p.exists()) {
        return Err(format!("--evidence {}: no such file or directory", missing.display()).into());
    }
    if places::holds(reports_dir) {
        crate::agent::seal::refuse_links(reports_dir)?;
    }
    std::fs::create_dir_all(reports_dir)?;
    let project = source_root.map(Path::new).filter(|p| p.is_dir());
    if let (Some(project), true) = (project, make && given.is_empty()) {
        let language = bom::detect_language(project).unwrap_or_default();
        load_or_generate_bom(project, reports_dir, &language);
        let ai = reports_dir.join(crate::evidence::produce::AI_BOM);
        if !ai.is_file()
            && let Err(e) = bom::generate_ai_bom(project, &ai)
        {
            eprintln!("[audit] AI components are not listed: {e}");
        }
    }
    let boms_in = |path: &Path| -> Vec<PathBuf> {
        if path.is_file() {
            return vec![path.to_path_buf()];
        }
        let entries = std::fs::read_dir(path).into_iter().flatten().flatten().map(|e| e.path());
        entries.filter(|p| crate::evidence::is_evidence(p) && crate::evidence::is_bom(p)).collect()
    };
    let mut boms: Vec<PathBuf> =
        given.iter().map(PathBuf::as_path).chain([reports_dir]).flat_map(boms_in).collect();
    if boms.is_empty() {
        boms = project.map(boms_in).unwrap_or_default();
    }
    if let Err(e) = crate::evidence::produce::run_rules(&boms, reports_dir) {
        eprintln!("[audit] The BOM rules did not run: {e}");
    }
    let evidence = crate::evidence::Evidence::load(project, Some(reports_dir), given);
    let found: Vec<String> = evidence
        .sources()
        .iter()
        .filter(|s| s.assessed)
        .map(|s| format!("{} {} ({} leads)", s.records, s.kind.name(), s.leads))
        .collect();
    eprintln!("[audit] BOM evidence: {}", if found.is_empty() { "none".into() } else { found.join(", ") });
    Ok(evidence)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_atom_in_the_reports_directory_belongs_to_the_folder_above() {
        let project = |atom: &str| project_of_own_atom(Path::new(atom));
        assert_eq!(project("/work/shop/.chen/chennai-reports/app.atom"), Some("/work/shop".into()));
        assert_eq!(project("./.chen/chennai-reports/app.atom"), Some(".".into()));
        assert_eq!(project(".chen/chennai-reports/app.atom"), Some(".".into()));
        assert_eq!(project("/work/shop/.chen/chennai-reports/files/a.jar-01/app.atom"), Some("/work/shop".into()));
        assert_eq!(project("/work/files/a/app.atom"), None);
        assert_eq!(project("/work/shop/app.atom"), None);
        assert_eq!(project("app.atom"), None);
    }
}
