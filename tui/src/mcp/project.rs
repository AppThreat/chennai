//! The project a session works on, and the limits on what may be opened.

use crate::shared::places;
use crate::shared::programs::RealPath;
use super::Options;
use crate::agent::record::{RunRecord, StageStatus};
use crate::agent::AgentCtx;
use crate::analysis::current;
use crate::analysis::{self, BackendCtx};
use crate::engine::Engine;
use crate::shared::context::ProjectContext;
use crate::evidence::{self, Evidence};
use crate::model::{OpenInfo, Summary};
use crate::scan::run;

use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// The run context of the standalone agent, with nothing behind its model.
pub struct Project {
    /// The project as the sandbox and the reports know it.
    pub context: Arc<ProjectContext>,
    pub ctx: AgentCtx,
    pub path: PathBuf,
    /// Whether the person who started the server lets it run analyzers.
    pub analysis: bool,
    /// How the scan ended that recorded the first findings.
    pub scanned: Option<StageStatus>,
    /// Held while the server may write into the project.
    _recording: Option<crate::session::Recording>,
}

impl Project {
    pub fn open(options: &Options, input: &Value) -> Result<(Project, String), String> {
        let text = |key: &str| input[key].as_str().filter(|s| !s.is_empty());
        let path = allowed(options, Path::new(text("path").unwrap_or(".")))?;
        let is_bom = path.is_file() && evidence::is_bom(&path);
        let given_source = text("source").map(|s| allowed(options, Path::new(s))).transpose()?;
        let source = match given_source {
            Some(source) if source.is_dir() => source,
            Some(source) => return Err(format!("{} is not a directory", source.display())),
            None if path.is_file() => path.parent().unwrap_or(Path::new("/")).to_path_buf(),
            None => path.clone(),
        };
        let context = crate::shared::run::about(&source);
        crate::shared::sandbox::ready()?;
        places::open(&source)?;
        let reports_dir = places::reports_of(&path, &source);
        check_links(options, &source)?;
        check_reports(options, &source, &reports_dir)?;

        let recording = (options.analysis && !is_bom).then(|| crate::session::Recording::start(&source, &reports_dir));
        let mut notes: Vec<String> = places::note(&source).into_iter().collect();
        let (mut engine, mut backend) = (None, None);
        if !is_bom {
            let language = analysis::language_without_atom(&path, &source);
            let atom = language.is_none().then(|| current::existing_atom(&path, &reports_dir)).flatten();
            if language.as_deref() != Some("binary") && (language.is_some() || atom.is_some() || analysis::is_package(&path)) {
                let spec = current::Spec::of(
                    &path, Some(&source), None, language.as_deref(), atom.as_deref(), options.engine.as_deref(),
                );
                let note = if options.analysis { current::bring_up_to_date(&spec) } else { current::older(&spec) };
                notes.extend(note);
            }
            match language {
                Some(language) => {
                    backend = open_report(options, &language, &path, &source, &reports_dir, &mut notes)
                }
                None => engine = open_atom(options, &path, &source, &reports_dir, &mut notes)?,
            }
        }
        if options.analysis && !is_bom {
            let root = source.to_string_lossy();
            if let Err(e) = crate::startup::gather_evidence(Some(&root), &reports_dir, &[], true) {
                notes.push(format!("BOM records were not made: {e}"));
            }
        }
        let given = if is_bom { vec![path.clone()] } else { Vec::new() };
        // The records of a saved BOM are about something else than the directory it is in.
        let (project_dir, records_dir) =
            if is_bom { (None, None) } else { (Some(source.as_path()), Some(reports_dir.as_path())) };
        let run = RunRecord {
            evidence: Some(Arc::new(Evidence::load(project_dir, records_dir, &given))),
            ..Default::default()
        };
        let root = (!is_bom || text("source").is_some()).then(|| source.to_string_lossy().into_owned());
        let ctx = AgentCtx::without_model(engine, backend, root, reports_dir, run);
        let project = Project { context, ctx, path, analysis: options.analysis, scanned: None, _recording: recording };
        notes.extend(crate::scan::shortfalls(&project.ctx));
        notes.extend(crate::shared::sandbox::sentences(&crate::shared::sandbox::refusals()));
        let text = project.describe(&notes);
        Ok((project, text))
    }

    /// Apply the rules as `chennai scan` does, then open the project with the findings in it.
    pub fn scan(options: &Options, input: &Value) -> Result<(Project, String), String> {
        let text = |key: &str| input[key].as_str().filter(|s| !s.is_empty());
        let path = allowed(options, Path::new(text("path").unwrap_or(".")))?;
        if !path.is_dir() {
            return Err(format!("{} is not a directory", path.display()));
        }
        check_links(options, &path)?;
        check_reports(options, &path, &places::reports(&path))?;
        let context = crate::shared::run::about(&path);
        crate::shared::sandbox::ready()?;
        let asked = run::Options {
            path: path.clone(),
            engine: options.engine.clone(),
            since: text("since").map(String::from),
            ..Default::default()
        };
        let looked = context.run(|| run::for_interface(&asked, None, None, &|_| {}))?;
        let (mut project, opened) = Project::open(options, &json!({"path": path}))?;
        let mut record = project.ctx.run.lock().unwrap();
        record.change = looked.change;
        record.scan_notes = looked.left_out.clone();
        record.checked_paths = looked.checked_paths;
        drop(record);
        *project.ctx.findings.lock().unwrap() = looked.findings;
        project.scanned = Some(looked.status);

        let mut lines = vec![opened, String::new()];
        match text("since") {
            Some(since) => lines.push(format!("Scanned what changed since {since}.")),
            None => lines.push("Scanned the whole project.".into()),
        }
        if !looked.complete {
            lines.push("The scan is incomplete, so say what was not covered.".into());
        }
        lines.push(super::tools::asserted(&project));
        if !looked.left_out.is_empty() {
            lines.push("Not looked at, or left out:".into());
        }
        lines.extend(looked.left_out.iter().map(|note| format!("- {note}")));
        Ok((project, lines.join("\n")))
    }

    /// The folder of the source, or else what was opened.
    pub(super) fn source(&self) -> PathBuf {
        self.ctx.source_root.as_ref().map_or_else(|| self.path.clone(), PathBuf::from)
    }

    fn describe(&self, notes: &[String]) -> String {
        let mut lines = vec![format!("Opened {}.", self.path.display())];
        let analyzer = match (&self.ctx.engine, &self.ctx.backend) {
            (Some(_), _) => "atom".to_string(),
            (None, Some(backend)) => backend.backend_name().to_string(),
            (None, None) => "none, so no data flow can be proven here".to_string(),
        };
        lines.push(format!("Analyzer: {analyzer}."));
        lines.push(format!("Kinds for query: {}.", super::tools::query_kinds(self).join(", ")));
        let evidence = self.ctx.tool_env().evidence();
        for source in evidence.sources().iter().filter(|s| s.assessed) {
            let kind = source.kind.name();
            lines.push(format!("BOM records: {} {kind}, {} of them leads.", source.records, source.leads));
        }
        lines.extend(evidence.gaps());
        lines.extend(notes.iter().cloned());
        lines.join("\n")
    }
}

/// `path` without symlinks, when it is below an allowed directory.
pub(super) fn allowed(options: &Options, path: &Path) -> Result<PathBuf, String> {
    let real = path.real_path().map_err(|e| format!("{}: {e}", path.display()))?;
    if options.allowed.iter().any(|dir| real.starts_with(dir)) {
        return Ok(real);
    }
    let dirs: Vec<String> = options.allowed.iter().map(|d| d.display().to_string()).collect();
    Err(format!(
        "{} is outside the directories this server may read ({}). The person who starts it can add \
         one with --allow-dir.",
        path.display(),
        dirs.join(", ")
    ))
}

/// [`check_links`] for the reports folder of the project. One in a state root outside of the project
/// is made by chennai, at a place that the person who starts the server chose or that is theirs.
fn check_reports(options: &Options, source: &Path, reports_dir: &Path) -> Result<(), String> {
    match places::place(source).moved() {
        true => Ok(()),
        false => check_links(options, reports_dir),
    }
}

/// Refuse a directory whose reports are links to somewhere else.
fn check_links(options: &Options, dir: &Path) -> Result<(), String> {
    if !dir.exists() {
        return Ok(());
    }
    allowed(options, dir)?;
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        let read_here = path.extension().is_some_and(|e| e == "json" || e == "atom");
        if read_here && path.is_symlink() {
            allowed(options, &path)?;
        }
    }
    Ok(())
}

fn open_report(
    options: &Options,
    language: &str,
    path: &Path,
    source: &Path,
    reports_dir: &Path,
    notes: &mut Vec<String>,
) -> Option<BackendCtx> {
    let target = if path.is_file() { path } else { source };
    let loaded = if options.analysis {
        analysis::load_or_run(language, target, reports_dir)
    } else {
        current::existing_report(language, target, reports_dir).ok_or_else(|| {
            format!("there is no analysis of this {language} project yet. {HOW_TO_ANALYZE}")
        })
    };
    loaded.map_err(|e| notes.push(format!("Not analyzed: {e}"))).ok()
}

const HOW_TO_ANALYZE: &str = "The person who starts the server can allow it to make one with \
--allow-analysis, or run `chennai analyze` on the project once";

fn open_atom(
    options: &Options,
    path: &Path,
    source: &Path,
    reports_dir: &Path,
    notes: &mut Vec<String>,
) -> Result<Option<Arc<Mutex<Engine>>>, String> {
    let is_atom = path.extension().is_some_and(|e| e == "atom");
    let found = if analysis::is_package(path) {
        current::existing_atom(path, reports_dir)
    } else if path.is_file() {
        is_atom.then(|| path.to_path_buf())
    } else {
        current::existing_atom(path, &places::reports(source))
    };
    let atom = match found {
        Some(atom) => atom,
        None if options.analysis && path.is_dir() => {
            let output = places::reports(source).join(crate::bom::atom_gen::ATOM_FILENAME);
            let spec = current::Spec::of(path, Some(source), None, None, Some(&output), options.engine.as_deref());
            if let Err(e) = spec.subject().analyze() {
                notes.push(format!("Not analyzed: {e}"));
                return Ok(None);
            }
            output
        }
        None => {
            notes.push(format!("Not analyzed: there is no .atom file here. {HOW_TO_ANALYZE}."));
            return Ok(None);
        }
    };
    let command = Engine::resolve_command(options.engine.as_deref())
        .ok_or("the engine was not found; install chennai with its engine, or set CHENNAI_ENGINE")?;
    let mut engine = Engine::spawn(&command, Some(&atom), &[source]).map_err(|e| e.to_string())?;
    let args = json!({"path": atom, "sourceRoot": source});
    engine.request::<OpenInfo>("open", args).map_err(|e| e.to_string())?;
    let summary: Summary = engine.request("summary", json!({})).map_err(|e| e.to_string())?;
    notes.push(format!("Language of the atom: {}.", summary.language));
    Ok(Some(Arc::new(Mutex::new(engine))))
}
