//! Opening a project for a scan, and what follows once its paths are judged.

use crate::shared::programs::RealPath;
use super::files::{self, Analyzed};
use super::scan;
use crate::agent::audit::{AuditOutcome, StageResult};
use crate::agent::change::Change;
use crate::agent::finding::Severity;
use crate::agent::fingerprint::relative_file;
use crate::agent::record::{RunRecord, StageStatus};
use crate::agent::report::{self, ExportFormat, Report, SchemaVersion, View};
use crate::agent::threat_model::ThreatModel;
use crate::agent::{AgentCtx, group, rate, review, seal, triage};
use crate::analysis::{self, Analyzer, BackendCtx};
use crate::bom;
use crate::engine::Engine;
use crate::evidence::{self, Evidence};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[derive(Default)]
pub struct Options {
    /// A directory, or an `.atom` file.
    pub path: PathBuf,
    pub source: Option<PathBuf>,
    pub engine: Option<String>,
    /// Look only at what changed since this revision.
    pub since: Option<String>,
    pub reports_dir: Option<PathBuf>,
    /// A file with findings that were known before.
    pub baseline: Option<PathBuf>,
    /// The threat model to use instead of the one in the project. An empty file stands for none.
    pub threat_model: Option<PathBuf>,
}

pub struct Outcome {
    /// The report, also written into `reports_dir`.
    pub document: Value,
    pub markdown: String,
    /// Why nothing was assessed.
    pub failed: Option<String>,
    ctx: AgentCtx,
}

impl Outcome {
    /// The asserted findings that are at least this severe.
    pub fn at_least(&self, severity: &Severity) -> usize {
        let findings = self.ctx.findings.lock().unwrap();
        findings.findings.iter().filter(|f| f.asserted && f.severity <= *severity).count()
    }
}

/// A project with its analysis open.
struct Prepared {
    path: PathBuf,
    reports_dir: PathBuf,
    /// Without a changed file there is nothing to look at, and nothing was analyzed.
    unchanged: bool,
    /// Why there is no analysis.
    failed: Option<String>,
    threat_model: Option<ThreatModel>,
    ctx: AgentCtx,
}

/// Analyze the project when there is no current analysis, and open it.
fn prepare(options: &Options) -> Result<Prepared, String> {
    let real = |p: &Path| p.real_path().map_err(|e| format!("{}: {e}", p.display()));
    let path = real(&options.path)?;
    let source = match &options.source {
        Some(source) => real(source)?,
        None if path.is_file() => path.parent().unwrap_or(Path::new("/")).to_path_buf(),
        None => path.clone(),
    };
    if !source.is_dir() {
        return Err(format!("{} is not a directory", source.display()));
    }
    if path.is_file() && evidence::is_bom(&path) {
        return Err(format!("{} is a BOM, and the rules need code", path.display()));
    }
    let reports_dir =
        options.reports_dir.clone().unwrap_or_else(|| source.join(".chen").join("chennai-reports"));
    if options.reports_dir.is_none() {
        seal::refuse_links(&reports_dir)?;
    }
    std::fs::create_dir_all(&reports_dir).map_err(|e| format!("{}: {e}", reports_dir.display()))?;
    let change = options.since.as_deref().map(|rev| Change::since(&source, rev)).transpose()?;

    let unchanged = change.as_ref().is_some_and(Change::is_empty);
    let (mut engine, mut backend, mut failed) = (None, None, None);
    if !unchanged {
        match open(&path, &source, &reports_dir, options.engine.as_deref()) {
            Ok(Opened::Atom(atom)) => engine = Some(Arc::new(Mutex::new(atom))),
            Ok(Opened::Report(report)) => backend = Some(report),
            Err(e) => failed = Some(e),
        }
    }
    let baseline = options.baseline.as_deref().map(triage::Decisions::read).transpose()?;
    let threat_model = match &options.threat_model {
        Some(file) => ThreatModel::read(file)?,
        None => ThreatModel::load(&source),
    };
    let run = RunRecord {
        evidence: Some(Arc::new(Evidence::load(Some(&source), Some(&reports_dir), &[]))),
        threat_model: threat_model.as_ref().map(ThreatModel::info),
        change: change.map(Arc::new),
        baseline: baseline.map(Arc::new),
        ..Default::default()
    };
    let root = source.to_string_lossy().into_owned();
    let ctx = AgentCtx::without_model(engine, backend, Some(root), reports_dir.clone(), run);
    Ok(Prepared { path, reports_dir, unchanged, failed, threat_model, ctx })
}

/// What `chennai surface` shows.
pub fn surface(options: &Options) -> Result<super::surface::Surface, String> {
    let prepared = prepare(options)?;
    match prepared.failed {
        Some(reason) => Err(format!("the code was not analyzed: {reason}")),
        None => super::surface::surface(&prepared.ctx),
    }
}

/// Analyze the project, apply the rules and write the reports.
pub fn run(options: &Options, view: &View, exports: &[ExportFormat]) -> Result<Outcome, String> {
    let Prepared { path, reports_dir, unchanged, mut failed, threat_model, ctx } = prepare(options)?;
    let mut status = StageStatus::Completed;
    if failed.is_none() && !unchanged {
        match add_findings(&ctx) {
            Ok(true) if compare_files(&ctx) => {}
            Ok(complete) => {
                if !complete {
                    compare_files(&ctx);
                }
                status = StageStatus::Truncated;
            }
            Err(e) => failed = Some(e),
        }
    }
    if let Some(reason) = &failed {
        status = StageStatus::Failed;
        ctx.run.lock().unwrap().scan_notes.push(format!("The code was not analyzed: {reason}"));
    }
    let change = ctx.run.lock().unwrap().change.clone();
    if let Some(change) = change {
        let reached = ctx.run.lock().unwrap().changed_paths.clone();
        change.apply(&mut ctx.findings.lock().unwrap(), &reached);
    }
    if let Some(model) = &threat_model {
        review::apply_scope_rules(&ctx, model);
    }
    triage::apply_to(&ctx);
    let (total, confirmed) = {
        let mut findings = ctx.findings.lock().unwrap();
        rate::rate(&mut findings, threat_model.as_ref());
        let groups = group::group(&mut findings);
        ctx.run.lock().unwrap().groups = groups;
        (findings.findings.len(), findings.confirmed_count())
    };
    let outcome = AuditOutcome {
        pipeline: vec!["scan".into()],
        stages: vec![StageResult {
            role: "scan".into(),
            summary: "Rules on the data flows of the analyzer; no model and no review.".into(),
            findings_delta: total,
            completed: status.is_completed(),
            status,
            tokens: 0,
            // A time would make the reports of two equal runs differ.
            elapsed_secs: 0.0,
        }],
        total_findings: total,
        confirmed_findings: confirmed,
    };
    let shown = path.to_string_lossy();
    let document = report::render(SchemaVersion::V2, &ctx, "scan", Some(&shown), Some(&outcome));
    for message in report::write_files(&document, &reports_dir, ctx.source_root.as_deref(), view, exports) {
        eprintln!("[scan] {message}");
    }
    let markdown = crate::agent::markdown::short(&Report::parse(document.clone())?, view);
    Ok(Outcome { document, markdown, failed, ctx })
}

/// Add what the rules find to the findings of the run. Returns whether all paths were read.
pub fn add_findings(ctx: &AgentCtx) -> Result<bool, String> {
    let result = scan(ctx)?;
    let mut findings = ctx.findings.lock().unwrap();
    for finding in result.findings {
        findings.add(finding);
    }
    let mut run = ctx.run.lock().unwrap();
    run.scan_notes = result.left_out;
    run.changed_paths = result.changed_paths;
    Ok(result.complete)
}

enum Opened {
    Atom(Engine),
    Report(BackendCtx),
}

/// Open an analysis of the project. A file given by name is used as it is. For a directory only the
/// analysis of an earlier scan of the same code counts, and not one that came with the project,
/// which could have had its findings removed.
fn open(path: &Path, source: &Path, reports_dir: &Path, engine: Option<&str>) -> Result<Opened, String> {
    if path.is_file() {
        return match analysis::language_without_atom(path, source) {
            Some(language) => {
                eprintln!("[scan] Analyzing {} with blint...", path.display());
                crate::blint::runner::run_blint(path, reports_dir, false)?;
                analysis::load_or_run(&language, path, reports_dir).map(Opened::Report)
            }
            None => open_atom(path, source, engine).map(Opened::Atom),
        };
    }
    let named = bom::detect_language(source);
    let for_atom = bom::atom_gen::detect_language(source);
    let main = if named.is_none() || for_atom.is_none() { files::main_language(source, reports_dir) } else { None };
    let analyzer = named.as_deref().or(main).and_then(Analyzer::for_language);
    let own = reports_dir.join(bom::atom_gen::ATOM_FILENAME);
    let results = || match analyzer {
        Some(analyzer) => results_of(analyzer.name, reports_dir),
        None => vec![own.clone()],
    };
    let code = files::code(source, reports_dir);
    let current = files::is_current(code.as_deref(), reports_dir, &results());
    if !current {
        // What an earlier run left must not pass for the result of this one.
        let old = analyzer.map_or(own.clone(), |a| reports_dir.join(a.report));
        // A dangling link is no file yet, and the analyzer would write through it.
        if old.symlink_metadata().is_ok() {
            std::fs::remove_file(&old).map_err(|e| format!("{}: {e}", old.display()))?;
        }
        eprintln!("[scan] Analyzing {} with {}...", source.display(), analyzer.map_or("atom", |a| a.name));
        match analyzer {
            Some(analyzer) => analyzer.run(source, reports_dir)?,
            None => {
                let language = for_atom.or(main).ok_or("no source files in a language that chennai can analyze")?;
                bom::generate_atom(source, &own, language).map(drop)?;
            }
        }
        files::remember(code.as_deref(), reports_dir, &results());
    }
    match analyzer {
        Some(analyzer) => analyzer.open_in(reports_dir, source).map(Opened::Report),
        None => open_atom(&own, source, engine).map(Opened::Atom),
    }
}

/// The reports of an analyzer in `dir`, by name.
fn results_of(analyzer: &str, dir: &Path) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
    let mut found: Vec<PathBuf> = entries
        .filter(|e| e.file_name().to_string_lossy().starts_with(analyzer))
        .map(|e| e.path())
        .collect();
    found.sort();
    found
}

fn open_atom(atom: &Path, source: &Path, engine: Option<&str>) -> Result<Engine, String> {
    let command = Engine::resolve_command(engine)
        .ok_or("the engine was not found; install chennai with its engine, or set CHENNAI_ENGINE")?;
    let mut engine = Engine::spawn(&command).map_err(|e| e.to_string())?;
    let place = json!({"path": atom, "sourceRoot": source});
    engine.request::<Value>("open", place).map_err(|e| e.to_string())?;
    Ok(engine)
}

/// Say which source files the analysis does not have. Returns whether it has all in its language.
pub fn compare_files(ctx: &AgentCtx) -> bool {
    let (Some(root), Some(reports_dir)) = (&ctx.source_root, &ctx.reports_dir) else { return true };
    let root = Path::new(root);
    let analyzed = if let Some(engine) = &ctx.engine {
        let ask = json!({"kind": "files", "limit": 1_000_000});
        let Ok(reply) = engine.lock().unwrap().request::<Value>("query", ask) else { return true };
        let rows = reply["rows"].as_array().into_iter().flatten();
        let names = rows.filter_map(|row| row[0]["v"].as_str());
        Analyzed::Files(names.map(|n| relative_file(ctx.source_root.as_deref(), n)).collect())
    } else {
        match ctx.backend.as_ref().map(|b| b.backend_name()) {
            Some("rusi") => Analyzed::Endings(&["rs"]),
            Some("golem") => Analyzed::Endings(&["go"]),
            Some("kosi") => Analyzed::Endings(&["kt", "kts"]),
            Some("dosai") => Analyzed::Endings(&["cs", "vb"]),
            _ => return true,
        }
    };
    let (sentences, own) = files::missing(root, Path::new(reports_dir), &analyzed);
    ctx.run.lock().unwrap().scan_notes.extend(sentences);
    !own
}
