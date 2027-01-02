//! Opening a project for a scan, and what follows once its paths are judged.

use crate::shared::places;
use crate::agent::markdown::{clip, visible};
use crate::shared::programs::RealPath;
use super::files::{self, Analyzed};
use super::parts::{self, Inside, Part};
use super::scan;
use crate::agent::audit::{AuditOutcome, StageResult};
use crate::agent::change::Change;
use crate::agent::finding::{FindingSet, Severity};
use crate::agent::fingerprint::relative_file;
use crate::agent::proof::ProofKind;
use crate::agent::record::{RunRecord, StageStatus};
use crate::agent::report::{self, ExportFormat, Report, SchemaVersion, View};
use crate::agent::threat_model::ThreatModel;
use crate::agent::{AgentCtx, group, rate, review, seal, triage};
use crate::analysis::current;
use crate::analysis::{self, BackendCtx};
use crate::bom;
use crate::engine::Engine;
use crate::evidence::{self, Evidence};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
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
    /// The project may be built, which runs code of it, where an analyzer finds more that way.
    pub allow_build: bool,
    /// Analyze only the part of the project that this file is in.
    pub only: Option<String>,
    /// Have atom write where input gets to as well, as [`REACHABLES`] of each part.
    pub reachables: bool,
}

/// The slices of `atom reachables`, in the reports folder of a part.
pub const REACHABLES: &str = "reachables.slices.json";

pub struct Outcome {
    /// The report, also written into `reports_dir`.
    pub document: Value,
    pub markdown: String,
    /// Why nothing was assessed.
    pub failed: Option<String>,
    /// Why an analyzer failed, where other parts of the project were assessed and nothing of its
    /// language was.
    pub lost: Option<String>,
    ctx: AgentCtx,
}

impl Outcome {
    /// The asserted findings that are at least this severe.
    pub fn at_least(&self, severity: &Severity) -> usize {
        let findings = self.ctx.findings.lock().unwrap();
        findings.findings.iter().filter(|f| f.asserted && f.severity <= *severity).count()
    }
}

/// The atom that an interface has open. A scan for it asks this engine and does not open the atom,
/// which the engine has locked, a second time.
pub struct Held {
    pub atom: PathBuf,
    pub engine: Arc<Mutex<Engine>>,
}

impl Held {
    fn holds(&self, atom: &Path) -> bool {
        let real = |p: &Path| p.real_path().unwrap_or_else(|_| p.to_path_buf());
        real(&self.atom) == real(atom)
    }
}

/// How far a scan for an interface is.
pub enum Looking {
    /// It begins with the part of the project that is named.
    At(String),
    /// Nothing asks the engine of the interface any more.
    EngineFree,
}

/// What a scan for an interface found, without writing a report.
pub struct Looked {
    pub findings: FindingSet,
    /// What was not looked at, in sentences.
    pub left_out: Vec<String>,
    /// Paths with a check that someone has to judge.
    pub checked_paths: Vec<crate::agent::record::CheckedPath>,
    pub complete: bool,
    pub status: StageStatus,
    /// The parts that could not be analyzed, by name.
    pub missed: Vec<String>,
    /// The change that the scan was limited to.
    pub change: Option<Arc<Change>>,
}

/// What `chennai scan` of `options` finds, for an interface that shows it. It reads the same
/// analyses, keeps the same stamps and uses `held` where that is the atom of a part.
///
/// `failed` says why the session could not open the analysis of the main part, which is then left as
/// it is.
pub fn for_interface(
    options: &Options,
    held: Option<Held>,
    failed: Option<&str>,
    looking: &dyn Fn(Looking),
) -> Result<Looked, String> {
    let mut prepared = prepare(options)?;
    prepared.main_failed = failed.map(String::from);
    let Gathered { status, failed, not_read: missed, .. } = gather(&prepared, options, held.as_ref(), looking)?;
    if let Some(reason) = failed {
        return Err(reason);
    }
    let findings = std::mem::take(&mut *prepared.ctx.findings.lock().unwrap());
    let mut run = prepared.ctx.run.lock().unwrap();
    let (left_out, change) = (std::mem::take(&mut run.scan_notes), run.change.take());
    let checked_paths = std::mem::take(&mut run.checked_paths);
    drop(run);
    Ok(Looked { findings, left_out, checked_paths, complete: status.is_completed(), status, missed, change })
}

/// A project that is ready to be analyzed.
struct Prepared {
    path: PathBuf,
    source: PathBuf,
    reports_dir: PathBuf,
    /// Without a changed file there is nothing to look at.
    unchanged: bool,
    threat_model: Option<ThreatModel>,
    allow_build: bool,
    /// Why the main part is not to be looked at.
    main_failed: Option<String>,
    ctx: AgentCtx,
    only: Option<String>,
    reachables: bool,
    /// Held while the scan writes into the project.
    #[allow(dead_code)]
    recording: crate::session::Recording,
}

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
    // Anything else would give nothing but an empty report.
    if path.is_file() && !analysis::scans_by_itself(&path) {
        return Err(format!(
            "{} is not a program, a package or an atom; scan the folder that it is in",
            path.display()
        ));
    }
    places::open(&source)?;
    let reports_dir = options.reports_dir.as_deref().map_or_else(|| places::reports_of(&path, &source), |named| {
        // Without links, as other commands name the folder. A missing part of the path stays as it is.
        places::resolved(named)
    });
    if options.reports_dir.is_none() {
        seal::refuse_links(&reports_dir)?;
    }
    let recording = crate::session::Recording::start(&source, &reports_dir);
    std::fs::create_dir_all(&reports_dir).map_err(|e| format!("{}: {e}", reports_dir.display()))?;
    let change = options.since.as_deref().map(|rev| Change::since(&source, rev)).transpose()?;

    let unchanged = change.as_ref().is_some_and(Change::is_empty);
    let baseline = options.baseline.as_deref().map(triage::Decisions::read).transpose()?;
    let threat_model = match &options.threat_model {
        Some(file) => ThreatModel::read(file)?,
        None => ThreatModel::load(&source),
    };
    let run = RunRecord {
        evidence: Some(Arc::new(Evidence::of_boms(Some(&source), Some(&reports_dir), &[]))),
        threat_model: threat_model.as_ref().map(ThreatModel::info),
        change: change.map(Arc::new),
        baseline: baseline.map(Arc::new),
        ..Default::default()
    };
    let root = source.to_string_lossy().into_owned();
    let ctx = AgentCtx::without_model(None, None, Some(root), reports_dir.clone(), run);
    Ok(Prepared { path, source, reports_dir, unchanged, threat_model, allow_build: options.allow_build, main_failed: None, only: options.only.clone(), reachables: options.reachables, ctx, recording })
}

/// Analyze each part of the project where there is no current analysis, and call `use_it` with it.
/// The analysis of a part is closed before the next one is opened. Returns the parts that could not be
/// analyzed or used, with the reason.
fn each_part(
    prepared: &Prepared,
    engine: Option<&str>,
    held: Option<&Held>,
    looking: &dyn Fn(Looking),
    mut use_it: impl FnMut(&AgentCtx) -> Result<(), String>,
) -> Missed {
    let Prepared { path, source, reports_dir, ctx, .. } = prepared;
    let mut use_opened = |opened: Opened, dir: &Path, record: RunRecord| {
        let (engine, backend) = match opened {
            Opened::Atom(atom) => (Some(atom), None),
            Opened::Report(report) => (None, Some(report)),
        };
        let part = AgentCtx::without_model(engine, backend, ctx.source_root.clone(), dir.to_path_buf(), record);
        let result = use_it(&part);
        let scanned = report::loaded(&part);
        ctx.run.lock().unwrap().scanned.extend(scanned);
        result
    };
    let change = ctx.run.lock().unwrap().change.clone();
    let record = || RunRecord { change: change.clone(), ..Default::default() };
    let add_evidence = |reports_dir: &Path, directory: &str| {
        let mut run = ctx.run.lock().unwrap();
        let mut evidence = run.evidence.as_deref().cloned().unwrap_or_default();
        evidence.add_analyzers(reports_dir, directory);
        run.evidence = Some(Arc::new(evidence));
    };
    if path.is_file() {
        let own_atom = reports_dir.join(bom::atom_gen::ATOM_FILENAME);
        let opened = match held.filter(|held| held.holds(path)) {
            Some(held) => Ok(Opened::Atom(held.engine.clone())),
            // The interface that starts a scan of a package holds the atom that was made of it.
            None => match held.filter(|held| analysis::is_package(path) && held.holds(&own_atom)) {
                Some(held) => Ok(Opened::Atom(held.engine.clone())),
                None => open_file(path, source, reports_dir, engine),
            },
        };
        let result = opened.and_then(|opened| use_opened(opened, reports_dir, record()));
        return Missed { parts: result.err().map(|e| (String::new(), e)).into_iter().collect(), broken: Vec::new() };
    }
    let (mut parts, left) = parts::parts(source, reports_dir);
    if let Some(file) = &prepared.only {
        // The innermost one, where a workspace lies in another.
        let depth = parts.iter().filter(|p| p.holds(file)).map(|p| p.directory.len()).max();
        parts.retain(|p| p.holds(file) && Some(p.directory.len()) == depth);
    }
    if parts.is_empty() {
        let why = "no source files in a language that chennai can analyze".into();
        return Missed { parts: vec![(String::new(), why)], broken: Vec::new() };
    }
    let code = files::code(source, reports_dir);
    let mut failed: Vec<(String, String)> = left.into_iter().collect();
    let mut held = held;
    // The parts that failed with their language, and the languages of which a part was analyzed.
    let (mut broken, mut read) = (Vec::new(), BTreeSet::new());
    let count = parts.len();
    for (number, part) in parts.into_iter().enumerate() {
        crate::events::part(number, count, || format!("part {} of {count}", number + 1));
        if number == 0 && let Some(why) = &prepared.main_failed {
            failed.push((part.title(), why.clone()));
            continue;
        }
        looking(Looking::At(part.title()));
        let mine = held.take_if(|h| part.analyzer.is_none() && h.holds(&part.reports_dir.join(bom::atom_gen::ATOM_FILENAME)));
        let used = mine.is_some();
        let language = part.language;
        let result = open_part(&part, prepared, code.as_deref(), engine, mine)
            .and_then(|(opened, notes)| {
                ctx.run.lock().unwrap().scan_notes.extend(notes);
                use_opened(opened, &part.reports_dir, record())
            });
        match result {
            Ok(()) => {
                read.insert(language);
                if part.analyzer.is_some() {
                    add_evidence(&part.reports_dir, &part.directory);
                }
            }
            // Nothing broke: atom has nothing to read until the project is built.
            Err(e) if language == "scala" && e.contains(NO_CODE) => failed.push((part.title(), NOT_COMPILED.into())),
            Err(e) => {
                broken.push((language, (part.title(), e.clone())));
                failed.push((part.title(), e));
            }
        }
        if used {
            looking(Looking::EngineFree);
        }
    }
    let broken = broken.into_iter().filter(|(language, _)| !read.contains(language)).map(|(_, part)| part).collect();
    Missed { parts: failed, broken }
}

/// The parts of a project that were not analyzed, each with the reason.
struct Missed {
    parts: Vec<(String, String)>,
    /// Those of them whose analysis failed, in a language of which nothing else was analyzed.
    broken: Vec<(String, String)>,
}

/// Analyze each part of the project, or the one with the file that `options` names, where there is no current
/// analysis, and give it to `use_it`. Returns why parts were not analyzed.
pub fn each(options: &Options, use_it: impl FnMut(&AgentCtx) -> Result<(), String>) -> Result<Vec<String>, String> {
    let prepared = prepare(options)?;
    let missed = each_part(&prepared, options.engine.as_deref(), None, &|_| {}, use_it);
    Ok(missed.parts.iter().map(not_analyzed).collect())
}

/// What `chennai surface` shows.
pub fn surface(options: &Options) -> Result<super::surface::Surface, String> {
    let prepared = prepare(options)?;
    if prepared.unchanged {
        return Err("nothing changed since that revision".into());
    }
    let mut all: Option<super::surface::Surface> = None;
    let Missed { parts: failed, .. } = each_part(&prepared, options.engine.as_deref(), None, &|_| {}, |ctx| {
        let part = super::surface::surface(ctx)?;
        match &mut all {
            Some(all) => all.join(part),
            None => all = Some(part),
        }
        Ok(())
    });
    let mut all = all.ok_or_else(|| format!("the code was not analyzed: {}", reasons(&failed)))?;
    all.not_assessed.extend(failed.iter().map(not_analyzed));
    let refused = crate::shared::sandbox::refusals();
    all.not_assessed.extend(crate::shared::sandbox::sentences(&refused));
    Ok(all)
}

/// What the engine says of an atom without a method of the project.
const NO_CODE: &str = "the atom has no code in it";
const NOT_COMPILED: &str = "atom reads the compiled classes of Scala, and there are none. Build the project, for \
                            example with `sbt compile`, and scan again";

fn not_analyzed((part, reason): &(String, String)) -> String {
    match part.as_str() {
        "" => format!("The code was not analyzed: {reason}"),
        part => format!("The code in {part} was not analyzed: {reason}"),
    }
}

/// Why nothing was analyzed.
fn reasons(failed: &[(String, String)]) -> String {
    let named = |(part, reason): &(String, String)| match (part.as_str(), failed.len()) {
        ("", _) | (_, 1) => reason.clone(),
        (part, _) => format!("{part}: {reason}"),
    };
    failed.iter().map(named).collect::<Vec<_>>().join("; ")
}

/// Analyze each part of the project and apply the rules, with all that is known without them. The
/// findings and what was left out are in `prepared.ctx`. Returns how far it got, and why nothing
/// was assessed when that is so.
fn gather(
    prepared: &Prepared,
    options: &Options,
    held: Option<&Held>,
    looking: &dyn Fn(Looking),
) -> Result<Gathered, String> {
    let mut lost = None;
    let mut status = StageStatus::Completed;
    let mut failed = None;
    let mut not_read = Vec::new();
    if !prepared.unchanged {
        let all = &prepared.ctx;
        let mut analyzed = Some(Analyzed::default());
        let mut scanned = 0;
        let mut texts = match prepared.path.is_dir() {
            true => super::text::read(&prepared.source, &prepared.reports_dir),
            false => Default::default(),
        };
        if prepared.path.is_dir() {
            super::android::read(&prepared.source, &prepared.reports_dir, &mut texts);
            super::dotnet::read(&prepared.source, &prepared.reports_dir, &mut texts);
        }
        if texts.incomplete {
            status = StageStatus::Truncated;
        }
        let mut entries = BTreeMap::new();
        let missed = each_part(prepared, options.engine.as_deref(), held, looking, |part| {
            if !add_findings(part)? {
                status = StageStatus::Truncated;
            }
            scanned += 1;
            match (files_of(part), &mut analyzed) {
                (Some(files), Some(all)) => {
                    all.files.extend(files.files);
                    all.endings.extend(files.endings);
                    if part.engine.is_some()
                        && let Some(dir) = &part.reports_dir
                    {
                        let atom = Path::new(dir).join(bom::atom_gen::ATOM_FILENAME);
                        if let Some((n, file, why)) = bom::atom_gen::read_in_part(&atom) {
                            let (file, why) = (visible(&file), clip(&visible(&why), 160));
                            prepared.ctx.run.lock().unwrap().scan_notes.push(format!(
                                "atom could read only a part of {n} file(s), so a weakness in the rest is not found (for {file} it says: {why})."
                            ));
                        }
                        all.reasons.extend(bom::atom_gen::left_out(&atom));
                    }
                }
                // It is not known which files this part has.
                (None, all) => *all = None,
                (_, None) => {}
            }
            let found = std::mem::take(&mut *part.findings.lock().unwrap());
            let single = found.findings.iter().filter(|f| f.proof.kind == ProofKind::Evidence);
            let mut places: BTreeSet<(String, u32)> =
                single.filter_map(|f| Some((f.sink.file.clone(), f.sink.line?))).collect();
            if part.engine.is_some() {
                places.extend(texts.facts.iter().filter_map(|f| Some((f.file.clone(), f.line?))));
            }
            entries.extend(super::facts::entries(part, &places));
            let mut findings = all.findings.lock().unwrap();
            found.findings.into_iter().for_each(|f| {
                findings.add(f);
            });
            let part = std::mem::take(&mut *part.run.lock().unwrap());
            let mut run = all.run.lock().unwrap();
            for note in part.scan_notes {
                if !run.scan_notes.contains(&note) {
                    run.scan_notes.push(note);
                }
            }
            run.checked_paths.extend(part.checked_paths);
            run.changed_paths.extend(part.changed_paths);
            run.read_in_part.extend(part.read_in_part);
            Ok(())
        });
        // The records of BOM tools are about the whole project, and not about a part of it.
        let mut more = vec![super::facts::of_evidence(all)];
        more.push(super::facts::of_text(all, texts.facts));
        all.run.lock().unwrap().scan_notes.extend(texts.notes);
        if prepared.path.is_dir() {
            let change = all.run.lock().unwrap().change.clone();
            let pages = super::templates::read(&prepared.source, &prepared.reports_dir, change.as_deref());
            if pages.incomplete {
                status = StageStatus::Truncated;
            }
            pages.findings.into_iter().for_each(|f| {
                all.findings.lock().unwrap().add(f);
            });
            let mut run = all.run.lock().unwrap();
            run.scan_notes.extend(pages.notes);
            run.changed_paths.extend(pages.changed_paths);
        }
        for (mut more, from_text) in more.into_iter().zip([false, true]) {
            let mut findings = all.findings.lock().unwrap();
            if from_text {
                super::facts::leave_to_flows(&mut more, &findings.findings);
            }
            more.findings.into_iter().for_each(|f| {
                findings.add(f);
            });
            all.run.lock().unwrap().scan_notes.extend(more.left_out);
        }
        for finding in &mut all.findings.lock().unwrap().findings {
            let place = (finding.sink.file.clone(), finding.sink.line.unwrap_or(0));
            if finding.proof.kind == ProofKind::Evidence && let Some(how) = entries.get(&place) {
                finding.proof.reason.push_str("; ");
                finding.proof.reason.push_str(how);
            }
        }
        let Missed { parts: missed, broken } = missed;
        not_read.extend(missed.iter().map(|(part, _)| part.clone()));
        if scanned == 0 {
            failed = Some(reasons(&missed));
        } else {
            lost = (!broken.is_empty()).then(|| reasons(&broken));
            let mut notes: Vec<String> = missed.iter().map(not_analyzed).collect();
            if !notes.is_empty() {
                status = StageStatus::Truncated;
            }
            if let Some(analyzed) = analyzed {
                let others = "the analysis of that language failed";
                let (sentences, own) = files::missing(&prepared.source, &prepared.reports_dir, &analyzed, others);
                notes.extend(sentences);
                if own {
                    status = StageStatus::Truncated;
                }
            }
            if prepared.path.is_dir() {
                notes.extend(parts::copies(&prepared.source, &prepared.reports_dir).into_iter().map(|(folder, n)| {
                    format!("{n} source file(s) in {folder} count as a copy of another project, because of the name of the folder.")
                }));
            }
            all.run.lock().unwrap().scan_notes.extend(notes);
        }
    }
    let Prepared { threat_model, ctx, .. } = prepared;
    if let Some(reason) = &failed {
        status = StageStatus::Failed;
        ctx.run.lock().unwrap().scan_notes.push(format!("The code was not analyzed: {reason}"));
    }
    if prepared.path.is_dir() {
        let mut notes = std::mem::take(&mut ctx.run.lock().unwrap().scan_notes);
        for finding in crate::findings::of_fuzz_runs(&prepared.source, Some(&prepared.reports_dir), &mut notes) {
            ctx.findings.lock().unwrap().add(finding);
        }
        ctx.run.lock().unwrap().scan_notes = notes;
    }
    let change = ctx.run.lock().unwrap().change.clone();
    if let Some(change) = change {
        let reached = ctx.run.lock().unwrap().changed_paths.clone();
        change.apply(&mut ctx.findings.lock().unwrap(), &reached);
    }
    if let Some(model) = &threat_model {
        review::apply_scope_rules(ctx, model);
    }
    triage::apply_to(ctx);
    {
        let mut findings = ctx.findings.lock().unwrap();
        rate::rate(&mut findings, threat_model.as_ref());
        let groups = group::group(&mut findings);
        ctx.run.lock().unwrap().groups = groups;
    }
    Ok(Gathered { status, failed, lost, not_read })
}

/// How far [`gather`] got.
struct Gathered {
    status: StageStatus,
    /// Why nothing was assessed.
    failed: Option<String>,
    /// Why an analyzer failed, where other parts were assessed and nothing of its language was.
    lost: Option<String>,
    not_read: Vec<String>,
}

/// A scan as a report names it.
pub fn outcome(status: StageStatus, total: usize, confirmed: usize) -> AuditOutcome {
    AuditOutcome {
        pipeline: vec!["scan".into()],
        stages: vec![StageResult {
            role: "scan".into(),
            summary: "Rules on the data flows of the analyzer and patterns on the code; no model and no review.".into(),
            findings_delta: total,
            completed: status.is_completed(),
            status,
            tokens: 0,
            // A time would make the reports of two equal runs differ.
            elapsed_secs: 0.0,
        }],
        total_findings: total,
        confirmed_findings: confirmed,
    }
}

/// Analyze the project, apply the rules and write the reports.
pub fn run(options: &Options, view: &View, exports: &[ExportFormat]) -> Result<Outcome, String> {
    let prepared = prepare(options)?;
    let Gathered { status, failed, lost, .. } = gather(&prepared, options, None, &|_| {})?;
    let Prepared { path, reports_dir, ctx, .. } = prepared;
    let (total, confirmed) = {
        let findings = ctx.findings.lock().unwrap();
        (findings.findings.len(), findings.confirmed_count())
    };
    let outcome = outcome(status, total, confirmed);
    let shown = path.to_string_lossy();
    let document = report::render(SchemaVersion::V2, &ctx, "scan", Some(&shown), Some(&outcome));
    for message in report::write_files(&document, &reports_dir, ctx.source_root.as_deref(), view, exports) {
        eprintln!("[scan] {message}");
    }
    crate::events::findings(&ctx.findings.lock().unwrap().findings);
    let markdown = crate::agent::markdown::short(&Report::parse(document.clone())?, view);
    Ok(Outcome { document, markdown, failed, lost, ctx })
}

/// Make the atom of this run from a copy of one, with what atom says it left out of it.
fn take_copy(copy: &Path, own: &Path) -> Result<(), String> {
    let left_out = |atom: &Path| bom::atom_gen::left_out_path(atom);
    let files = [(left_out(copy), left_out(own)), (copy.to_path_buf(), own.to_path_buf())];
    for (from, to) in files.into_iter().filter(|(from, _)| from.is_file()) {
        std::fs::copy(&from, &to).map_err(|e| format!("{}: {e}", to.display()))?;
    }
    Ok(())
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
    run.checked_paths = result.checked;
    run.changed_paths = result.changed_paths;
    if ctx.engine.is_some()
        && let Some(dir) = &ctx.reports_dir
    {
        let atom = Path::new(dir).join(bom::atom_gen::ATOM_FILENAME);
        run.read_in_part = bom::atom_gen::partial_files(&atom).into_keys().collect();
    }
    Ok(result.complete)
}

enum Opened {
    Atom(Arc<Mutex<Engine>>),
    Report(BackendCtx),
}

/// Open an atom or a binary that is given by name. It is used as it is.
fn open_file(path: &Path, source: &Path, reports_dir: &Path, engine: Option<&str>) -> Result<Opened, String> {
    match analysis::language_without_atom(path, source) {
        Some(language) => {
            if !crate::shared::screen_in_use() {
                eprintln!("[scan] Analyzing {} with blint...", path.display());
            }
            crate::blint::runner::run_blint(path, reports_dir, false)?;
            analysis::load_or_run(&language, path, reports_dir).map(Opened::Report)
        }
        None if analysis::is_package(path) => open_package(path, source, reports_dir, engine).map(Opened::Atom),
        None => open_atom(path, source, engine).map(Opened::Atom),
    }
}

/// Open the atom of a package, which atom makes of its classes.
fn open_package(path: &Path, source: &Path, reports_dir: &Path, engine: Option<&str>) -> Result<Arc<Mutex<Engine>>, String> {
    let atom = match crate::analysis::current::atom_copy() {
        Some(copy) => copy.to_path_buf(),
        None => {
            let spec = crate::analysis::current::Spec::of(path, Some(source), Some(reports_dir), None, None, engine);
            crate::analysis::current::atom_of_package(&spec)?
        }
    };
    let opened = open_atom(&atom, source, engine)?;
    let files = opened.lock().unwrap().request::<Value>("query", json!({"kind": "files", "limit": 1}));
    // Without a class the report would be as empty as one of a package without a finding.
    match files.map_err(|e| e.to_string())?["total"].as_u64() {
        Some(0) => Err(format!("atom found no classes in {}", path.display())),
        _ => Ok(opened),
    }
}

/// Open an analysis of a part of the project. Only the analysis of an earlier scan of the same code
/// counts, and not one that came with the project, which could have had its findings removed.
///
/// Returns it with sentences on what was not looked at.
fn open_part(
    part: &Part,
    prepared: &Prepared,
    code: Option<&str>,
    engine: Option<&str>,
    held: Option<&Held>,
) -> Result<(Opened, Vec<String>), String> {
    let Prepared { source, reports_dir: all_reports, .. } = prepared;
    let mut notes = Vec::new();
    let reports_dir = &part.reports_dir;
    if reports_dir != all_reports {
        // A link in the reports directory of a project could lead anywhere.
        for dir in [reports_dir.parent().unwrap_or(reports_dir), reports_dir] {
            if dir.symlink_metadata().is_ok_and(|m| m.is_symlink()) {
                return Err(format!("{} is a link", dir.display()));
            }
        }
        std::fs::create_dir_all(reports_dir).map_err(|e| format!("{}: {e}", reports_dir.display()))?;
    }
    let directory = part.directory.split('/').filter(|d| !d.is_empty()).fold(source.to_path_buf(), |p, d| p.join(d));
    let own = reports_dir.join(bom::atom_gen::ATOM_FILENAME);
    let results = || match part.analyzer {
        Some(analyzer) => results_of(analyzer.name, reports_dir),
        None => {
            let left_out = bom::atom_gen::left_out_path(&own);
            [own.clone()].into_iter().chain(left_out.is_file().then_some(left_out)).collect()
        }
    };
    let made = code.map(|code| current::made(source, all_reports, part, code));
    // What was made while the sandbox refused something is not kept for the next scan, which would not
    // say that it is incomplete.
    let remember = || {
        // Nor is a report without a module, which the next scan makes again when the module is there.
        let whole = part.analyzer.is_none_or(|a| a.name != "golem" || !crate::golem::runner::lacks_modules(reports_dir));
        if let Some(made) = made.as_ref().filter(|_| whole && crate::shared::sandbox::refusals().is_empty()) {
            files::remember(made, reports_dir, &results());
        }
    };
    // An interface that analyzes the project just now is waited for, and its analysis is used.
    let _one = crate::agent::seal::lock_analysis(reports_dir)?;
    // The interface that holds the atom has compared it with the code, and made it again where it
    // could. It is not removed from under it.
    let current = made.as_ref().is_some_and(|made| files::compare(made, reports_dir, &results()) == files::Verdict::Current);
    if held.is_none() && !current {
        // What an earlier run left must not pass for the result of this one.
        let old = part.analyzer.map_or(own.clone(), |a| reports_dir.join(a.report));
        // A dangling link is no file yet, and the analyzer would write through it.
        if old.symlink_metadata().is_ok() {
            std::fs::remove_file(&old).map_err(|e| format!("{}: {e}", old.display()))?;
        }
        let name = part.analyzer.map_or("atom", |a| a.name);
        if !crate::shared::screen_in_use() {
            eprintln!("[scan] Analyzing {} ({}) with {name}...", directory.display(), part.name);
        }
        crate::events::progress(|| format!("analyzing {} with {name}", part.name));
        match part.analyzer {
            Some(analyzer) => {
                analyzer.run(&directory, reports_dir)?;
                if analyzer.name == "rusi" {
                    crate::rusi::runner::forget_memory_safety(reports_dir);
                }
            }
            None => match crate::analysis::current::atom_copy().filter(|_| part.directory.is_empty()) {
                Some(copy) => take_copy(copy, &own)?,
                None if prepared.reachables => {
                    bom::atom_gen::generate_with_reachables(source, &own, part.language, all_reports, &reports_dir.join(REACHABLES))?
                }
                None => bom::generate_atom(source, &own, part.language, all_reports).map(drop)?,
            },
        }
        remember();
    }
    if part.analyzer.is_some_and(|a| a.name == "rusi") {
        notes.extend(unsafe_rust(part, &directory, prepared.allow_build));
        remember();
    }
    match part.analyzer {
        Some(analyzer) => {
            let report = analyzer.open_in(reports_dir, &directory)?;
            let report = Opened::Report(match part.directory.as_str() {
                "" => report,
                inside => Box::new(Inside { report, directory: inside.to_string() }),
            });
            Ok((report, notes))
        }
        None => match held {
            Some(held) => Ok((Opened::Atom(held.engine.clone()), notes)),
            None => Ok((Opened::Atom(open_atom(&own, source, engine)?), notes)),
        },
    }
}

/// Look at the unsafe code of a crate where the results of an earlier scan do not have it, and say what
/// was left out.
fn unsafe_rust(part: &Part, directory: &Path, allow_build: bool) -> Option<String> {
    use crate::rusi::runner::{memory_is_compiled, run_memory_safety};
    let crate_name = part.title();
    let known = memory_is_compiled(&part.reports_dir);
    let mut failed = None;
    if allow_build && known != Some(true) {
        if !crate::shared::screen_in_use() {
            eprintln!("[scan] Compiling {} to look at its unsafe code...", directory.display());
        }
        failed = run_memory_safety(directory, &part.reports_dir, true).err();
    }
    if memory_is_compiled(&part.reports_dir).is_none()
        && let Err(e) = run_memory_safety(directory, &part.reports_dir, false)
    {
        return Some(format!("The unsafe code of {crate_name} was not looked at: {e}"));
    }
    match (failed, memory_is_compiled(&part.reports_dir)) {
        (Some(e), _) => Some(format!(
            "Of the unsafe code of {crate_name} only the syntax was looked at, because it could not be compiled: {e}"
        )),
        (None, Some(true)) => None,
        _ => Some(
            "Of unsafe Rust code only the syntax was looked at. With `--allow-build` the compiler shows more, which \
             runs the build scripts and macros of the project."
                .to_string(),
        ),
    }
}

/// The reports of an analyzer in `dir`, by name.
pub(crate) fn results_of(analyzer: &str, dir: &Path) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
    let mut found: Vec<PathBuf> = entries
        .filter(|e| e.file_name().to_string_lossy().starts_with(analyzer))
        .map(|e| e.path())
        .collect();
    found.sort();
    found
}

fn open_atom(atom: &Path, source: &Path, engine: Option<&str>) -> Result<Arc<Mutex<Engine>>, String> {
    let command = Engine::resolve_command(engine)
        .ok_or("the engine was not found; install chennai with its engine, or set CHENNAI_ENGINE")?;
    Ok(crate::pool::atom(atom, Some(&source.to_string_lossy()), &command, &[source])?.0)
}

/// Say which source files the analysis does not have. Returns whether it has all in its language.
pub fn compare_files(ctx: &AgentCtx) -> bool {
    let (Some(root), Some(reports_dir)) = (&ctx.source_root, &ctx.reports_dir) else { return true };
    let Some(analyzed) = files_of(ctx) else { return true };
    let others = "this analysis covers one language, and `chennai scan` covers all";
    let (sentences, own) = files::missing(Path::new(root), Path::new(reports_dir), &analyzed, others);
    ctx.run.lock().unwrap().scan_notes.extend(sentences);
    !own
}

/// [`compare_files`], as sentences that are not kept in the run.
pub fn missing_files(ctx: &AgentCtx) -> Vec<String> {
    let (Some(root), Some(reports_dir)) = (&ctx.source_root, &ctx.reports_dir) else { return Vec::new() };
    let Some(analyzed) = files_of(ctx) else { return Vec::new() };
    let others = "this analysis holds nothing of that language, and `chennai scan` analyzes each language";
    files::missing(Path::new(root), Path::new(reports_dir), &analyzed, others).0
}

/// The files that the open analysis is about, when that is known.
fn files_of(ctx: &AgentCtx) -> Option<Analyzed> {
    let mut analyzed = Analyzed::default();
    if let Some(engine) = &ctx.engine {
        let ask = json!({"kind": "files", "limit": 1_000_000});
        let reply = engine.lock().unwrap().request::<Value>("query", ask).ok()?;
        let rows = reply["rows"].as_array().into_iter().flatten();
        let names = rows.filter_map(|row| row[0]["v"].as_str());
        analyzed.files = names.map(|n| relative_file(ctx.source_root.as_deref(), n)).collect();
        // The atom of a package says nothing about the source files that lie beside the package.
        if !analyzed.files.is_empty() && analyzed.files.iter().all(|file| file.ends_with(".class")) {
            return None;
        }
    } else {
        analyzed.endings.extend(match ctx.backend.as_ref()?.backend_name() {
            "rusi" => &["rs"][..],
            "golem" => &["go"],
            "kosi" => &["kt", "kts"],
            "dosai" => &["cs", "vb"],
            _ => return None,
        });
    }
    Some(analyzed)
}
