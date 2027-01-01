//! The report of a run: the `chennai.audit.v2` document, and the files written from it.
//!
//! One document is built per run. `--json` prints it, `report.json` holds it, and the Markdown
//! forms and the exports are rendered from it, so `chennai report` can render them again from
//! the file alone. It is described by `docs/schema/chennai.audit.v2.schema.json`. Every string
//! in it has passed [`redact_value`]. The `chennai.audit.v1` rendering is kept for consumers of
//! the old shape.

use super::AgentCtx;
use crate::evidence::TransitionItem;
use super::audit::{AuditOutcome, DEFAULT_PIPELINE, StageResult};
use super::coverage::{self, Coverage, CoveredStage};
use super::export::{self, RootComponent};
use super::finding::{regrade_record, Finding, FindingSet, RunProfile, Severity};
use super::markdown;
use super::proof::{Analyzer, ProofState};
use super::record::{ChangeInfo, CheckedPath, Group, Scope, ThreatModelInfo};
use super::redact::redact_value;
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::Write;
use super::seal;
use super::triage::TriageState;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// The only schema [`Report::parse`] reads.
pub const SCHEMA: &str = "chennai.audit.v2";

/// A `report.json` larger than this is not read.
const MAX_REPORT_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum SchemaVersion {
    V1,
    V2,
}

/// A file written beside the report with `--export`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ExportFormat {
    Sarif,
    Vdr,
    Advisory,
    /// One page with the findings, their code and what was not assessed.
    Html,
}

/// What `chennai report` renders.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ReportFormat {
    Short,
    Detailed,
    Sarif,
    Vdr,
    Advisory,
    /// One page with the findings, their code and what was not assessed.
    Html,
}

impl From<ExportFormat> for ReportFormat {
    fn from(format: ExportFormat) -> Self {
        match format {
            ExportFormat::Sarif => ReportFormat::Sarif,
            ExportFormat::Vdr => ReportFormat::Vdr,
            ExportFormat::Advisory => ReportFormat::Advisory,
            ExportFormat::Html => ReportFormat::Html,
        }
    }
}

/// The least severity that `--min-severity` keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum MinSeverity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl From<MinSeverity> for Severity {
    fn from(minimum: MinSeverity) -> Self {
        match minimum {
            MinSeverity::Critical => Severity::Critical,
            MinSeverity::High => Severity::High,
            MinSeverity::Medium => Severity::Medium,
            MinSeverity::Low => Severity::Low,
            MinSeverity::Info => Severity::Info,
        }
    }
}

/// What the command line asked of this process's reports.
#[derive(Debug, Clone, Default)]
pub struct ReportSettings {
    /// The path that was analyzed, as the document names it.
    pub path: Option<String>,
    pub min_severity: Option<Severity>,
    pub exports: Vec<ExportFormat>,
}

/// Set how the reports of the project of this thread are written, once before the run.
pub fn configure(settings: ReportSettings) {
    if let Some(context) = crate::shared::context::current() {
        context.set_report_settings(settings);
    }
}

pub fn settings() -> ReportSettings {
    crate::shared::context::current().map(|c| c.report_settings()).unwrap_or_default()
}

/// What a rendering leaves out.
#[derive(Debug, Clone, Default)]
pub struct View {
    pub min_severity: Option<Severity>,
    /// Show findings that are not asserted in the short form. The long form always does.
    pub include_low_value: bool,
}

/// The findings a rendering shows, and those it leaves out.
pub struct Selection<'a> {
    pub shown: Vec<&'a Finding>,
    pub below_minimum: usize,
    pub not_asserted: Vec<&'a Finding>,
}

pub fn select<'a>(findings: &'a [Finding], view: &View, unasserted: bool) -> Selection<'a> {
    let mut selection = Selection { shown: Vec::new(), below_minimum: 0, not_asserted: Vec::new() };
    for finding in findings {
        if !finding.asserted && !unasserted {
            selection.not_asserted.push(finding);
        } else if view.min_severity.as_ref().is_some_and(|minimum| finding.severity > *minimum) {
            selection.below_minimum += 1;
        } else {
            selection.shown.push(finding);
        }
    }
    selection
}

/// One sentence for each reason that findings are left out.
pub fn hidden_lines(selection: &Selection<'_>, view: &View) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(minimum) = &view.min_severity
        && selection.below_minimum > 0
    {
        lines.push(format!(
            "{} finding(s) below the minimum severity {minimum:?} are hidden.",
            selection.below_minimum
        ));
    }
    if !selection.not_asserted.is_empty() {
        let set_aside = [TriageState::Dismissed, TriageState::Postponed, TriageState::Baseline].map(|state| {
            let is = |f: &&&Finding| f.set_aside() && f.triage.as_ref().is_some_and(|t| t.state == state);
            (state.words(), selection.not_asserted.iter().filter(is).count())
        });
        let reasons = [
            ("outside the change", None),
            ("in dependencies", None),
            ("refuted by review", None),
            ("matched only by a pattern", Some(ProofState::Matched)),
            ("refuted", Some(ProofState::Refuted)),
            ("mismatch", Some(ProofState::Mismatch)),
            ("error", Some(ProofState::Error)),
            ("not assessed", Some(ProofState::NotAssessed)),
            ("proven", Some(ProofState::Proven)),
        ];
        let by_review = Finding::refuted;
        let counts: Vec<String> = set_aside
            .iter()
            .filter(|(_, count)| *count > 0)
            .map(|(name, count)| format!("{count} {name}"))
            .chain(reasons
            .iter()
            .filter_map(|(name, state)| {
                let count = selection
                    .not_asserted
                    .iter()
                    .filter(|f| !f.set_aside())
                    .filter(|f| match (f.scope, *name) {
                        (Scope::OutsideChange, name) => name == "outside the change",
                        (Scope::Dependency, name) => name == "in dependencies",
                        (Scope::Project, "refuted by review") => by_review(f),
                        (Scope::Project, _) => !by_review(f) && Some(f.proof.state) == *state,
                    })
                    .count();
                (count > 0).then(|| format!("{count} {name}"))
            }))
            .collect();
        lines.push(format!(
            "{} finding(s) not asserted and hidden ({}).",
            selection.not_asserted.len(),
            counts.join(", ")
        ));
    }
    lines
}

// ---------------------------------------------------------------------------
// The document
// ---------------------------------------------------------------------------

/// The parts of a `chennai.audit.v2` document that the renderings read.
#[derive(Debug, Clone, Deserialize)]
pub struct Report {
    pub tool: Tool,
    #[serde(default)]
    pub path: Option<String>,
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub groups: Vec<Group>,
    #[serde(default)]
    pub threat_model: Option<ThreatModelInfo>,
    #[serde(default)]
    pub coverage: Coverage,
    /// Paths with a check or a change by the project's own code, which nobody may have judged.
    #[serde(default)]
    pub checked_paths: Vec<CheckedPath>,
    /// Set when the run was limited to a change.
    #[serde(default)]
    pub change: Option<ChangeInfo>,
    /// Set when the user gave the audit an objective, which can be about a part of the project.
    #[serde(default)]
    pub objective: Option<String>,
    /// The move to post-quantum cryptography. `None` when nothing looked for cryptography.
    #[serde(default)]
    pub post_quantum: Option<Vec<TransitionItem>>,
}

/// Give the findings of an earlier chennai the state they have now, and count them again.
fn regrade(document: &mut Value) {
    let Some(findings) = document["findings"].as_array_mut() else { return };
    let before = findings.clone();
    findings.iter_mut().for_each(regrade_record);
    if *findings == before {
        return;
    }
    let count = |test: &dyn Fn(&Value) -> bool| findings.iter().filter(|f| test(f)).count();
    let states = ["proven", "matched", "refuted", "mismatch", "error", "not_assessed"];
    let by_state: serde_json::Map<String, Value> =
        states.iter().map(|s| ((*s).to_string(), count(&|f| f["proof"]["state"] == *s).into())).collect();
    let asserted = count(&|f| f["asserted"] == true);
    let confirmed = count(&|f| f["asserted"] == true && f["confidence"] == "Confirmed");
    if let Some(totals) = document.get_mut("totals") {
        totals["asserted"] = asserted.into();
        totals["confirmed"] = confirmed.into();
        totals["by_state"] = by_state.into();
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Tool {
    pub version: String,
}

impl Report {
    /// Read a document, refusing anything but `chennai.audit.v2`.
    pub fn parse(document: Value) -> Result<Report, String> {
        match document.get("schema").and_then(Value::as_str) {
            Some(SCHEMA) => {}
            Some(other) => {
                return Err(format!(
                    "the schema is \"{}\", and only {SCHEMA} is read",
                    markdown::visible(&markdown::clip(other, 80))
                ));
            }
            None => {
                return Err(format!(
                    "there is no \"schema\" field, so this is not a {SCHEMA} document (the \
                     report.json of an earlier chennai had another shape; run the audit again)"
                ));
            }
        }
        let mut document = document;
        regrade(&mut document);
        let recorded = document.get("coverage").is_some();
        let mut report: Report =
            serde_json::from_value(document).map_err(|e| format!("malformed {SCHEMA}: {e}"))?;
        // Ids and fingerprints name files and match findings, so their form is checked.
        let hex = |s: &str, prefix: &str, len: usize| {
            s.strip_prefix(prefix)
                .is_some_and(|h| h.len() == len && h.bytes().all(|b| b.is_ascii_hexdigit()))
        };
        if let Some(bad) = report
            .findings
            .iter()
            .find(|f| !hex(&f.id, "F-", 16) || !hex(&f.fingerprint, "v1:", 32))
        {
            return Err(format!(
                "malformed {SCHEMA}: a finding has the id \"{}\" or a fingerprint in another form",
                markdown::visible(&markdown::clip(&bad.id, 40))
            ));
        }
        if !recorded {
            report.coverage.not_assessed =
                vec!["The document records no coverage.".to_string()];
        }
        Ok(report)
    }

    /// Read `report.json` from a file.
    pub fn read(path: &Path) -> Result<(Report, Value), String> {
        let fail = |e: String| format!("{}: {e}", path.display());
        let metadata = std::fs::metadata(path).map_err(|e| fail(e.to_string()))?;
        if !metadata.is_file() || metadata.len() > MAX_REPORT_BYTES {
            return Err(fail("not a report file, or larger than 64 MiB".into()));
        }
        let text = std::fs::read_to_string(path).map_err(|e| fail(e.to_string()))?;
        let mut document: Value =
            serde_json::from_str(&text).map_err(|e| fail(format!("not JSON: {e}")))?;
        redact_value(&mut document);
        regrade(&mut document);
        let report = Report::parse(document.clone()).map_err(fail)?;
        Ok((report, document))
    }

    #[cfg(test)]
    pub fn of_findings(findings: Vec<Finding>) -> Report {
        Report {
            tool: Tool::default(),
            path: None,
            findings,
            groups: Vec::new(),
            threat_model: None,
            coverage: Coverage::default(),
            checked_paths: Vec::new(),
            change: None,
            objective: None,
            post_quantum: None,
        }
    }
}

/// Render the run held by `ctx`. `outcome` is the audit pipeline's; the other modes take their
/// stages from the run profile.
pub fn render(
    schema: SchemaVersion,
    ctx: &AgentCtx,
    mode: &str,
    path: Option<&str>,
    outcome: Option<&AuditOutcome>,
) -> Value {
    // Asked before the locks below are taken: both answers come from the analyzers.
    let loaded = loaded_analyzers(ctx);
    let languages = languages(ctx);
    let findings = ctx.findings.lock().unwrap();
    let profile = ctx.run_profile.lock().unwrap();
    let run = ctx.run.lock().unwrap();
    let evidence = run.evidence.as_deref();
    let (pipeline, stages) = match outcome {
        Some(o) => (o.pipeline.clone(), o.stages.clone()),
        None => profile_stages(&profile),
    };
    let mut document = match schema {
        SchemaVersion::V2 => {
            let analyzers = analyzers(&findings, loaded);
            let covered = |role: &str, status| CoveredStage { name: role.to_string(), status };
            let mut coverage = coverage::assess(coverage::Run {
                pipeline: if outcome.is_some() { &pipeline } else { &[] },
                // The coordinator of a run without a pipeline can fail too.
                stages: match outcome {
                    Some(o) => o.stages.iter().map(|s| covered(&s.role, s.status)).collect(),
                    None => profile
                        .segments
                        .iter()
                        .filter(|s| s.label != "audit-driver")
                        .map(|s| covered(&s.label, s.status))
                        .collect(),
                },
                // The audit of a saved BOM has no code to run the other stages on.
                default_stages: if outcome.is_some() && mode == "audit" && !(evidence.is_some() && ctx.source_root.is_none()) {
                    if run.change.is_some() { super::audit::CHANGE_PIPELINE } else { DEFAULT_PIPELINE }
                } else {
                    &[]
                },
                analyzers: &analyzers,
                languages,
                findings: &findings.findings,
                threat_model: run.threat_model.as_ref(),
                roles_left_out: run.roles_left_out.as_deref(),
            });
            coverage.not_assessed.extend(run.scan_notes.iter().cloned());
            coverage.read_in_part = run.read_in_part.iter().cloned().collect();
            // What the sandbox kept from an analyzer can be missing from the findings.
            let refused = crate::shared::sandbox::refusals();
            coverage.complete &= refused.is_empty();
            coverage.not_assessed.extend(crate::shared::sandbox::sentences(&refused));
            coverage.not_assessed.extend(evidence.map(|e| e.gaps()).unwrap_or_default());
            if let Some(change) = &run.change {
                coverage.not_assessed.push(format!(
                    "Code that the change since {} does not touch: this run looked only at the change.",
                    change.info.since
                ));
            }
            let mut document = json!({
                "schema": "chennai.audit.v2",
                "tool": {"name": "chennai", "version": env!("CARGO_PKG_VERSION")},
                "mode": mode,
                "path": path,
                "pipeline": pipeline,
                "analyzers": analyzers,
                "coverage": coverage,
                "findings": findings.findings,
                "groups": run.groups,
                "threat_model": run.threat_model,
                "change": run.change.as_ref().map(|c| &c.info),
                "evidence": evidence.map(|e| e.sources()),
                "post_quantum": evidence.and_then(|e| e.transition()),
                "totals": totals(&findings),
                "stages": stages,
                "profile": profile.to_json(),
            });
            // Left out when there is none, so that other documents do not change.
            if !run.checked_paths.is_empty() {
                document["checked_paths"] = json!(run.checked_paths);
            }
            if let Some(objective) = &run.objective {
                document["objective"] = json!(objective);
            }
            document
        }
        SchemaVersion::V1 => {
            let old: Vec<Value> = findings.findings.iter().map(v1_finding).collect();
            let mut document = json!({
                "schema": "chennai.audit.v1",
                "mode": mode,
                "pipeline": pipeline,
                "findings": {
                    "findings": old,
                    "total": findings.findings.len(),
                    "confirmed": findings.confirmed_count(),
                },
                "totals": {
                    "findings": findings.findings.len(),
                    "confirmed": findings.confirmed_count(),
                },
                "stages": stages,
                "profile": profile.to_json(),
            });
            if outcome.is_some() {
                document["path"] = json!(path);
            }
            document
        }
    };
    redact_value(&mut document);
    document
}

/// The analyzers this run has loaded, with their version and starting points where they give
/// them without a finding to check.
fn loaded_analyzers(ctx: &AgentCtx) -> Vec<Analyzer> {
    let plain = |name: &str| Analyzer { name: name.into(), version: None, roots: Vec::new() };
    let mut loaded: Vec<Analyzer> = ctx.engine.iter().map(|_| plain("atom")).collect();
    if let Some(backend) = &ctx.backend {
        loaded.push(backend.analyzer());
    }
    for (analyzer, _) in &ctx.run.lock().unwrap().scanned {
        // Two parts in one language differ in where they start.
        match loaded.iter_mut().find(|l| (&l.name, &l.version) == (&analyzer.name, &analyzer.version)) {
            Some(known) => known.roots.extend(analyzer.roots.iter().filter(|r| !known.roots.contains(r)).cloned().collect::<Vec<_>>()),
            None => loaded.push(analyzer.clone()),
        }
    }
    if loaded.is_empty()
        && let Some(evidence) = &ctx.run.lock().unwrap().evidence
    {
        // The records of a saved BOM are all there is to check a claim with.
        let mut records: Vec<Analyzer> = evidence.records.iter().map(|r| r.analyzer()).collect();
        records.sort_by(|a, b| (&a.name, &a.version).cmp(&(&b.name, &b.version)));
        records.dedup();
        loaded = records;
    }
    loaded
}

fn languages(ctx: &AgentCtx) -> Vec<String> {
    let mut languages = Vec::new();
    if let Some(engine) = &ctx.engine
        && let Ok(mut engine) = engine.lock()
        && let Ok(summary) = engine.request::<crate::model::Summary>("summary", json!({}))
        && !summary.language.is_empty()
    {
        languages.push(summary.language.to_ascii_lowercase());
    }
    if let Some(language) =
        ctx.backend.as_deref().and_then(|b| coverage::backend_language(b.backend_name()))
    {
        languages.push(language.to_string());
    }
    for language in ctx.run.lock().unwrap().scanned.iter().filter_map(|(_, language)| language.as_ref()) {
        if !languages.contains(language) {
            languages.push(language.clone());
        }
    }
    languages
}

/// The analyzer that is open in `ctx` and the language it is about.
pub fn loaded(ctx: &AgentCtx) -> Option<(Analyzer, Option<String>)> {
    loaded_analyzers(ctx).into_iter().next().map(|analyzer| (analyzer, languages(ctx).into_iter().next()))
}

/// The sub-agents of a run without a fixed pipeline. The segments of the coordinator and the
/// flat loop are not stages.
fn profile_stages(profile: &RunProfile) -> (Vec<String>, Vec<StageResult>) {
    let stages: Vec<StageResult> = profile
        .segments
        .iter()
        .filter(|s| !matches!(s.label.as_str(), "orchestrator" | "audit-driver" | "single"))
        .map(|s| StageResult {
            role: s.label.clone(),
            summary: String::new(),
            findings_delta: s.findings_delta,
            completed: s.status.is_completed(),
            status: s.status,
            tokens: s.tokens.total_tokens(),
            elapsed_secs: s.elapsed.as_secs_f64(),
        })
        .collect();
    (stages.iter().map(|s| s.role.clone()).collect(), stages)
}

/// The analyzers behind the proofs, and those loaded that no proof names.
fn analyzers(findings: &FindingSet, loaded: Vec<Analyzer>) -> Vec<Analyzer> {
    let mut all: Vec<Analyzer> = Vec::new();
    for used in findings.findings.iter().filter_map(|f| f.proof.analyzer.as_ref()) {
        match all.iter_mut().find(|a| a.name == used.name && a.version == used.version) {
            Some(known) => known.roots.extend(used.roots.iter().cloned()),
            None => all.push(used.clone()),
        }
    }
    for analyzer in loaded {
        match all.iter_mut().find(|a| a.name == analyzer.name) {
            Some(known) => known.roots.extend(analyzer.roots),
            None => all.push(analyzer),
        }
    }
    for analyzer in &mut all {
        analyzer.roots.sort();
        analyzer.roots.dedup();
    }
    all.sort_by(|a, b| (&a.name, &a.version).cmp(&(&b.name, &b.version)));
    all
}

fn totals(findings: &FindingSet) -> Value {
    let all = &findings.findings;
    let in_state = |state| all.iter().filter(|f| f.proof.state == state).count();
    json!({
        "findings": all.len(),
        "asserted": all.iter().filter(|f| f.asserted).count(),
        "confirmed": findings.confirmed_count(),
        "by_state": {
            "proven": in_state(ProofState::Proven),
            "matched": in_state(ProofState::Matched),
            "refuted": in_state(ProofState::Refuted),
            "mismatch": in_state(ProofState::Mismatch),
            "error": in_state(ProofState::Error),
            "not_assessed": in_state(ProofState::NotAssessed),
        },
    })
}

fn v1_finding(f: &Finding) -> Value {
    let proven = f.proof.state == ProofState::Proven;
    json!({
        "id": f.id,
        "title": f.title,
        "severity": f.severity,
        "cwe": f.cwe,
        "confidence": f.confidence,
        "source": f.source,
        "sink": f.sink,
        "proof": {
            "expr": f.proof.reference,
            "path_count": f.proof.path_count,
            "verified": proven,
        },
        "reachable": proven,
        "sanitizers_checked": f.sanitizers_checked,
        "grounded_by": f.grounded_by,
        "remediation": f.remediation,
    })
}


// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

/// The names that a report and its exports get, apart from the drafts of advisories.
pub const FILE_NAMES: [&str; 6] =
    ["report.json", "report.md", "report.detailed.md", "report.sarif", "report.vdr.json", "report.html"];

/// Render one format as file names and contents. Only the advisory form gives a number of files
/// other than one. `source` is the directory of the project, for the code in the HTML form.
pub fn render_files(
    report: &Report,
    format: ReportFormat,
    view: &View,
    root: Option<&RootComponent>,
    source: Option<&str>,
) -> Result<Vec<(String, String)>, String> {
    let json = |value: Value| {
        serde_json::to_string_pretty(&value).map_err(|e| format!("serialize: {e}"))
    };
    Ok(match format {
        ReportFormat::Short => vec![("report.md".into(), markdown::short(report, view))],
        ReportFormat::Detailed => {
            vec![("report.detailed.md".into(), markdown::detailed(report, view))]
        }
        ReportFormat::Sarif => {
            vec![("report.sarif".into(), json(export::sarif::render(report, view))?)]
        }
        ReportFormat::Vdr => {
            let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            vec![("report.vdr.json".into(), json(export::vdr::render(report, view, root, &now))?)]
        }
        ReportFormat::Advisory => export::advisory::render(report, view, root),
        ReportFormat::Html => vec![("report.html".into(), export::html::render(report, view, source))],
    })
}

/// Write `report.json`, both Markdown forms and the requested exports into `dir`, and say what
/// was written and what was left out. A file that cannot be written is reported and does not
/// stop the others.
pub fn write_files(
    document: &Value,
    dir: &Path,
    source_root: Option<&str>,
    view: &View,
    exports: &[ExportFormat],
) -> Vec<String> {
    crate::events::covers_everything(document["coverage"]["complete"] != false);
    let mut messages = Vec::new();
    if let Err(e) = std::fs::create_dir_all(dir) {
        return vec![format!("No report was written: {}: {e}", dir.display())];
    }
    let mut files = Vec::new();
    match serde_json::to_string_pretty(document) {
        Ok(text) => files.push(("report.json".to_string(), text)),
        Err(e) => messages.push(format!("report.json was not written: {e}")),
    }
    match Report::parse(document.clone()) {
        Ok(report) => {
            let formats = [ReportFormat::Short, ReportFormat::Detailed]
                .into_iter()
                .chain(exports.iter().map(|e| ReportFormat::from(*e)));
            let root = exports.iter().any(|e| matches!(e, ExportFormat::Vdr | ExportFormat::Advisory)).then(|| {
                export::root_component(&[Some(dir), source_root.map(Path::new)])
            });
            for format in formats {
                match render_files(&report, format, view, root.as_ref().and_then(Option::as_ref), source_root) {
                    Ok(rendered) => files.extend(rendered),
                    Err(e) => messages.push(format!("{format:?} was not written: {e}")),
                }
            }
            let selection = select(&report.findings, view, false);
            if view.min_severity.is_some() || !exports.is_empty() {
                messages.extend(hidden_lines(&selection, view));
            }
            if !report.coverage.complete {
                messages.push("The run is incomplete; see Coverage in report.md.".into());
            }
        }
        Err(e) => messages.push(format!("Only report.json was written: {e}")),
    }
    for (name, content) in &files {
        let path = dir.join(name);
        // Decisions about findings are taken from a report only when chennai wrote it.
        let written = match name.as_str() {
            "report.json" => seal::write_sealed(&path, content),
            _ => write_file(&path, content),
        };
        if let Err(e) = written {
            messages.push(format!("{name} was not written: {e}"));
        }
    }
    messages.push(format!("Reports are in {}", dir.display()));
    messages
}

/// Write beside the target and rename, so that a link planted at the name in the analyzed
/// project is replaced instead of followed.
pub fn write_file(path: &Path, content: &str) -> std::io::Result<()> {
    static WRITTEN: AtomicU64 = AtomicU64::new(0);
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    // One for each write, so that two threads do not write into the same file.
    let number = WRITTEN.fetch_add(1, Ordering::Relaxed);
    let temporary = path.with_file_name(format!(".{name}.{}x{number}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&temporary);
    let result = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .and_then(|mut file| file.write_all(content.as_bytes()))
        .and_then(|()| std::fs::rename(&temporary, path));
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

/// `chennai report`: render a `report.json` again. Returns the text for stdout and the notes for
/// stderr. The HTML form has the code of the project in `source`, or else of the project that `input` is
/// in when chennai wrote it for this user.
pub fn rerender(
    input: &Path,
    source: Option<&Path>,
    format: ReportFormat,
    output: Option<&Path>,
    view: &View,
) -> Result<(String, Vec<String>), String> {
    let (report, _) = Report::read(input)?;
    let beside = input.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let root = export::root_component(&[Some(beside)]);
    let real = input.canonicalize().map_err(|e| format!("{}: {e}", input.display()))?;
    let named = |part: Option<&Path>, name: &str| part.and_then(Path::file_name).is_some_and(|n| n == name);
    // The reports of one file lie two folders deeper.
    let of_file = named(real.ancestors().nth(2), crate::session::layout::FILES);
    let mut above = real.ancestors().skip(if of_file { 3 } else { 1 });
    let in_project = named(above.next(), "chennai-reports") && named(above.next(), ".chen");
    let own = above.next().filter(|_| in_project).map(Path::to_path_buf);
    // A report below a state root outside of its project names the project too.
    let own = crate::shared::places::project_of_state(&real).or(own).filter(|_| !seal::is_foreign(&real));
    let project = source.map(Path::to_path_buf).or(own).map(|p| p.to_string_lossy().into_owned());
    let files = render_files(&report, format, view, root.as_ref(), project.as_deref())?;
    let unasserted = matches!(format, ReportFormat::Detailed)
        || (matches!(format, ReportFormat::Short | ReportFormat::Html) && view.include_low_value);
    let mut notes = hidden_lines(&select(&report.findings, view, unasserted), view);
    if format == ReportFormat::Html && project.is_none() {
        notes.push("The page has only the code of the report. Name the project with --source for more of it.".into());
    }
    if files.is_empty() {
        notes.push("No confirmed finding, so there is no advisory draft.".into());
    }
    let Some(output) = output else {
        let text: Vec<String> = files.into_iter().map(|(_, content)| content).collect();
        return Ok((text.join("\n"), notes));
    };
    let ends_in_separator = output.to_string_lossy().ends_with(std::path::is_separator);
    let directory = output.is_dir() || ends_in_separator || format == ReportFormat::Advisory;
    let fail = |path: &Path, e: std::io::Error| format!("{}: {e}", path.display());
    if directory {
        std::fs::create_dir_all(output).map_err(|e| fail(output, e))?;
    }
    for (name, content) in files {
        let path: PathBuf = if directory { output.join(name) } else { output.to_path_buf() };
        write_file(&path, &content).map_err(|e| fail(&path, e))?;
        notes.push(format!("Wrote {}", path.display()));
    }
    Ok((String::new(), notes))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::agent::finding::Confidence;
    use crate::agent::record::StageStatus;
    use crate::agent::finding::{LedgerDelta, Location, OtherSink, ProfileSegment, Severity, TokenLedger};
    use crate::agent::proof::{FlowPath, FlowStep, Proof, ProofKind};
    use crate::agent::provider::{EventSink, LlmProvider, ProviderError, TurnRequest, TurnResult};
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};

    struct NoProvider;

    impl LlmProvider for NoProvider {
        fn stream_turn(
            &self,
            _req: &TurnRequest,
            _sink: &mut dyn EventSink,
        ) -> Result<TurnResult, ProviderError> {
            unreachable!("rendering a report does not call the model")
        }
    }

    /// A run with one finding in each proof state and one sub-agent.
    fn run() -> AgentCtx {
        let states = [
            ProofState::Proven,
            ProofState::Refuted,
            ProofState::Mismatch,
            ProofState::Error,
            ProofState::NotAssessed,
            ProofState::Matched,
        ];
        let mut findings = FindingSet::new();
        for (line, state) in (1..).zip(states) {
            let file = format!("app{line}.py");
            let location = Location { file: file.clone(), line: Some(line), tag: None };
            let mut proof =
                Proof::without_witness(ProofKind::Dataflow, state, "atom.flows", "why", None);
            if state == ProofState::Proven {
                let step = FlowStep { file: file.clone(), line: Some(line), ..Default::default() };
                proof.witness = Some(FlowPath { id: None, steps: vec![step.clone(), step] });
                proof.path_count = 1;
                proof.analyzer = Some(Analyzer {
                    name: "atom".into(),
                    version: None,
                    roots: vec!["framework-input".into()],
                });
            }
            if state == ProofState::Matched {
                proof.kind = ProofKind::Evidence;
                proof.analyzer = Some(Analyzer { name: "chennai".into(), version: None, roots: Vec::new() });
            }
            let mut finding = Finding {
                id: String::new(),
                fingerprint: String::new(),
                title: format!("finding {line}"),
                severity: Severity::High,
                cwe: Some("CWE-89".into()),
                confidence: Confidence::Confirmed,
                asserted: false,
                source: location.clone(),
                sink: location,
                other_sources: Vec::new(),
                other_sinks: vec![OtherSink { file, line: None, tag: None, state }],
                proof,
                sanitizers_checked: vec![],
                grounded_by: None,
                origin: None,
                remediation: None,
                review: None,
                reproduction: None,
                rating: None,
                group: None,
                scope: Default::default(),
                triage: None,
                code_digest: None,
            };
            finding.settle(None);
            findings.add(finding);
        }
        let mut profile = RunProfile::new();
        profile.push_segment(ProfileSegment {
            label: "recon".into(),
            tokens: LedgerDelta { input: 1, output: 2, cache_read: 3, turns: 1 },
            elapsed: std::time::Duration::from_secs(1),
            turns: 1,
            findings_delta: 5,
            status: StageStatus::Completed,
        });
        AgentCtx {
            provider: std::sync::Arc::new(NoProvider),
            engine: None,
            backend: None,
            source_root: None,
            reports_dir: None,
            system_prompt: String::new(),
            max_tokens: 1,
            no_thinking: true,
            effort: String::new(),
            allowed_tools: None,
            orchestrate: false,
            cancel: Arc::new(AtomicBool::new(false)),
            debug_logger: None,
            findings: Arc::new(Mutex::new(findings)),
            token_ledger: Arc::new(Mutex::new(TokenLedger::default())),
            process_note: Arc::new(Mutex::new(Default::default())),
            note: None,
            run_profile: Arc::new(Mutex::new(profile)),
            run: Default::default(),
            max_subagents: 1,
            turn_budget: 1,
            token_budget: 1,
            fuzz: false,
        }
    }

    fn schema() -> jsonschema::Validator {
        let text = include_str!("../../../docs/schema/chennai.audit.v2.schema.json");
        jsonschema::validator_for(&serde_json::from_str(text).unwrap()).unwrap()
    }

    pub fn assert_valid(document: &Value) {
        let errors: Vec<String> = schema()
            .iter_errors(document)
            .map(|e| format!("{}: {e}", e.instance_path()))
            .collect();
        assert!(errors.is_empty(), "{errors:?}");
    }

    #[test]
    fn a_report_that_called_a_match_proven_is_read_as_matched() {
        let ctx = run();
        let mut document = render(SchemaVersion::V2, &ctx, "audit", Some("/p"), None);
        // As an earlier chennai wrote the finding of a rule whose guess it was not sure of.
        let findings = document["findings"].as_array_mut().unwrap();
        let old = findings.iter_mut().find(|f| f["proof"]["state"] == "matched").unwrap();
        old["proof"]["state"] = json!("proven");
        old["confidence"] = json!("Low");
        old["asserted"] = json!(true);
        let fingerprint = old["fingerprint"].clone();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("report.json");
        std::fs::write(&file, document.to_string()).unwrap();

        let (report, read) = Report::read(&file).unwrap();
        let found = report.findings.iter().find(|f| f.fingerprint == fingerprint.as_str().unwrap()).unwrap();
        assert_eq!((found.proof.state, found.asserted), (ProofState::Matched, false));
        assert_eq!(read["totals"]["by_state"]["matched"], 1);
        assert_eq!(read["totals"]["by_state"]["proven"], 1);
        assert_valid(&read);
        let v1 = v1_finding(found);
        assert_eq!((&v1["reachable"], &v1["proof"]["verified"]), (&json!(false), &json!(false)));
    }

    #[test]
    fn a_document_with_checked_paths_matches_the_schema_and_is_read_again() {
        let ctx = run();
        let without = render(SchemaVersion::V2, &ctx, "audit", Some("/p"), None);
        assert!(without.get("checked_paths").is_none());
        ctx.run.lock().unwrap().checked_paths = vec![
            CheckedPath { file: "a.py".into(), line: Some(3), check: "startswith".into(), check_file: Some("a.py".into()),
                check_line: Some(2), rule: "path-traversal".into(), cwe: "CWE-22".into(), reported: false },
            CheckedPath { file: "b.py".into(), line: None, check: "1 check".into(), check_file: None, check_line: None,
                rule: "ssrf".into(), cwe: "CWE-918".into(), reported: true },
        ];
        let document = render(SchemaVersion::V2, &ctx, "audit", Some("/p"), None);
        assert_valid(&document);
        let report = Report::parse(document).unwrap();
        assert_eq!(report.checked_paths, ctx.run.lock().unwrap().checked_paths);
        assert!(Report::parse(without).unwrap().checked_paths.is_empty());
    }

    #[test]
    fn v2_documents_match_the_schema() {
        let ctx = run();
        let outcome = AuditOutcome {
            pipeline: vec!["recon".into()],
            stages: profile_stages(&ctx.run_profile.lock().unwrap()).1,
            total_findings: 6,
            confirmed_findings: 1,
        };
        let audit = render(SchemaVersion::V2, &ctx, "audit", Some("/p"), Some(&outcome));
        assert_valid(&audit);
        assert_valid(&render(SchemaVersion::V2, &ctx, "orchestrate", Some("/p"), None));
        assert_valid(&render(SchemaVersion::V2, &ctx, "single", None, None));

        assert_eq!(audit["findings"].as_array().unwrap().len(), 6);
        assert_eq!(audit["pipeline"], json!(["recon"]));
        assert_eq!(
            audit["analyzers"],
            json!([
                {"name": "atom", "version": null, "roots": ["framework-input"]},
                {"name": "chennai", "version": null, "roots": []},
            ])
        );
        assert_eq!(
            audit["totals"],
            json!({
                "findings": 6, "asserted": 4, "confirmed": 1,
                "by_state": {"proven": 1, "matched": 1, "refuted": 1, "mismatch": 1, "error": 1, "not_assessed": 1},
            })
        );
    }

    #[test]
    fn a_proven_finding_that_the_refuter_rejected_is_valid_and_not_asserted() {
        use crate::agent::record::{RefutationGround, Review, Verdict};
        let ctx = run();
        {
            let mut findings = ctx.findings.lock().unwrap();
            let proven =
                findings.findings.iter_mut().find(|f| f.proof.state == ProofState::Proven).unwrap();
            proven.apply_review(Review {
                verdict: Verdict::Refuted,
                ground: Some(RefutationGround::Sanitized),
                reason: "The value is escaped first.".into(),
                citations: vec![proven.sink.clone()],
                check: Some(crate::agent::record::GroundCheck::verified("shown")),
            });
        }
        let mut document = render(SchemaVersion::V2, &ctx, "single", None, None);
        assert_valid(&document);
        assert_eq!(document["totals"]["confirmed"], 0);
        let findings = document["findings"].as_array_mut().unwrap();
        let refuted = findings.iter_mut().find(|f| f["proof"]["state"] == "proven").unwrap();
        assert_eq!(refuted["asserted"], false);
        refuted["asserted"] = json!(true);
        assert!(!schema().is_valid(&document));
    }

    #[test]
    fn a_finding_with_an_unverified_refutation_stays_in_every_report() {
        use crate::agent::record::{GroundCheck, RefutationGround, Review, Verdict};
        let ctx = run();
        let before = render(SchemaVersion::V2, &ctx, "single", None, None);
        for finding in &mut ctx.findings.lock().unwrap().findings {
            finding.apply_review(Review {
                verdict: Verdict::Refuted,
                ground: Some(RefutationGround::Sanitized),
                reason: "The value is escaped first.".into(),
                citations: vec![finding.sink.clone()],
                check: Some(GroundCheck::unverified("`escape(x)` does not show that the value is safe")),
            });
        }
        let mut document = render(SchemaVersion::V2, &ctx, "single", None, None);
        assert_valid(&document);
        // Which is what `--fail-on` counts.
        assert_eq!(document["totals"], before["totals"]);

        let report = Report::parse(document.clone()).unwrap();
        let proven = report.findings.iter().find(|f| f.proof.state == ProofState::Proven).unwrap();
        assert!(proven.asserted && proven.disputed());
        let text = ctx.findings.lock().unwrap().render_markdown();
        assert!(text.contains(&proven.title) && text.contains("not verified"), "{text}");

        // A report of an earlier chennai, where any refutation dismissed the finding.
        for finding in document["findings"].as_array_mut().unwrap() {
            finding["review"].as_object_mut().unwrap().remove("check");
            finding["asserted"] = json!(false);
            finding["confidence"] = json!("Low");
        }
        assert_valid(&document);
        let report = Report::parse(document).unwrap();
        let proven = report.findings.iter().find(|f| f.proof.state == ProofState::Proven).unwrap();
        assert!(proven.asserted && proven.disputed(), "{proven:?}");
    }

    #[test]
    fn the_schema_rejects_what_chennai_does_not_write() {
        let document = render(SchemaVersion::V2, &run(), "single", None, None);
        let proven = document["findings"]
            .as_array()
            .unwrap()
            .iter()
            .position(|f| f["proof"]["state"] == "proven")
            .unwrap();
        let mut unknown_key = document.clone();
        unknown_key["findings"][proven]["reachable"] = json!(true);
        let mut unproven_confirmed = document.clone();
        unproven_confirmed["findings"][proven]["proof"]["state"] = json!("not_assessed");
        for bad in [unknown_key, unproven_confirmed] {
            assert!(!schema().is_valid(&bad));
        }
    }

    #[test]
    fn v1_keeps_the_old_keys() {
        let ctx = run();
        let keys = |v: &Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
        let single = render(SchemaVersion::V1, &ctx, "single", Some("/p"), None);
        assert_eq!(single["schema"], "chennai.audit.v1");
        assert_eq!(keys(&single), ["findings", "mode", "pipeline", "profile", "schema", "stages", "totals"]);
        assert_eq!(keys(&single["findings"]), ["confirmed", "findings", "total"]);
        assert_eq!(keys(&single["totals"]), ["confirmed", "findings"]);
        for finding in single["findings"]["findings"].as_array().unwrap() {
            assert_eq!(
                keys(finding),
                ["confidence", "cwe", "grounded_by", "id", "proof", "reachable", "remediation",
                 "sanitizers_checked", "severity", "sink", "source", "title"]
            );
            assert_eq!(keys(&finding["proof"]), ["expr", "path_count", "verified"]);
            assert_eq!(finding["reachable"], finding["proof"]["verified"]);
        }
        let proven = single["findings"]["findings"].as_array().unwrap().iter();
        assert_eq!(proven.filter(|f| f["reachable"] == true).count(), 1);

        let outcome = AuditOutcome {
            pipeline: vec![],
            stages: vec![],
            total_findings: 6,
            confirmed_findings: 1,
        };
        let audit = render(SchemaVersion::V1, &ctx, "audit", Some("/p"), Some(&outcome));
        assert_eq!(audit["path"], "/p");
    }

    fn outcome(stages: &[(&str, StageStatus)]) -> AuditOutcome {
        AuditOutcome {
            pipeline: stages.iter().map(|s| s.0.to_string()).collect(),
            stages: stages
                .iter()
                .map(|(role, status)| StageResult {
                    role: role.to_string(),
                    summary: String::new(),
                    findings_delta: 0,
                    completed: status.is_completed(),
                    status: *status,
                    tokens: 0,
                    elapsed_secs: 0.0,
                })
                .collect(),
            total_findings: 0,
            confirmed_findings: 0,
        }
    }

    /// A loaded backend that can prove nothing.
    #[derive(Clone)]
    struct Loaded;

    impl crate::shared::backend::Backend for Loaded {
        fn summary(&self) -> String {
            String::new()
        }
        fn query(&self, _: &str, _: Option<&str>, _: usize) -> String {
            String::new()
        }
        fn backend_name(&self) -> &'static str {
            "rusi"
        }
        fn tool_definitions(&self) -> Vec<Value> {
            vec![]
        }
        fn system_prompt(
            &self,
            _: &str,
            _: Option<&str>,
            _: Option<&str>,
            _: Option<&str>,
        ) -> String {
            String::new()
        }
        fn clone_box(&self) -> Box<dyn crate::shared::backend::Backend> {
            Box::new(Loaded)
        }
    }

    fn empty_run() -> AgentCtx {
        let mut ctx = run();
        ctx.findings = Arc::new(Mutex::new(FindingSet::new()));
        ctx.backend = Some(Box::new(Loaded));
        ctx
    }

    #[test]
    fn coverage_follows_the_stages_and_the_analyzer() {
        use StageStatus::{Completed, Failed, Refused};
        let ctx = empty_run();
        let done = outcome(&[("recon", Completed), ("reporter", Completed)]);
        let document = render(SchemaVersion::V2, &ctx, "audit", Some("/p"), Some(&done));
        assert_valid(&document);
        assert_eq!(document["coverage"]["complete"], true);
        assert_eq!(document["coverage"]["languages"], json!(["rust"]));
        assert_eq!(document["analyzers"][0]["name"], "rusi");
        let not_assessed = document["coverage"]["not_assessed"].to_string();
        assert!(not_assessed.contains("did not include the stage \\\"taint-prover"));

        for status in [Failed, Refused] {
            let broken = outcome(&[("recon", Completed), ("reporter", status)]);
            let document = render(SchemaVersion::V2, &ctx, "audit", Some("/p"), Some(&broken));
            assert_valid(&document);
            assert_eq!(document["coverage"]["complete"], false, "{status:?}");
        }
        let mut without = empty_run();
        without.backend = None;
        let document = render(SchemaVersion::V2, &without, "audit", None, Some(&done));
        assert_eq!(document["coverage"]["complete"], false);
    }

    #[test]
    fn report_files_are_written_without_findings_and_match_the_document() {
        let ctx = empty_run();
        let broken = outcome(&[("recon", StageStatus::Refused)]);
        let document = render(SchemaVersion::V2, &ctx, "audit", Some("/p"), Some(&broken));
        let dir = tempfile::tempdir().unwrap();
        let reports = dir.path().join("reports");
        let exports = [ExportFormat::Sarif, ExportFormat::Vdr, ExportFormat::Advisory];
        let messages = write_files(&document, &reports, None, &View::default(), &exports);
        assert!(messages.iter().any(|m| m.contains("incomplete")), "{messages:?}");

        let read = |name: &str| std::fs::read_to_string(reports.join(name)).unwrap();
        assert_eq!(serde_json::from_str::<Value>(&read("report.json")).unwrap(), document);
        for name in ["report.md", "report.detailed.md"] {
            assert!(read(name).starts_with("# Security report (incomplete run)"), "{name}");
        }
        read("report.sarif");
        read("report.vdr.json");
        let mut names: Vec<_> = std::fs::read_dir(&reports)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(
            names,
            ["report.detailed.md", "report.json", "report.json.seal", "report.md", "report.sarif", "report.vdr.json"]
        );

        let (again, notes) =
            rerender(&reports.join("report.json"), None, ReportFormat::Short, None, &View::default())
                .unwrap();
        assert_eq!(again, read("report.md"));
        assert!(notes.is_empty(), "{notes:?}");
        let out = dir.path().join("out/x.sarif");
        std::fs::create_dir(dir.path().join("out")).unwrap();
        rerender(&reports.join("report.json"), None, ReportFormat::Sarif, Some(&out), &View::default())
            .unwrap();
        assert_eq!(std::fs::read_to_string(out).unwrap(), read("report.sarif"));
    }

    #[cfg(unix)]
    #[test]
    fn a_link_planted_at_a_report_name_is_replaced_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("elsewhere");
        std::fs::write(&target, "keep").unwrap();
        let link = dir.path().join("report.md");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        write_file(&link, "report").unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        assert_eq!(std::fs::read_to_string(&link).unwrap(), "report");
    }

    #[test]
    fn secrets_leave_no_output_and_fingerprints_stay() {
        let ctx = run();
        let fingerprints: Vec<String> = {
            let mut findings = ctx.findings.lock().unwrap();
            for f in &mut findings.findings {
                f.proof.reason = "connects to postgres://app:Sup3rS3cret@db/x".into();
                if let Some(witness) = &mut f.proof.witness {
                    witness.steps[0].code = "password = \"Sup3rS3cret\"".into();
                }
            }
            findings.findings.iter().map(|f| f.fingerprint.clone()).collect()
        };
        for schema in [SchemaVersion::V1, SchemaVersion::V2] {
            let document = render(schema, &ctx, "single", None, None);
            assert!(!document.to_string().contains("Sup3rS3cret"), "{document}");
        }
        let document = render(SchemaVersion::V2, &ctx, "single", None, None);
        assert_valid(&document);
        let kept: Vec<&str> = document["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["fingerprint"].as_str().unwrap())
            .collect();
        assert_eq!(kept, fingerprints);
        let dir = tempfile::tempdir().unwrap();
        let exports = [ExportFormat::Sarif, ExportFormat::Vdr, ExportFormat::Advisory];
        write_files(&document, dir.path(), None, &View::default(), &exports);
        for entry in std::fs::read_dir(dir.path()).unwrap() {
            let path = entry.unwrap().path();
            let text = std::fs::read_to_string(&path).unwrap();
            assert!(!text.contains("Sup3rS3cret"), "{}", path.display());
        }
    }

    #[test]
    fn other_documents_are_refused_with_the_reason() {
        for (document, reason) in [
            (json!({"schema": "chennai.audit.v1", "findings": []}), "chennai.audit.v1"),
            (json!({"findings": [], "total": 0, "confirmed": 0}), "no \"schema\" field"),
            (json!({"schema": "chennai.audit.v2"}), "malformed"),
        ] {
            let error = Report::parse(document).unwrap_err();
            assert!(error.contains(reason), "{error}");
        }
        // An id names a file of the advisory export.
        let mut document = render(SchemaVersion::V2, &run(), "single", None, None);
        document["findings"][0]["id"] = json!("F-../../../etc/x");
        assert!(Report::parse(document).unwrap_err().contains("another form"));
    }

    /// A provider that fails, or ends its answer for the given reason.
    struct Ends(Option<&'static str>);

    impl LlmProvider for Ends {
        fn stream_turn(
            &self,
            _req: &TurnRequest,
            _sink: &mut dyn EventSink,
        ) -> Result<TurnResult, ProviderError> {
            match self.0 {
                Some(reason) => Ok(TurnResult {
                    content: vec![],
                    stop_reason: reason.into(),
                    usage: None,
                }),
                None => Err(ProviderError::Protocol("broken".into())),
            }
        }
    }

    fn written(dir: &Path) -> Value {
        let text = std::fs::read_to_string(dir.join("report.json")).unwrap();
        serde_json::from_str(&text).unwrap()
    }

    #[test]
    fn a_run_whose_model_fails_or_refuses_does_not_read_as_clean() {
        for (reason, orchestrate) in
            [(None, false), (Some("refusal"), false), (None, true), (Some("max_tokens"), true)]
        {
            let mut ctx = empty_run();
            ctx.run_profile = Default::default();
            ctx.provider = std::sync::Arc::new(Ends(reason));
            ctx.orchestrate = orchestrate;
            let dir = tempfile::tempdir().unwrap();
            let result = crate::agent::run_headless(&ctx, "audit", Some(dir.path()), false);
            assert_eq!(result.is_err(), reason.is_none());
            let document = written(dir.path());
            assert_valid(&document);
            assert_eq!(document["coverage"]["complete"], false, "{reason:?} {orchestrate}");
            assert_eq!(document["findings"], json!([]));
            let markdown = std::fs::read_to_string(dir.path().join("report.md")).unwrap();
            assert!(markdown.starts_with("# Security report (incomplete run)"), "{markdown}");
        }
    }

    #[test]
    fn an_audit_writes_the_document_it_prints() {
        for (reason, complete) in [("end_turn", true), ("refusal", false)] {
            let mut ctx = empty_run();
            ctx.run_profile = Default::default();
            ctx.provider = std::sync::Arc::new(Ends(Some(reason)));
            let dir = tempfile::tempdir().unwrap();
            let pipeline = ["recon".to_string(), "reporter".to_string()];
            let outcome = crate::agent::audit::run_audit(
                &ctx,
                None,
                Some(&pipeline),
                Some(dir.path()),
                None,
                false,
                false,
            )
            .unwrap();
            let printed = render(SchemaVersion::V2, &ctx, "audit", None, Some(&outcome));
            assert_eq!(written(dir.path()), printed);
            assert_eq!(printed["coverage"]["complete"], complete, "{reason}");
        }
    }
}
