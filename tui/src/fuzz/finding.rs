//! A confirmed failure as a finding, so that triage, baselines and every export know it.

use super::{Found, Run, State, known, store, words};
use crate::agent::AgentCtx;
use crate::agent::finding::{Confidence, Finding, FindingSet, Location, Origin};
use crate::agent::process_note::ProcessNote;
use crate::agent::proof::{Analyzer, FlowPath, FlowStep, Proof, ProofKind, ProofState};
use crate::agent::audit::{AuditOutcome, StageResult};
use crate::agent::record::{Reproduction, ReproductionMethod, ReproductionState, RunRecord, StageStatus};
use crate::agent::report::{self, ExportFormat, SchemaVersion, View};
use std::path::Path;

pub const ANALYZER: &str = "chennai-fuzz";

/// Where a finding is: in the project. A defect of a package is named at the line that leads there,
/// at the function that is fuzzed, or else at the file that asks for the package.
fn places(project: &Path, run: &Run, found: &Found) -> (Location, Location) {
    let location = |file: &str, line: Option<u32>, tag: &str| Location { file: file.into(), line, tag: Some(tag.into()) };
    // Where a hang is differs from one look to the next, and the finding has to stay the same.
    let own = found.own_place().filter(|p| found.kind != "hang" && project.join(&p.file).is_file());
    let entry = Some(run.file.as_str()).filter(|f| !f.is_empty() && project.join(f).is_file());
    let manifest = || {
        ["go.mod", "Cargo.toml", "package.json", "CMakeLists.txt", "Makefile", "pyproject.toml", "composer.json", "Gemfile.lock", "pom.xml", "build.gradle", "build.gradle.kts", "build.sbt"].into_iter().find(|f| project.join(f).is_file())
    };
    let sink = match (own, entry) {
        (Some(place), _) => location(&place.file, place.line, &found.kind),
        (None, Some(file)) => location(file, run.line, &found.kind),
        (None, None) => location(manifest().unwrap_or(super::spec::FILE), None, &found.kind),
    };
    let source = match entry {
        Some(file) => location(file, run.line, "fuzz-input"),
        None => location(&sink.file, sink.line, "fuzz-input"),
    };
    (source, sink)
}

pub fn remediation(found: &Found) -> String {
    let fix = match found.kind.as_str() {
        "hang" if found.cwe == "CWE-1333" => "Write the expression so that it can match in one way only, or limit the length of what it is given.",
        "hang" => "Make each turn of the loop use up input, or remember what was visited, and stop with an error when it comes back. Where one thing refers to others that refer to others, keep each result and count all steps together: a limit for the depth alone does not bound the work.",
        "check" if found.cwe == "CWE-1321" => "Keep what the input names in a Map or in an object without a prototype, and refuse __proto__, constructor and prototype.",
        "check" if found.cwe == "CWE-78" => "Start the program with a list of arguments and without a shell.",
        "check" if found.cwe == "CWE-88" => "Put -- before arguments from the input, or refuse those that begin with a dash.",
        "check" if found.cwe == "CWE-22" => "Resolve the path and refuse it when it is outside of its folder.",
        "check" if found.cwe == "CWE-918" => "Ask only hosts that are on a list.",
        "check" => "Make the code keep what the harness checks, or correct the harness where it expects too much.",
        "writes" => "Count the bytes while they are written, and stop with an error at a limit for each file and for all of them together. A size that the input declares is no limit.",
        "memory" => "Check a count or a length against the bytes that are left before memory is reserved for it.",
        "lost_result" => "Return an error, or say that the result is incomplete, when a record cannot be read.",
        "difference" => "Decide which result is right, and refuse an input that is not clear.",
        _ if found.cwe == "CWE-674" => "Limit how deep the input can nest.",
        _ => "Check the index, offset or length that the input gives against the bounds of the data, and return an error.",
    };
    let package = found.package().map_or(String::new(), |p| format!(" {}", words::dependency(p)));
    format!("{fix}{package} Keep the input as a regression test.")
}

/// The finding for a confirmed result.
pub fn finding(project: &Path, run: &Run, found: &Found) -> Finding {
    let (source, sink) = places(project, run, found);
    let (again, times) = found.repeated;
    let mut reason = format!("{} in {again} of {times} new processes: {}.", words::capital(words::kind(&found.kind)), found.summary);
    if let Some(package) = found.package() {
        reason.push_str(&format!(" The failing code is in {package}, at {}.", words::where_is(found)));
    }
    reason.push_str(&format!(" {} A harness gave it the input. ", words::effect(found)));
    // The analysis is no proof that this input passes, so the severity stays as it is.
    reason.push_str(&match known::of(&known::known_reach(project), &run.file, &run.function).filter(|_| !run.function.is_empty()) {
        Some(known) => format!("The analysis of the code says of the function: {}. Whether this input gets there unchanged was not shown.", known.how),
        None => "Whether others can send such an input to the project was not shown.".to_string(),
    });
    if found.review.is_none() {
        reason.push_str(" Nobody has tried to disprove it yet.");
    }
    let steps: Vec<FlowStep> = found
        .stack
        .iter()
        .rev()
        .filter(|p| p.package.is_none())
        .map(|p| FlowStep { file: p.file.clone(), line: p.line, method: p.function.clone(), code: String::new() })
        .collect();
    let witness = (!steps.is_empty()).then(|| FlowPath { id: Some(found.id.clone()), steps });
    let input = store::run_folder(project, &run.target, &run.id).join(found.best());
    let input = input.strip_prefix(project).unwrap_or(&input).to_string_lossy().replace('\\', "/");
    let mut finding = Finding {
        id: String::new(),
        fingerprint: String::new(),
        title: words::title(run, found),
        // A harness does not show whether input of others arrives. That is the question of the review.
        severity: words::rated(found),
        cwe: Some(found.cwe.clone()),
        confidence: Confidence::Confirmed,
        asserted: false,
        source,
        sink,
        other_sources: Vec::new(),
        other_sinks: Vec::new(),
        proof: Proof {
            kind: ProofKind::Execution,
            state: ProofState::Proven,
            reference: found.id.clone(),
            reason,
            path_count: 1,
            witness,
            analyzer: Some(Analyzer {
                name: ANALYZER.into(),
                version: Some(env!("CARGO_PKG_VERSION").into()),
                roots: vec![run.target.clone()],
            }),
        },
        sanitizers_checked: Vec::new(),
        grounded_by: Some(format!("the fuzz target {}", run.target)),
        origin: Some(Origin::Fuzz),
        remediation: Some(remediation(found)),
        review: found.review.as_ref().map(super::refute::Review::of_finding),
        reproduction: Some(Reproduction {
            state: ReproductionState::Reproduced,
            reason: format!("the input made the program fail in {again} of {times} new processes, in a container without a network"),
            method: Some(ReproductionMethod::Input),
            runs: Vec::new(),
            image: Some(run.image.clone()),
            command: Some(words::repeat_command(found)),
            files: vec![input],
            output: Some(found.output.chars().take(4000).collect()),
        }),
        rating: None,
        group: None,
        scope: Default::default(),
        triage: None,
        code_digest: None,
    };
    finding.settle(project.to_str());
    finding
}

/// The findings of a run. Two failures at one line with one kind of weakness are one finding.
pub fn all(project: &Path, run: &Run) -> FindingSet {
    let mut set = FindingSet::default();
    for found in run.confirmed() {
        set.add(finding(project, run, found));
    }
    if let Ok(decisions) = crate::agent::triage::Decisions::load(project) {
        crate::agent::triage::apply(&mut set, &[&decisions], project.to_str());
    }
    set
}

/// Keep the confirmed results with the findings of the project, and say them in the events.
pub fn said(project: &Path, run: &Run) -> FindingSet {
    let set = all(project, run);
    let repaired = run.repaired();
    let gone = |f: &serde_json::Value| {
        let id = f["proof"]["reference"].as_str().unwrap_or_default();
        f["origin"] == "fuzz" && repaired.contains(&id)
    };
    if !repaired.is_empty()
        && let Err(why) = crate::agent::state::drop_findings(project, gone)
    {
        eprintln!("[fuzz] The findings that were repaired are still listed: {why}");
    }
    if !set.findings.is_empty()
        && let Err(why) = ProcessNote::save_findings(project.to_str(), None, &set)
    {
        eprintln!("[fuzz] The findings were not kept: {why}");
    }
    crate::events::findings(&set.findings);
    set
}

/// The findings of fuzz runs that are kept with the project.
pub fn kept(project: &Path) -> Vec<Finding> {
    let all = crate::agent::state::all_findings(project).into_iter().filter(|f| f["origin"] == "fuzz");
    all.filter_map(|f| serde_json::from_value(f).ok()).collect()
}

/// Sentences for the coverage of any report of the project: what the latest run of each target tried.
pub fn coverage(project: &Path) -> Vec<String> {
    let mut seen = std::collections::BTreeSet::new();
    let runs = store::runs(project).into_iter().filter(|r| r.state.is_over());
    let latest = runs.filter(|r| seen.insert(r.target.clone())).collect::<Vec<_>>();
    latest
        .iter()
        .map(|run| format!("Fuzzing {}: {}. {} {}", run.target, words::summary(run), words::coverage(run).join(" "), words::NOT_SAFE))
        .collect()
}

/// Write the report of one run into `folder`, with the exports that were asked for.
pub fn write_report(project: &Path, run: &Run, folder: &Path, view: &View, exports: &[ExportFormat]) -> Vec<String> {
    let root = project.to_string_lossy().into_owned();
    let ctx = AgentCtx::without_model(None, None, Some(root.clone()), folder.to_path_buf(), RunRecord::default());
    *ctx.findings.lock().unwrap() = all(project, run);
    let mut notes = vec![format!("Everything but the fuzz target {}: this report is about one fuzz run.", run.target)];
    notes.extend(words::coverage(run));
    notes.push(words::NOT_SAFE.into());
    {
        let mut record = ctx.run.lock().unwrap();
        record.scan_notes = notes;
        let roots = vec![if run.function.is_empty() { run.target.clone() } else { run.function.clone() }];
        record.scanned = vec![(Analyzer { name: ANALYZER.into(), version: Some(env!("CARGO_PKG_VERSION").into()), roots }, None)];
    }
    let (total, confirmed) = {
        let set = ctx.findings.lock().unwrap();
        (set.findings.len(), set.confirmed_count())
    };
    let status = match run.state {
        State::Done if run.covered() => StageStatus::Completed,
        State::Done | State::Failed => StageStatus::Failed,
        _ => StageStatus::Cancelled,
    };
    let outcome = AuditOutcome {
        pipeline: vec!["fuzz".into()],
        stages: vec![StageResult {
            role: "fuzz".into(),
            summary: format!("Changed inputs for {}, and a second look at each that failed; no model and no review.", run.target),
            findings_delta: total,
            completed: status.is_completed(),
            status,
            tokens: 0,
            elapsed_secs: run.seconds as f64,
        }],
        total_findings: total,
        confirmed_findings: confirmed,
    };
    let document = report::render(SchemaVersion::V2, &ctx, "fuzz", Some(&root), Some(&outcome));
    report::write_files(&document, folder, Some(&root), view, exports)
}
