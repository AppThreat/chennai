//! What the rules of `chennai scan` say about a change, as remarks.

use super::patch::{self, Kind, Place, Side};
use super::source::Opened;
use super::{By, LeftOut, Remark};
use crate::agent::explain;
use crate::agent::finding::Finding;
use crate::agent::report::Report;
use crate::findings::plain_title;
use crate::shared::run::{self, Errors, Launch};
use std::path::Path;
use std::process::Stdio;

/// The findings of a scan of the files of `opened`, by a chennai of its own: it names the project
/// that it works on, and ends what it started.
///
/// The second value says what the scan did not look at.
pub fn scan(program: &Path, opened: &Opened) -> Result<(Vec<Finding>, Option<String>), String> {
    let reports = run::temp_dir("review-scan").map_err(|e| e.to_string())?;
    let mode = clap::ValueEnum::to_possible_value(&crate::shared::sandbox::mode()).map(|m| m.get_name().to_string());
    let mut launch = Launch::itself(program);
    launch.args(["--sandbox", mode.as_deref().unwrap_or("off"), "scan"]).arg(&opened.root);
    launch.arg("--reports-dir").arg(reports.path());
    if !opened.in_place {
        // A change could bring a threat model that sets its own findings aside.
        let none = reports.path().join("no-threat-model.md");
        std::fs::write(&none, "").map_err(|e| e.to_string())?;
        launch.arg("--threat-model").arg(none);
    }
    let output = launch.stdout(Stdio::null()).stderr(Errors::Piped).output().map_err(|e| e.to_string())?;
    let errors = String::from_utf8_lossy(&output.stderr);
    let said = errors.lines().find_map(|l| l.strip_prefix("error: ")).map(crate::agent::markdown::visible);
    match Report::read(&reports.path().join("report.json")) {
        Ok((report, _)) if output.status.success() => Ok((report.findings, None)),
        // A part of the project was lost, and the report has the rest.
        Ok((report, _)) if !report.findings.is_empty() => Ok((report.findings, said)),
        _ => Err(said.unwrap_or_else(|| "the scan gave no report".into())),
    }
}

/// The places of a finding, that of the weakness first.
fn places(finding: &Finding) -> Vec<(&str, u32)> {
    let steps = finding.proof.witness.iter().flat_map(|w| &w.steps).map(|s| (s.file.as_str(), s.line));
    [(finding.sink.file.as_str(), finding.sink.line), (finding.source.file.as_str(), finding.source.line)]
        .into_iter()
        .chain(finding.other_sinks.iter().map(|s| (s.file.as_str(), s.line)))
        .chain(steps)
        .filter_map(|(file, line)| Some((file.trim_start_matches("./"), line?)))
        .collect()
}

/// What is wrong and why it matters, in two or three sentences.
fn words(finding: &Finding, at: &Place) -> String {
    let title = plain_title(&finding.title);
    let mut out = title.trim_end_matches('.').to_string();
    let source = finding.source.line.map(|line| (finding.source.file.trim_start_matches("./"), line));
    let sink = finding.sink.line.map(|line| (finding.sink.file.trim_start_matches("./"), line));
    match (source, sink) {
        (Some((file, line)), Some(sink)) if (file, line) != sink => {
            let here = |place: (&str, u32)| place == (at.file.as_str(), at.line);
            let named = |(file, line): (&str, u32)| if file == at.file { format!("line {line}") } else { format!("`{file}:{line}`") };
            if here(sink) {
                out.push_str(&format!(". The value comes from {}", named((file, line))));
            } else if here((file, line)) {
                out.push_str(&format!(". The value arrives at {}", named(sink)));
            } else {
                out.push_str(&format!(". The value comes from {} and arrives at {}", named((file, line)), named(sink)));
            }
        }
        _ => {}
    }
    out.push_str(". ");
    out.push_str(explain::danger(finding));
    out
}

/// The findings that the change brings in: those with a place on a line that it adds. Without a
/// change, all of them.
pub fn remarks(findings: Vec<Finding>, files: &[patch::File], root: Option<&Path>, left_out: &mut Vec<LeftOut>) -> Vec<Remark> {
    let mut out = Vec::new();
    for finding in findings.iter().filter(|f| f.asserted) {
        let at = |file: &str, line| Place { file: file.into(), side: Side::New, line, end_line: line, columns: None };
        let found = match root {
            Some(root) => places(finding).first().map(|&(file, line)| {
                let code = crate::findings::read_code(root, file).ok();
                let code = code.and_then(|c| c.into_iter().nth(line.saturating_sub(1) as usize));
                (at(file, line), code.unwrap_or_default())
            }),
            None => places(finding).into_iter().find_map(|(file, line)| {
                let found = files.iter().find(|f| f.name == file)?.line(Side::New, line)?;
                (found.kind == Kind::Added).then(|| (at(file, line), found.text.clone()))
            }),
        };
        let Some((place, code)) = found else {
            // Only what is near the change is worth a word about why it is not in the review.
            if let Some(&(file, line)) = places(finding).first()
                && files.iter().any(|f| f.name == file)
            {
                let why = "no step of it is on a line that the change adds".into();
                left_out.push(LeftOut { place: at(file, line), words: plain_title(&finding.title), why });
            }
            continue;
        };
        let words = words(finding, &place);
        let mut remark = Remark::new(place, code, finding.severity.clone(), words, By::Rules);
        remark.finding = Some(finding.id.clone());
        remark.topic = format!("{} {}", finding.cwe.as_deref().unwrap_or_default(), finding.title);
        out.push(remark);
    }
    out
}
