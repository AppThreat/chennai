//! What the rules of `chennai scan` say about a change, as remarks.

use super::patch::{self, Kind, Place, Side};
use super::source::Opened;
use super::{By, LeftOut, Remark};
use crate::agent::explain;
use crate::agent::finding::{Finding, Location};
use crate::agent::report::Report;
use crate::findings::{REACHES, plain_title};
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
        super::source::ELSEWHERE.iter().for_each(|name| {
            launch.env_remove(name);
        });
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

/// What is wrong and why it matters, in two sentences.
fn words(finding: &Finding, at: &Place) -> String {
    let title = finding.title.trim_end_matches('.');
    let place = |location: &Location| Some((location.file.trim_start_matches("./").to_string(), location.line?));
    let here = (at.file.clone(), at.line);
    let named = |(file, line): &(String, u32)| match *file == at.file {
        true => format!("line {line}"),
        false => format!("`{file}:{line}`"),
    };
    let said = match (title.strip_prefix(REACHES), place(&finding.source), place(&finding.sink)) {
        (Some(what), Some(source), Some(sink)) if source != sink => {
            let from = if source == here { String::new() } else { format!(" from {}", named(&source)) };
            let to = if sink == here { String::new() } else { format!(" at {}", named(&sink)) };
            format!("Untrusted input{from} reaches {what}{to}")
        }
        _ => title.to_string(),
    };
    let danger = explain::danger(finding);
    let danger = danger.split_once(". ").map_or(danger, |(first, _)| first);
    format!("{said}. {}.", danger.trim_end_matches('.'))
}

/// Mark in the remarks of the rules that know only their line the piece that the model means in a
/// remark on the same one.
pub fn mark_columns(remarks: &mut [Remark], read: &[Remark]) {
    for remark in remarks.iter_mut().filter(|r| r.place.columns.is_none()) {
        let same = |p: &Place| {
            (&p.file, p.side, p.line, p.end_line) == (&remark.place.file, remark.place.side, remark.place.line, remark.place.end_line)
        };
        let columns = read.iter().find(|r| same(&r.place)).and_then(|r| r.place.columns);
        remark.place.columns = columns;
    }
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
        let Some((mut place, code)) = found else {
            // Only what is near the change is worth a word about why it is not in the review.
            if let Some(&(file, line)) = places(finding).first()
                && files.iter().any(|f| f.name == file)
            {
                let why = "no step of it is on a line that the change adds".into();
                left_out.push(LeftOut { place: at(file, line), words: plain_title(&finding.title), why });
            }
            continue;
        };
        place.columns = finding.proof.witness.iter().flat_map(|w| &w.steps)
            .filter(|s| s.file.trim_start_matches("./") == place.file && s.line == Some(place.line))
            .find_map(|s| patch::columns(&code, &s.code));
        let words = words(finding, &place);
        let mut remark = Remark::new(place, code, finding.severity.clone(), words, By::Rules);
        remark.finding = Some(finding.id.clone());
        remark.topic = format!("{} {}", finding.cwe.as_deref().unwrap_or_default(), finding.title);
        out.push(remark);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::finding::Severity;
    use crate::findings::tests::finding;
    use crate::reviews::tests::{PATCH, remark};

    #[test]
    fn a_finding_on_an_added_line_is_two_sentences_on_its_code() {
        let files = patch::parse(PATCH);
        let steps = [("in.py", 3, "request.args"), ("./app.py", 4, "os.system(v)"), ("app.py", 4, "os.system")];
        let new = finding("Untrusted input reaches a shell command", ("app.py", 4), Severity::High, &steps);
        let old = finding("Untrusted input reaches a shell command", ("app.py", 5), Severity::High, &[("app.py", 2, "v")]);
        let mut left_out = Vec::new();
        let made = remarks(vec![new, old], &files, None, &mut left_out);
        assert_eq!((made.len(), left_out.len()), (1, 1));
        assert_eq!(made[0].place.words(), "app.py:4:5");
        assert!(made[0].words.starts_with("Untrusted input from `in.py:3` reaches a shell command. A shell reads"), "{}", made[0].words);
        assert!(made[0].words.ends_with("starts another program."), "{}", made[0].words);
    }

    #[test]
    fn a_rule_that_knows_only_the_line_takes_the_columns_of_the_model() {
        let mut rules = [remark("app.py", 4, "    os.system(v)"), remark("app.py", 5, "    return")];
        let mut read = remark("app.py", 4, "    os.system(v)");
        read.place.columns = Some((5, 14));
        mark_columns(&mut rules, &[read]);
        assert_eq!(rules.map(|r| r.place.columns), [Some((5, 14)), None]);
    }
}
