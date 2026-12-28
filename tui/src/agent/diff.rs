//! `chennai diff`: what changed between two `report.json` files, by fingerprint.
//!
//! A finding that the new report no longer has is "no longer reported" when the new run is complete
//! and had every stage of the old one, and read the files of the finding as a whole. Otherwise it
//! is "not seen": what would have found it again may not have run or not have read the code. Neither is called fixed, since a model can miss what it found before.

use super::finding::{Finding, Severity};
use super::markdown::{inline, review_words, visible};
use super::report::Report;
use serde::Serialize;
use std::collections::BTreeMap;

pub const SCHEMA: &str = "chennai.diff.v1";

#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    pub id: String,
    pub fingerprint: String,
    pub title: String,
    pub severity: Severity,
    pub asserted: bool,
    pub file: String,
    pub line: Option<u32>,
    /// What differs from the old report, for a changed finding.
    pub changes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Diff {
    pub schema: &'static str,
    /// Whether the new run assessed everything it set out to.
    pub new_complete: bool,
    pub notes: Vec<String>,
    pub new: Vec<Entry>,
    /// Gone from a complete run with the same stages. Whether the code was fixed is for a person
    /// to check.
    pub no_longer_reported: Vec<Entry>,
    pub not_seen: Vec<Entry>,
    pub changed: Vec<Entry>,
    pub unchanged: Vec<Entry>,
    /// Asserted findings that the old report did not have, or had and did not assert.
    pub newly_asserted: usize,
}

fn entry(f: &Finding, changes: Vec<String>) -> Entry {
    Entry {
        id: f.id.clone(),
        fingerprint: f.fingerprint.clone(),
        title: f.title.clone(),
        severity: f.severity.clone(),
        asserted: f.asserted,
        file: f.sink.file.clone(),
        line: f.sink.line,
        changes,
    }
}

fn changes(old: &Finding, new: &Finding) -> Vec<String> {
    let mut out = Vec::new();
    let mut differ = |name: &str, a: String, b: String| {
        if a != b {
            out.push(format!("{name}: {a} -> {b}"));
        }
    };
    differ("severity", format!("{:?}", old.severity), format!("{:?}", new.severity));
    differ("confidence", format!("{:?}", old.confidence), format!("{:?}", new.confidence));
    let asserted = |f: &Finding| if f.asserted { "asserted" } else { "not asserted" }.to_string();
    differ("state", asserted(old), asserted(new));
    differ("proof", old.proof.state.words().into(), new.proof.state.words().into());
    differ("review", review_words(old), review_words(new));
    let reproduction = |f: &Finding| {
        super::markdown::reproduction_words(f).to_string()
    };
    differ("reproduction", reproduction(old), reproduction(new));
    out
}

/// The files that the path of a finding goes through.
fn places(f: &Finding) -> impl Iterator<Item = &str> {
    let steps = f.proof.witness.iter().flat_map(|w| w.steps.iter().map(|s| s.file.as_str()));
    let sources = std::iter::once(&f.source).chain(&f.other_sources).map(|l| l.file.as_str());
    let sinks = std::iter::once(f.sink.file.as_str()).chain(f.other_sinks.iter().map(|s| s.file.as_str()));
    sources.chain(sinks).chain(steps)
}

pub fn diff(old: &Report, new: &Report) -> Diff {
    let by_fingerprint = |report: &'_ Report| -> BTreeMap<String, Finding> {
        report.findings.iter().map(|f| (f.fingerprint.clone(), f.clone())).collect()
    };
    let (before, after) = (by_fingerprint(old), by_fingerprint(new));
    // A run about a change says nothing about the findings elsewhere.
    // Neither does one with an objective of its own, unless the old one had the same.
    let narrower = new.objective.is_some() && new.objective != old.objective;
    let complete = new.coverage.complete && new.change.is_none() && !narrower;
    let mut diff = Diff {
        schema: SCHEMA,
        new_complete: new.coverage.complete,
        notes: Vec::new(),
        new: Vec::new(),
        no_longer_reported: Vec::new(),
        not_seen: Vec::new(),
        changed: Vec::new(),
        unchanged: Vec::new(),
        newly_asserted: 0,
    };
    if let Some(change) = &new.change {
        diff.notes.push(format!(
            "The new run looked only at the change since {}, so findings elsewhere are not seen.",
            change.since
        ));
    }
    if narrower {
        diff.notes.push(
            "The new run had an objective of its own, so what lies outside of it is not seen.".to_string(),
        );
    }
    if !new.coverage.complete {
        diff.notes.push(
            "The new run is incomplete, so a finding it does not have may still exist.".to_string(),
        );
    }
    if old.path != new.path {
        diff.notes.push("The two reports name different paths.".to_string());
    }
    let stages = |r: &Report| {
        let mut names: Vec<&str> = r.coverage.stages.iter().map(|s| s.name.as_str()).collect();
        names.sort_unstable();
        names.join(", ")
    };
    let covers_old = old.coverage.stages.iter()
        .all(|s| new.coverage.stages.iter().any(|n| n.name == s.name));
    if stages(old) != stages(new) {
        diff.notes.push("The two runs did not have the same stages.".to_string());
    }

    for (fingerprint, finding) in &after {
        match before.get(fingerprint) {
            None => {
                diff.newly_asserted += usize::from(finding.asserted);
                diff.new.push(entry(finding, Vec::new()));
            }
            Some(known) => {
                diff.newly_asserted += usize::from(finding.asserted && !known.asserted);
                let changed = changes(known, finding);
                if changed.is_empty() {
                    diff.unchanged.push(entry(finding, changed));
                } else {
                    diff.changed.push(entry(finding, changed));
                }
            }
        }
    }
    let partial = &new.coverage.read_in_part;
    let mut unread = 0;
    for (fingerprint, finding) in &before {
        if !after.contains_key(fingerprint) {
            let in_part = places(finding).any(|file| partial.iter().any(|p| p == file));
            unread += usize::from(in_part);
            let gone = if complete && covers_old && !in_part {
                &mut diff.no_longer_reported
            } else {
                &mut diff.not_seen
            };
            gone.push(entry(finding, Vec::new()));
        }
    }
    if unread > 0 {
        diff.notes.push(format!(
            "{unread} finding(s) that the new report does not have are in files that were read only in part."
        ));
    }
    for list in
        [&mut diff.new, &mut diff.no_longer_reported, &mut diff.not_seen, &mut diff.changed, &mut diff.unchanged]
    {
        list.sort_by(|a, b| (&a.severity, &a.fingerprint).cmp(&(&b.severity, &b.fingerprint)));
    }
    diff
}

/// What the reader of a comparison is told about the findings that are gone from the new run.
pub const NO_LONGER_REPORTED: &str = "The new run is complete and had every stage of the old one. \
    Whether the code was fixed is for a person to check.";
pub const NOT_SEEN: &str = "The stage that would have found these again may not have run, or the \
    code was read only in part, so they may still be there.";

impl Diff {
    /// The sections in the order in which they are listed, with their names.
    pub fn sections(&self) -> [(&'static str, &[Entry]); 5] {
        [
            ("New", &self.new),
            ("Changed", &self.changed),
            ("No longer reported", &self.no_longer_reported),
            ("Not seen", &self.not_seen),
            ("Unchanged", &self.unchanged),
        ]
    }

    /// For a Markdown file. Nothing of a finding can start a line, a link or a tag of its own.
    pub fn render_markdown(&self) -> String {
        let mut out = "# Comparison\n".to_string();
        for note in &self.notes {
            out.push_str(&format!("\n_{}_\n", inline(note)));
        }
        for (name, entries) in self.sections() {
            out.push_str(&format!("\n## {name} ({})\n", entries.len()));
            let said = match name {
                "No longer reported" => Some(NO_LONGER_REPORTED),
                "Not seen" => Some(NOT_SEEN),
                _ => None,
            };
            if let Some(said) = said.filter(|_| !entries.is_empty()) {
                out.push_str(&format!("\n{said}\n"));
            }
            if !entries.is_empty() {
                out.push('\n');
            }
            for e in entries {
                let line = e.line.map(|n| format!(":{n}")).unwrap_or_default();
                let asserted = if e.asserted { "" } else { " (not asserted)" };
                out.push_str(&format!(
                    "- **{:?}** {}{asserted}, {}{line} ({})\n",
                    e.severity,
                    inline(&e.title),
                    inline(&e.file),
                    inline(&e.id)
                ));
                for change in &e.changes {
                    out.push_str(&format!("  - {}\n", inline(change)));
                }
            }
        }
        out
    }

    /// For a terminal.
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        for note in &self.notes {
            out.push_str(&format!("Note: {note}\n"));
        }
        let sections = [
            ("New", &self.new),
            ("No longer reported", &self.no_longer_reported),
            ("Not seen", &self.not_seen),
            ("Changed", &self.changed),
            ("Unchanged", &self.unchanged),
        ];
        for (name, entries) in sections {
            out.push_str(&format!("{name}: {}\n", entries.len()));
            for e in entries {
                let line = e.line.map(|n| format!(":{n}")).unwrap_or_default();
                let asserted = if e.asserted { "" } else { " (not asserted)" };
                let text = format!(
                    "{} {:?} {}{line} {}{asserted}",
                    e.id, e.severity, e.file, e.title
                );
                // One line each, whatever a title or a file name holds.
                out.push_str(&format!("  {}\n", visible(&text).replace('\n', " ")));
                for change in &e.changes {
                    out.push_str(&format!("    {}\n", visible(change).replace('\n', " ")));
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::export::tests::{finding, report};
    use crate::agent::proof::ProofState;

    #[test]
    fn a_gone_finding_is_not_seen_unless_the_run_covers_the_old_one() {
        let kept = finding("kept", "a.py", 1, ProofState::Proven);
        let gone = finding("gone", "b.py", 2, ProofState::Proven);
        let added = finding("added", "c.py", 3, ProofState::Proven);
        let old = report(vec![kept.clone(), gone], true);

        let complete = diff(&old, &report(vec![kept.clone(), added.clone()], true));
        assert_eq!((complete.no_longer_reported.len(), complete.not_seen.len()), (1, 0));
        assert_eq!((complete.new.len(), complete.unchanged.len()), (1, 1));
        assert_eq!(complete.newly_asserted, 1);

        let partial = diff(&old, &report(vec![kept, added], false));
        assert_eq!((partial.no_longer_reported.len(), partial.not_seen.len()), (0, 1));
        assert!(partial.render_text().contains("Not seen: 1\n"));
        assert!(partial.notes[0].contains("incomplete"), "{:?}", partial.notes);

        let mut shorter = report(vec![], true);
        shorter.coverage.stages.clear();
        let shorter = diff(&old, &shorter);
        assert_eq!((shorter.no_longer_reported.len(), shorter.not_seen.len()), (0, 2));
    }

    #[test]
    fn a_run_about_a_change_says_nothing_about_other_findings() {
        let old = report(vec![finding("elsewhere", "b.py", 2, ProofState::Proven)], true);
        let mut new = report(vec![], true);
        new.change = Some(crate::agent::record::ChangeInfo {
            since: "origin/main".into(),
            base: "0".repeat(40),
            files: vec!["a.py".into()],
        });
        let diff = diff(&old, &new);
        assert_eq!((diff.no_longer_reported.len(), diff.not_seen.len()), (0, 1));
        assert!(diff.notes[0].contains("since origin/main"), "{:?}", diff.notes);
    }

    #[test]
    fn a_run_with_an_objective_says_nothing_about_what_lies_outside() {
        let mut old = report(vec![finding("elsewhere", "b.py", 2, ProofState::Proven)], true);
        let mut new = report(vec![], true);
        new.objective = Some("Look at the login".into());
        let narrow = diff(&old, &new);
        assert_eq!((narrow.no_longer_reported.len(), narrow.not_seen.len()), (0, 1));
        assert!(narrow.notes[0].contains("objective"), "{:?}", narrow.notes);
        old.objective = new.objective.clone();
        assert_eq!(diff(&old, &new).no_longer_reported.len(), 1);
    }

    #[test]
    fn severity_and_state_changes_are_listed() {
        let mut before = finding("t", "a.py", 1, ProofState::Refuted);
        before.asserted = false;
        let mut after = finding("renamed", "a.py", 1, ProofState::Proven);
        after.severity = Severity::Critical;
        after.fingerprint = before.fingerprint.clone();

        let diff = diff(&report(vec![before], true), &report(vec![after], true));
        assert_eq!(diff.changed.len(), 1);
        let changes = diff.changed[0].changes.join("; ");
        assert!(changes.contains("severity: High -> Critical"), "{changes}");
        assert!(changes.contains("state: not asserted -> asserted"), "{changes}");
        assert!(changes.contains("proof: refuted"), "{changes}");
        assert_eq!(diff.newly_asserted, 1);
    }

    #[test]
    fn the_markdown_of_a_comparison_has_every_section_and_no_markup_of_a_finding() {
        let kept = finding("kept", "a.py", 1, ProofState::Proven);
        let gone = finding("gone", "b.py", 2, ProofState::Proven);
        let added = finding("<img src=x>\n## [click](http://evil)", "c`.py", 3, ProofState::Proven);
        let old = report(vec![kept.clone(), gone], true);
        let text = diff(&old, &report(vec![kept, added], true)).render_markdown();
        for heading in ["## New (1)", "## Changed (0)", "## No longer reported (1)", "## Not seen (0)", "## Unchanged (1)"] {
            assert!(text.contains(heading), "{heading} in {text}");
        }
        assert!(text.contains("for a person to check"), "{text}");
        assert!(!text.replace("\\<", "").contains("<img") && !text.contains("\n## [") && !text.contains("[click](") && !text.contains("http://evil"), "{text}");
        assert!(!text.to_lowercase().contains("fixed:"), "{text}");
    }

    #[test]
    fn a_report_of_another_version_is_read_or_says_why_not() {
        let dir = tempfile::tempdir().unwrap();
        let read = |document: serde_json::Value| {
            let path = dir.path().join("report.json");
            std::fs::write(&path, document.to_string()).unwrap();
            Report::read(&path).map(|(report, _)| report.findings.len())
        };
        let tool = serde_json::json!({"name": "chennai", "version": "9.0.0"});
        let newer = serde_json::json!({"schema": "chennai.audit.v2", "tool": tool, "findings": [], "added_later": 1});
        assert_eq!(read(newer), Ok(0));
        let older = serde_json::json!({"findings": [], "total": 0});
        assert!(read(older).unwrap_err().contains("no \"schema\" field"));
        let other = serde_json::json!({"schema": "chennai.audit.v3", "findings": []});
        assert!(read(other).unwrap_err().contains("only chennai.audit.v2 is read"));
    }

    #[test]
    fn titles_cannot_write_lines_of_their_own() {
        let nasty = finding("x\nFixed: 99\u{1b}[2J", "a.py", 1, ProofState::Proven);
        let text = diff(&report(vec![], true), &report(vec![nasty], true)).render_text();
        assert!(!text.contains("\nFixed: 99") && !text.contains('\u{1b}'), "{text}");
    }

    #[test]
    fn a_finding_in_a_file_that_was_read_only_in_part_is_not_seen() {
        use crate::compare::tests::a;
        let old = Report::of_findings(vec![a("One", 1, Severity::High), a("Two", 2, Severity::High)]);
        let mut new = Report::of_findings(Vec::new());
        new.coverage.complete = true;
        let mut document = serde_json::to_value(&new.coverage).unwrap();
        document["read_in_part"] = serde_json::json!(["One.py"]);
        new.coverage = serde_json::from_value(document).unwrap();
        let diff = diff(&old, &new);
        let titles = |list: &[Entry]| list.iter().map(|e| e.title.clone()).collect::<Vec<_>>();
        assert_eq!((titles(&diff.not_seen), titles(&diff.no_longer_reported)), (vec!["One".into()], vec!["Two".into()]));
    }
}
