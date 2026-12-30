//! The words of the findings view.

use super::{Findings, Progress};
use crate::agent::finding::Severity;
use crate::views::wrap;

/// The lead of the title of every finding about a data flow.
pub(crate) const REACHES: &str = "Untrusted input reaches ";

/// The title without the words that the findings about data flows share, for a list in which the
/// rest is what tells them apart.
pub fn short_title(title: &str) -> String {
    title.strip_prefix(REACHES).map_or_else(|| title.to_string(), |rest| format!("\u{2192} {rest}"))
}

/// [`short_title`] for a list that is read as text: without the arrow, beginning with a capital.
pub fn plain_title(title: &str) -> String {
    let rest = title.strip_prefix(REACHES).unwrap_or(title);
    let mut letters = rest.chars();
    letters.next().map(|first| first.to_uppercase().chain(letters).collect()).unwrap_or_default()
}

/// The severity in four letters.
pub fn severity_mark(severity: &Severity) -> &'static str {
    match severity {
        Severity::Critical => "CRIT",
        Severity::High => "HIGH",
        Severity::Medium => "MED ",
        Severity::Low => "LOW ",
        Severity::Info => "INFO",
    }
}

/// What the view says when there is no finding to show, as lines of at most `width` characters.
pub fn without_findings(findings: &Findings, width: usize) -> Vec<String> {
    let analyzer = &findings.analyzer;
    let looked = if analyzer == "blint" {
        "blint does not follow values through a binary, so they only use the weaknesses that it reports.".into()
    } else {
        format!(
            "They follow the data flows that {analyzer} lists, and look for untrusted input that reaches: {}. They \
             also look for single calls that are a weakness by themselves, and use what {analyzer} reports.",
            findings.looked_for()
        )
    };
    let more = "The other views do not depend on the rules: v goes through them, and Ctrl+P lists everything.";
    let mut parts: Vec<String> = match &findings.progress {
        Progress::Waiting => vec!["The rules start when the analysis of the code is there.".into()],
        Progress::Running => vec!["The rules are being applied to the code. The other views can be used.".into(), looked],
        Progress::Failed(why) => vec![
            format!("The rules were not applied: {why}. So nothing is known about findings."),
            "S or `:analyze` tries again. `chennai doctor` on the folder says which analyzer or program is missing.".into(),
        ],
        Progress::Done => vec![
            "The rules reported nothing. That does not show that the code is safe.".into(),
            if findings.complete && analyzer == "blint" {
                "All records of blint were read.".into()
            } else if findings.complete {
                format!("All paths that {} lists were read.", findings.analyzer)
            } else {
                "The scan is not complete: some of the code or some of the paths were not looked at.".into()
            },
            looked,
        ],
    };
    let notes = !findings.left_out.is_empty();
    if notes {
        parts.push("What was left out:".into());
    }
    let mut lines = Vec::new();
    for part in &parts {
        lines.extend(wrap(part, width));
        lines.push(String::new());
    }
    if notes {
        lines.pop();
        lines.extend(notes_lines(findings, width));
        lines.push(String::new());
    }
    // Without an analyzer there is nothing to view.
    if !findings.analyzer.is_empty() {
        lines.extend(wrap(more, width));
    }
    lines
}

/// The finding in words, with the indentation that the text has.
pub fn explained_lines(findings: &Findings, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    for line in findings.explained.lines() {
        let text = line.trim_start();
        let indent = (line.len() - text.len()).min(width / 2);
        let wrapped = wrap(text, width.saturating_sub(indent));
        lines.extend(wrapped.iter().map(|l| format!("{:indent$}{l}", "")));
        if text.is_empty() {
            lines.push(String::new());
        }
    }
    lines
}

/// What was left out, each sentence after a dash.
pub fn notes_lines(findings: &Findings, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    for note in &findings.left_out {
        for (i, line) in wrap(note, width.saturating_sub(2)).into_iter().enumerate() {
            lines.push(format!("{}{line}", if i == 0 { "- " } else { "  " }));
        }
    }
    lines
}

pub fn severity_name(severity: &Severity) -> &'static str {
    match severity {
        Severity::Critical => "CRITICAL",
        Severity::High => "HIGH",
        Severity::Medium => "MEDIUM",
        Severity::Low => "LOW",
        Severity::Info => "INFO",
    }
}

