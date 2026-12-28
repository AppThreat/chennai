//! What the editor is given about the findings: diagnostics, what a hover says and the actions of a
//! line. Every word of a project is made plain text, or escaped where Markdown is read.

use super::project::{Held, Open, Project, Shown, Span};
use crate::agent::cwe::cwe_family;
use crate::agent::explain::{self, Kind, explanation_from};
use crate::agent::finding::Severity;
use crate::agent::markdown::inline;
use crate::agent::triage::{POSTPONE_DAYS, TriageState};
use crate::findings::{plain_title, set_aside};
use crate::views::one_line;
use serde_json::{Value, json};

/// The reasons that a finding can be dismissed for, since the protocol cannot ask for a text.
pub const REASONS: [&str; 5] = [
    "false positive",
    "input cannot come from someone untrusted",
    "checked or cleaned where the path does not show it",
    "test or example code",
    "the risk is accepted",
];

/// The most findings that one hover or one line of actions is about.
const MAX_HERE: usize = 3;

pub const ACCEPT: &str = "chennai.accept";
pub const DISMISS: &str = "chennai.dismiss";
pub const POSTPONE: &str = "chennai.postpone";
pub const TAKE_BACK: &str = "chennai.takeBack";
pub const SCAN: &str = "chennai.scan";
pub const COMMANDS: [&str; 5] = [ACCEPT, DISMISS, POSTPONE, TAKE_BACK, SCAN];

pub fn range(span: &Span) -> Value {
    json!({"start": {"line": span.line, "character": span.start}, "end": {"line": span.line, "character": span.end}})
}

fn title(held: &Held) -> String {
    one_line(&plain_title(&held.finding.title))
}

/// The number of a CWE, when the text is one.
fn cwe_number(cwe: &str) -> Option<u32> {
    cwe.trim().to_ascii_uppercase().strip_prefix("CWE-")?.parse().ok()
}

pub fn diagnostic(project: &Project, held: &Held, shown: &Shown) -> Value {
    let finding = &held.finding;
    let accepted = finding.triage.as_ref().is_some_and(|t| t.state == TriageState::Accepted);
    let mut message = format!("{}. {}", one_line(&finding.title), explain::danger(finding));
    if accepted {
        message.push_str(" You have accepted this finding.");
    }
    let related: Vec<Value> = shown
        .path
        .iter()
        .map(|(span, what)| {
            json!({"location": {"uri": project.uri_of(&span.file), "range": range(span)}, "message": what})
        })
        .collect();
    let mut diagnostic = json!({
        "range": range(&shown.sink),
        "severity": match finding.severity {
            Severity::Critical | Severity::High => 1,
            Severity::Medium => 2,
            Severity::Low => 3,
            Severity::Info => 4,
        },
        "source": "chennai",
        "message": message,
        "relatedInformation": related,
        "data": {"finding": finding.fingerprint},
    });
    let cwe = finding.cwe.as_deref().unwrap_or_default();
    match cwe_number(cwe) {
        Some(number) => {
            diagnostic["code"] = format!("CWE-{number}").into();
            diagnostic["codeDescription"] =
                json!({"href": format!("https://cwe.mitre.org/data/definitions/{number}.html")});
        }
        None if !cwe.is_empty() => diagnostic["code"] = one_line(&cwe_family(cwe)).into(),
        None => {}
    }
    diagnostic
}

/// The findings that have their call on one of the lines, with those that a decision set aside.
fn at<'a>(project: &'a Project, file: &str, from: u32, to: u32) -> impl Iterator<Item = (&'a Held, &'a Shown)> {
    project
        .held
        .iter()
        .filter_map(|held| Some((held, held.shown.as_ref()?)))
        .filter(move |(_, shown)| shown.sink.file == file && (from..=to).contains(&shown.sink.line))
}

/// A block of code whose fence is longer than any in the code.
fn fenced(code: &str) -> String {
    let longest = code.split(|c| c != '`').map(str::len).max().unwrap_or(0);
    let fence = "`".repeat(longest.max(2) + 1);
    format!("{fence}\n{code}\n{fence}")
}

/// The explanation and usual fix of the findings of a line, or of those with a place of their path
/// on it.
pub fn hover(project: &Project, open: &Open, file: &str, line: u32, markdown: bool) -> Option<Value> {
    let mut here: Vec<_> = at(project, file, line, line).collect();
    if here.is_empty() {
        here = project
            .held
            .iter()
            .filter(|h| !set_aside(&h.finding))
            .filter_map(|held| Some((held, held.shown.as_ref()?)))
            .filter(|(_, shown)| shown.path.iter().any(|(s, _)| s.file == file && s.line == line))
            .collect();
    }
    let mut sources = project.sources(&project.held, open);
    let mut parts = Vec::new();
    for (held, shown) in here.into_iter().take(MAX_HERE) {
        let mut text = Vec::new();
        if let Some(triage) = &held.finding.triage {
            let words = one_line(&format!("Decision: {}", triage.words()));
            text.push(if markdown { inline(&words) } else { words });
        }
        let how = "the code actions of this line accept, dismiss or postpone it.";
        for line in explanation_from(&shown.finding, &mut sources, how) {
            text.push(match (markdown, line.kind) {
                (_, Kind::Blank) => String::new(),
                (false, _) => format!("{:indent$}{}", "", line.text, indent = line.indent),
                (true, Kind::Title | Kind::Heading) => format!("**{}**\n", inline(&line.text)),
                (true, Kind::Code) => fenced(&line.text),
                // Two spaces end a line of Markdown.
                (true, _) => format!("{}  ", inline(&line.text)),
            });
        }
        parts.push(text.join("\n"));
    }
    let kind = if markdown { "markdown" } else { "plaintext" };
    let value = parts.join(if markdown { "\n\n---\n\n" } else { "\n\n" });
    (!value.is_empty()).then(|| json!({"contents": {"kind": kind, "value": value}}))
}

/// The actions about the findings of the lines. `only` are the kinds that the editor asks for, and
/// `asks` whether it can be asked for the reason of a dismissal.
pub fn actions(project: &Project, file: &str, from: u32, to: u32, only: &[&str], asks: bool) -> Vec<Value> {
    let wanted = |kind: &str| only.is_empty() || only.iter().any(|o| kind == *o || kind.starts_with(&format!("{o}.")));
    let mut actions = Vec::new();
    if !wanted("quickfix") {
        return actions;
    }
    let here: Vec<_> = at(project, file, from, to).take(MAX_HERE).collect();
    let several = here.len() > 1;
    for (held, shown) in here {
        let about = if several { format!(" ({})", title(held)) } else { String::new() };
        let state = held.finding.triage.as_ref().map(|t| t.state);
        let mut add = |name: String, command: &str, reason: Option<usize>| {
            let name = format!("chennai: {name}{about}");
            // What the action was offered for, so that it decides about nothing else.
            let mut arguments = json!({
                "root": project.uri,
                "finding": held.finding.fingerprint,
                "code": held.finding.code_digest,
                "decided": held.finding.triage,
            });
            if let Some(reason) = reason {
                arguments["reason"] = reason.into();
            }
            let mut action = json!({
                "title": name,
                "kind": "quickfix",
                "command": {"title": name, "command": command, "arguments": [arguments]},
            });
            if !set_aside(&held.finding) {
                action["diagnostics"] = json!([diagnostic(project, held, shown)]);
            }
            actions.push(action);
        };
        if state.is_none() {
            add("Accept".into(), ACCEPT, None);
        }
        if state.is_none_or(|s| s == TriageState::Accepted) {
            if asks {
                add("Dismiss...".into(), DISMISS, None);
            } else {
                for (number, reason) in REASONS.iter().enumerate() {
                    add(format!("Dismiss... {reason}"), DISMISS, Some(number));
                }
            }
            add(format!("Postpone for {POSTPONE_DAYS} days"), POSTPONE, None);
        }
        // A baseline is not a decision to take back.
        if state.is_some_and(|s| s != TriageState::Baseline) {
            add("Take back the decision".into(), TAKE_BACK, None);
        }
    }
    actions
}
