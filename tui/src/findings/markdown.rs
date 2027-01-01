//! A finding as Markdown, to paste into an issue or a review.

use crate::agent::finding::Finding;
use crate::agent::markdown::{clip, inline, visible};

/// The most characters of one step's code.
const MAX_CODE: usize = 300;

/// The finding with its path. What comes from the project is escaped or in a code block.
pub fn markdown_of(finding: &Finding) -> String {
    let at = |file: &str, line: Option<u32>| {
        let line = line.map(|l| format!(":{l}")).unwrap_or_default();
        inline(&format!("{file}{line}"))
    };
    let mut out = vec![format!("### {}", inline(&finding.title)), String::new()];
    let cwe = finding.cwe.as_deref().map(|c| format!(", {}", inline(c))).unwrap_or_default();
    let from = super::found_by_words(finding).map(|w| format!(", {w}")).unwrap_or_default();
    out.push(format!("{:?}{cwe}, {}{from}", finding.severity, inline(&finding.id)));
    out.push(String::new());
    out.push(format!("At {}", at(&finding.sink.file, finding.sink.line)));
    if let Some(path) = finding.proof.witness.as_ref().filter(|w| !w.steps.is_empty()) {
        // A fence that no line of the code can close.
        out.extend([String::new(), "~~~~~~".to_string()]);
        for step in &path.steps {
            let line = step.line.map(|l| format!(":{l}")).unwrap_or_default();
            let code = step.code.split_whitespace().collect::<Vec<_>>().join(" ");
            out.push(visible(&format!("{}{line}  {}", step.file, clip(&code, MAX_CODE))).replace('\n', " "));
        }
        out.push("~~~~~~".to_string());
    }
    if let Some(triage) = &finding.triage {
        out.extend([String::new(), format!("Decision: {}", inline(&triage.words()))]);
    }
    if let Some(remediation) = &finding.remediation {
        out.extend([String::new(), inline(remediation)]);
    }
    out.join("\n") + "\n"
}
