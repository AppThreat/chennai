//! Findings as Markdown, for `report.md`.

use super::finding::{Finding, FindingSet, Location};
use super::proof::{FlowPath, FlowStep};

impl FindingSet {
    /// Render all findings as a Markdown string.
    #[allow(dead_code)]
    pub fn render_markdown(&self) -> String {
        self.render_markdown_filtered(true)
    }

    /// Render findings as Markdown. Without `include_low_value`, only asserted findings are
    /// shown and a footer counts the others.
    pub fn render_markdown_filtered(&self, include_low_value: bool) -> String {
        if self.findings.is_empty() {
            return "# Security Findings\n\n_No findings submitted._\n".to_string();
        }

        let visible: Vec<&Finding> = self
            .findings
            .iter()
            .filter(|f| include_low_value || f.asserted)
            .collect();
        let hidden = self.findings.len() - visible.len();

        let mut out = String::from("# Security Findings\n\n");
        if visible.is_empty() {
            out.push_str("_No asserted findings._\n\n");
        }
        for f in &visible {
            out.push_str(&render_finding(f));
        }
        if hidden > 0 {
            out.push_str(&format!(
                "_{hidden} finding(s) not asserted and hidden ({}); see report.json._\n",
                self.hidden_summary()
            ));
        }
        out
    }
}
/// A step as `file:line`.
pub fn step_position(step: &FlowStep) -> String {
    match step.line {
        Some(line) => format!("{}:{line}", step.file),
        None => step.file.clone(),
    }
}

/// The ends of a path with their code, and its length.
pub fn brief_path(path: &FlowPath) -> String {
    let end = |step: &FlowStep| {
        let code: String = step.code.split_whitespace().collect::<Vec<_>>().join(" ");
        let code = code.replace('`', "'");
        let short: String = code.chars().take(60).collect();
        let more = if short.len() < code.len() { "..." } else { "" };
        format!("{} `{short}{more}`", step_position(step))
    };
    match (path.steps.first(), path.steps.last()) {
        (Some(first), Some(last)) => {
            format!("{} -> {} ({} steps)", end(first), end(last), path.steps.len())
        }
        _ => "no steps".to_string(),
    }
}

fn render_finding(f: &Finding) -> String {
    let place = |file: &str, line: Option<u32>| {
        let line = line.map(|n| format!(":{n}")).unwrap_or_default();
        format!("`{file}`{line}")
    };
    let location = |l: &Location| place(&l.file, l.line);
    let hidden = if f.asserted { "" } else { " (not asserted)" };
    let cwe = f.cwe.as_deref().map(|c| format!(" | **CWE:** {c}")).unwrap_or_default();
    let mut out = format!(
        "## {}: {}{hidden}\n**Severity:** {:?} | **Confidence:** {:?}{cwe}\n- **Source:** {}\n- **Sink:** {}\n",
        f.id, f.title, f.severity, f.confidence, location(&f.source), location(&f.sink),
    );
    if !f.other_sinks.is_empty() {
        let sinks: Vec<String> = f
            .other_sinks
            .iter()
            .map(|l| format!("{} ({})", place(&l.file, l.line), l.state.words()))
            .collect();
        out.push_str(&format!("- **Other sinks:** {}\n", sinks.join(", ")));
    }
    // An analyzer's error message can run over several lines.
    let reason = f.proof.reason.split_whitespace().collect::<Vec<_>>().join(" ");
    out.push_str(&format!("- **Proof:** {}: {reason}\n", f.proof.state.words()));
    if let Some(witness) = &f.proof.witness {
        out.push_str(&format!("- **Witness:** {}\n", brief_path(witness)));
    }
    if !f.proof.reference.is_empty() {
        out.push_str(&format!("- **Checked with:** `{}`\n", f.proof.reference));
    }
    if !f.sanitizers_checked.is_empty() {
        out.push_str(&format!("- **Sanitizers checked:** {}\n", f.sanitizers_checked.join(", ")));
    }
    if let Some(grounded) = f.grounded_by.as_deref().filter(|s| !s.is_empty()) {
        out.push_str(&format!("- **Grounded by:** {grounded}\n"));
    }
    if let Some(remediation) = &f.remediation {
        out.push_str(&format!("- **Remediation:** {remediation}\n"));
    }
    out.push('\n');
    out
}
