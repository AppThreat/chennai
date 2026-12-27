//! A draft of a private security advisory for each confirmed finding.
//!
//! The draft is a Markdown file. Chennai sends it nowhere: a person has to check it and send it.

use super::{RootComponent, cwe_number};
use crate::agent::finding::{Confidence, Finding};
use crate::agent::markdown::{
    code_span, fence, impact, inline, place, proof_runs, review_words, reproduction_words, steps,
};
use crate::agent::record::Verdict;
use crate::agent::report::{Report, View, select};

const NOTICE: &str = "> **Draft. A person must review and send this.** Chennai, an automated \
analysis tool, wrote it. Nothing was sent. Check every statement, decide the affected versions, \
and remove what should not be disclosed before you use it.\n\n";

/// Whether `name` is the name of a draft that [`render`] gives.
pub fn is_draft_name(name: &str) -> bool {
    let id = name.strip_prefix("advisory-F-").and_then(|n| n.strip_suffix(".md"));
    id.is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// A file name and its draft for each confirmed finding that the view shows.
pub fn render(
    report: &Report,
    view: &View,
    root: Option<&RootComponent>,
) -> Vec<(String, String)> {
    select(&report.findings, view, false)
        .shown
        .into_iter()
        .filter(|f| {
            f.confidence == Confidence::Confirmed
                && f.asserted
                && !f.review.as_ref().is_some_and(|r| r.verdict == Verdict::Refuted)
        })
        // The id was checked to be `F-` and hex digits, so it is safe in a file name.
        .map(|f| (format!("advisory-{}.md", f.id), draft(report, f, root)))
        .collect()
}

fn draft(report: &Report, f: &Finding, root: Option<&RootComponent>) -> String {
    let mut out = format!("# DRAFT advisory: {}\n\n{NOTICE}", inline(&f.title));
    let cwe = f
        .cwe
        .as_deref()
        .and_then(cwe_number)
        .map_or_else(|| "no CWE assigned".to_string(), |n| format!("CWE-{n}"));
    out.push_str(&format!(
        "## Summary\n\n{} ({cwe}). {}\n\n",
        inline(&f.title),
        impact(f.cwe.as_deref())
    ));

    let package = root.map_or_else(
        || "to be filled in".to_string(),
        |r| code_span(r.purl.as_deref().unwrap_or(&r.name)),
    );
    let version = root
        .and_then(|r| r.version.as_deref())
        .map_or_else(|| "not recorded".to_string(), code_span);
    out.push_str(&format!(
        "## Affected\n\n- **Package:** {package}\n- **Version analyzed:** {version}\n\
         - **Affected versions:** to be determined\n- **Patched versions:** none known\n\n"
    ));
    out.push_str(&format!(
        "## Severity\n\n{:?}, as chennai rated it. No CVSS score was computed.\n\n",
        f.severity
    ));

    out.push_str(&format!(
        "## Details\n\nInput from {} reaches {}.\n\n",
        place(&f.source.file, f.source.line),
        place(&f.sink.file, f.sink.line)
    ));
    if let Some(witness) = &f.proof.witness {
        out.push_str(&steps(witness));
        out.push('\n');
    }

    out.push_str(&format!(
        "## Proof of concept\n\nReproduction: {}.\n\n",
        reproduction_words(f)
    ));
    if let Some(reproduction) = &f.reproduction {
        let runs = proof_runs(reproduction);
        if !runs.is_empty() {
            out.push_str(&runs);
            out.push('\n');
        }
        if let Some(command) = &reproduction.command {
            out.push_str(&fence(command));
        }
        if let Some(output) = &reproduction.output {
            out.push_str(&fence(output));
        }
    }

    out.push_str("## Remediation\n\n");
    match &f.remediation {
        Some(remediation) => out.push_str(&format!("- {}\n\n", inline(remediation))),
        None => out.push_str("No fix is proposed.\n\n"),
    }

    out.push_str(&format!(
        "## How it was checked\n\n- **Proof:** {}: {}\n- **Review:** {}\n",
        f.proof.state.words(),
        inline(&f.proof.reason),
        review_words(f)
    ));
    if !f.proof.reference.is_empty() {
        out.push_str(&format!("- **Reference:** {}\n", code_span(&f.proof.reference)));
    }
    if !report.coverage.complete {
        out.push_str("- **Note:** the run that found this was incomplete.\n");
    }
    out.push_str(&format!("- **Finding:** {}, {}\n", inline(&f.id), code_span(&f.fingerprint)));
    out
}
