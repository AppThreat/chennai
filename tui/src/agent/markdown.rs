//! A report as Markdown: the short form of `report.md` and the long one of
//! `report.detailed.md`.
//!
//! Titles, reasons, file names and code come from the analyzed project or from the model. None of
//! it is written as is: prose goes through [`inline`], code through [`code_span`] or [`fence`], so
//! it cannot start a heading, a link, an image or HTML, and cannot leave a code span or fence.

use crate::evidence::TransitionItem;
use super::coverage::Coverage;
use super::cwe::cwe_family;
use super::finding::{asserted, Finding, Location};
use super::proof::{FlowPath, FlowStep, ProofKind, ProofState};
use super::record::{Group, Reproduction, RefutationGround, ReproductionMethod, ReproductionState, Scope, Verdict};
use super::report::{Report, View, hidden_lines, select};

/// Invisible characters that keep a viewer from turning text into a link or a mention.
const BREAK: char = '\u{200b}';

/// The longest title, reason and remedy of the short form, in characters.
const SHORT_TITLE: usize = 160;
const SHORT_TEXT: usize = 400;

/// The short form, for the people who maintain the project.
pub fn short(report: &Report, view: &View) -> String {
    let selection = select(&report.findings, view, view.include_low_value);
    let mut out = header(report);
    if report.findings.is_empty() {
        out.push_str(NO_FINDINGS);
    } else if selection.shown.is_empty() {
        out.push_str("No findings to show at these settings.\n\n");
    }
    for (group, members) in grouped(&report.groups, &selection.shown) {
        let level = group_heading(&mut out, group);
        for finding in members {
            short_finding(&mut out, finding, level);
        }
    }
    for line in hidden_lines(&selection, view) {
        out.push_str(&format!("_{line} See report.detailed.md and report.json._\n\n"));
    }
    dependency_section(&mut out, &report.findings, 10);
    transition_section(&mut out, report.post_quantum.as_deref(), 10);
    coverage_section(&mut out, &report.coverage, 10);
    out
}

/// The long form, for whoever repeats the checks: every step, the review, the reproduction, and
/// the rejected findings with their reasons.
pub fn detailed(report: &Report, view: &View) -> String {
    let selection = select(&report.findings, view, true);
    let (asserted, rejected): (Vec<&Finding>, Vec<&Finding>) =
        selection.shown.iter().partition(|f| f.asserted);
    let mut out = header(report);
    if report.findings.is_empty() {
        out.push_str(NO_FINDINGS);
    } else if asserted.is_empty() {
        out.push_str("No asserted findings to show at these settings.\n\n");
    }
    for (group, members) in grouped(&report.groups, &asserted) {
        let level = group_heading(&mut out, group);
        for finding in members {
            detailed_finding(&mut out, report, finding, level);
        }
    }
    if !rejected.is_empty() {
        out.push_str(
            "## Rejected findings\n\nThese were recorded and are not asserted. The proof and the \
             review say why.\n\n",
        );
        for finding in rejected {
            detailed_finding(&mut out, report, finding, 3);
        }
    }
    for line in hidden_lines(&selection, view) {
        out.push_str(&format!("_{line} See report.json._\n\n"));
    }
    transition_section(&mut out, report.post_quantum.as_deref(), usize::MAX);
    coverage_section(&mut out, &report.coverage, usize::MAX);
    out
}

const NO_FINDINGS: &str = "No findings were recorded. That covers only what was assessed, which \
                           the Coverage section lists.\n\n";

/// What the asserted findings rest on, in one sentence, or nothing when there are none.
pub fn grounds(findings: &[Finding]) -> Option<String> {
    let asserted = || findings.iter().filter(|f| f.asserted);
    let in_state = |state| asserted().filter(|f| f.proof.state == state).count();
    let (analyzer, pattern) = (in_state(ProofState::Proven), in_state(ProofState::Matched));
    let unchecked = asserted().count() - analyzer - pattern;
    if asserted().count() == 0 {
        return None;
    }
    let rests = |n: usize| if n == 1 { "finding rests" } else { "findings rest" };
    let mut sentence = format!("{analyzer} {} on an analyzer and {pattern} on a pattern or a name in the code", rests(analyzer));
    if unchecked > 0 {
        sentence.push_str(&format!(", and {unchecked} on a claim that nothing checked"));
    }
    sentence.push('.');
    Some(sentence)
}

fn header(report: &Report) -> String {
    let coverage = &report.coverage;
    let mut out = String::from("# Security report");
    if coverage.complete {
        out.push_str("\n\n");
    } else {
        out.push_str(
            " (incomplete run)\n\n> **This run is incomplete.** Findings may be missing, and a \
             finding that is not listed here may still exist.",
        );
        let failed: Vec<String> = coverage
            .stages
            .iter()
            .filter(|s| !s.status.is_completed())
            .map(|s| format!("{} ({})", inline(&s.name), s.status.words()))
            .collect();
        if !failed.is_empty() {
            out.push_str(&format!(" Stages that did not complete: {}.", failed.join(", ")));
        }
        out.push_str(" See Coverage.\n\n");
    }
    if let Some(path) = &report.path {
        out.push_str(&format!("Project: {}\n\n", code_span(path)));
    }
    if let Some(sentence) = grounds(&report.findings) {
        out.push_str(&format!("{sentence}\n\n"));
    }
    if let Some(change) = &report.change {
        out.push_str(&format!(
            "Limited to the change since {} ({} files).\n\n",
            code_span(&change.since),
            change.files.len()
        ));
    }
    if let Some(model) = &report.threat_model {
        out.push_str(&format!("Judged against the threat model in {}.\n\n", code_span(&model.path)));
    }
    out
}

/// Findings in their order, with those of one group gathered where its first one stands.
fn grouped<'a>(
    groups: &'a [Group],
    findings: &[&'a Finding],
) -> Vec<(Option<&'a Group>, Vec<&'a Finding>)> {
    let group_of = |finding: &Finding| {
        groups.iter().find(|g| {
            g.findings.len() > 1
                && (g.findings.contains(&finding.id) || finding.group.as_ref() == Some(&g.id))
        })
    };
    let mut out: Vec<(Option<&Group>, Vec<&Finding>)> = Vec::new();
    for &finding in findings {
        let group = group_of(finding);
        let existing = group.and_then(|g| {
            out.iter_mut().find(|(other, _)| other.is_some_and(|o| o.id == g.id))
        });
        match existing {
            Some((_, members)) => members.push(finding),
            None => out.push((group, vec![finding])),
        }
    }
    out
}

/// Write the heading of a group, and say at which level its findings go.
fn group_heading(out: &mut String, group: Option<&Group>) -> usize {
    let Some(group) = group else {
        return 2;
    };
    out.push_str(&format!(
        "## One cause: {} ({})\n\n",
        inline(&group.cause),
        inline(&group.id)
    ));
    3
}

fn title_and_rating(out: &mut String, f: &Finding, level: usize, title_limit: usize) {
    let hidden = if f.asserted { "" } else { " (not asserted)" };
    let cwe = f
        .cwe
        .as_deref()
        .map(|c| format!(" | **CWE:** {}", inline(c)))
        .unwrap_or_default();
    out.push_str(&format!(
        "{} {}: {}{hidden}\n\n**Severity:** {:?} | **Confidence:** {:?}{cwe}\n\n",
        "#".repeat(level),
        inline(&f.id),
        inline(&clip(&f.title, title_limit)),
        f.severity,
        f.confidence,
    ));
}

pub fn place(file: &str, line: Option<u32>) -> String {
    let line = line.map(|n| format!(":{n}")).unwrap_or_default();
    format!("{}{line}", code_span(file))
}

fn location(l: &Location) -> String {
    let tag = l.tag.as_deref().map(|t| format!(" ({})", inline(t))).unwrap_or_default();
    format!("{}{tag}", place(&l.file, l.line))
}

fn locations(out: &mut String, f: &Finding, sinks: usize) {
    out.push_str(&format!("- **Source:** {}\n", location(&f.source)));
    if !f.other_sources.is_empty() {
        let mut others: Vec<String> = f.other_sources.iter().take(sinks).map(location).collect();
        if f.other_sources.len() > sinks {
            others.push(format!("and {} more", f.other_sources.len() - sinks));
        }
        out.push_str(&format!("- **Other sources:** {}\n", others.join(", ")));
    }
    out.push_str(&format!("- **Sink:** {}\n", location(&f.sink)));
    if f.other_sinks.is_empty() {
        return;
    }
    let mut others: Vec<String> = f
        .other_sinks
        .iter()
        .take(sinks)
        .map(|l| format!("{} ({})", place(&l.file, l.line), l.state.words()))
        .collect();
    if f.other_sinks.len() > sinks {
        others.push(format!("and {} more", f.other_sinks.len() - sinks));
    }
    out.push_str(&format!("- **Other sinks:** {}\n", others.join(", ")));
}

/// What a weakness of this kind usually lets an attacker do.
pub fn impact(cwe: Option<&str>) -> &'static str {
    match cwe.unwrap_or_default() {
        "CWE-129" | "CWE-248" | "CWE-617" | "CWE-674" | "CWE-476" | "CWE-369" => return "Crafted input can end the program.",
        "CWE-835" => return "Crafted input can keep the program busy without an end.",
        "CWE-789" => return "A small input can take so much memory that the program is ended.",
        "CWE-755" => return "A result can be incomplete or wrong, and nobody is told.",
        "CWE-436" => return "Two readers understand the same input differently, so a check in one says nothing about the other.",
        _ => {}
    }
    match cwe.map(cwe_family).unwrap_or_default().as_str() {
        "command-injection" => "Input that reaches the sink can run commands on the host.",
        "sql-injection" => "Input that reaches the sink can change the database statement.",
        "xss" => "Input that reaches the sink can run script in another user's browser.",
        "code-injection" => "Input that reaches the sink can be run as code.",
        "crlf-injection" => "Input that reaches the sink can forge headers or log lines.",
        "ldap-injection" => "Input that reaches the sink can change the directory query.",
        "xxe" => "A document from an attacker can read files or reach other hosts.",
        "path-traversal" => "Input that reaches the sink can name files outside the intended place.",
        "deserialization" => "Crafted data can create objects or run code while it is read.",
        "ssrf" => "Input that reaches the sink can make the server send requests elsewhere.",
        "open-redirect" => "A link to the application can send a user to another site.",
        "authorization" => "A user can act on data or functions that are not theirs.",
        "authentication" => "Someone can act without proving who they are.",
        "hardcoded-secret" => "Anyone who can read the code or the binary has the secret.",
        "weak-crypto" => "Protected data may be read or forged.",
        "weak-randomness" => "Values meant to be secret may be guessed.",
        "certificate-validation" => "An attacker on the network can pose as the other side.",
        "info-leak" => "Internal or personal data can reach people who should not see it.",
        "resource-exhaustion" => "Crafted input can stop the service from answering.",
        "memory-bounds" | "use-after-free" => "Memory can be corrupted or read.",
        "integer-overflow" => "A wrong size or count can follow from crafted numbers.",
        "race-condition" => "Well-timed requests can get past a check.",
        _ => "The impact depends on what the sink does with the input.",
    }
}

pub fn review_words(f: &Finding) -> String {
    let Some(review) = &f.review else {
        return "not reviewed (no refuter ran)".to_string();
    };
    match review.verdict {
        Verdict::Upheld => {
            "upheld (a refuter looked for a reason against it and found none)".to_string()
        }
        Verdict::Refuted => format!(
            "refuted by the refuter{}{}",
            review.ground.map(|g| format!(" ({})", ground_words(g))).unwrap_or_default(),
            if review.dismisses() { "" } else { ", which is not verified, so the finding stays" }
        ),
        Verdict::NotAssessed => "not assessed (the refuter reached no answer)".to_string(),
    }
}

pub(crate) fn ground_words(ground: RefutationGround) -> &'static str {
    match ground {
        RefutationGround::Sanitized => "the input is sanitized",
        RefutationGround::Authorized => "access is checked",
        RefutationGround::DeadCode => "the code does not run",
        RefutationGround::TestCode => "test code",
        RefutationGround::TrustedInput => "the input is trusted",
        RefutationGround::Duplicate => "duplicate",
        RefutationGround::OutOfScope => "out of scope",
        RefutationGround::HarnessMisuse => "the harness uses the code as the project does not",
        RefutationGround::Intended => "it is meant to be so",
    }
}

pub fn reproduction_words(f: &Finding) -> &'static str {
    let method = f.reproduction.as_ref().and_then(|r| r.method);
    match f.reproduction.as_ref().map(|r| r.state) {
        None => "not run",
        Some(ReproductionState::Reproduced) if method == Some(ReproductionMethod::Bypass) => {
            "reproduced in a sandbox, by getting an input through a check"
        }
        Some(ReproductionState::Reproduced) if method == Some(ReproductionMethod::Access) => {
            "reproduced in a sandbox, by an access proof"
        }
        Some(ReproductionState::Reproduced) if method == Some(ReproductionMethod::Input) => {
            "reproduced in a sandbox, by an input that makes the program fail"
        }
        Some(ReproductionState::Reproduced) => "reproduced in a sandbox",
        Some(ReproductionState::NotReproduced) => {
            "not reproduced (the test did not show it, which does not rule it out)"
        }
        Some(ReproductionState::Error) => {
            "error (the test or the sandbox failed, which says nothing about the finding)"
        }
        Some(ReproductionState::NotAttempted) => "not attempted",
    }
}

/// The method of a reproduction and what each of its runs printed, as list items.
pub fn proof_runs(reproduction: &Reproduction) -> String {
    let mut out = String::new();
    if let Some(method) = reproduction.method {
        out.push_str(&format!("- **Method:** {}\n", method.words()));
    }
    if !reproduction.runs.is_empty() {
        out.push_str("- **Runs:**\n");
        for run in &reproduction.runs {
            out.push_str(&format!("  - {}\n", inline(&run.words())));
        }
    }
    out
}

pub fn plain_place(f: &Finding) -> String {
    let line = f.sink.line.map(|l| format!(":{l}")).unwrap_or_default();
    format!("{}{line}", f.sink.file)
}

/// The findings that a person can decide about, one per line, for a terminal.
pub fn plain_list(findings: &[Finding]) -> String {
    let lines: Vec<String> = findings
        .iter()
        .filter(|f| f.asserted || f.set_aside())
        .map(|f| {
            let state = f.triage.as_ref().map_or_else(|| "open".to_string(), |t| t.words());
            visible(&format!("{}  {:<8} {}  {}  [{state}]", f.id, format!("{:?}", f.severity), f.title, plain_place(f)))
        })
        .collect();
    if lines.is_empty() { "The report has no findings.".into() } else { lines.join("\n") }
}

fn decision(out: &mut String, f: &Finding) {
    if let Some(triage) = &f.triage {
        out.push_str(&format!("- **Decision:** {}\n", inline(&triage.words())));
    }
}

fn short_finding(out: &mut String, f: &Finding, level: usize) {
    title_and_rating(out, f, level, SHORT_TITLE);
    locations(out, f, 5);
    out.push_str(&format!("- **Impact:** {}\n", impact(f.cwe.as_deref())));
    let reason = inline(&clip(&f.proof.reason, SHORT_TEXT));
    out.push_str(&format!("- **Proof:** {}: {reason}\n", f.proof.state.words()));
    if let Some(witness) = &f.proof.witness {
        out.push_str(&format!("- **Witness:** {}\n", ends(witness)));
    }
    decision(out, f);
    out.push_str(&format!("- **Review:** {}\n", review_words(f)));
    out.push_str(&format!("- **Reproduction:** {}\n", reproduction_words(f)));
    if let Some(remediation) = &f.remediation {
        out.push_str(&format!("- **Fix:** {}\n", inline(&clip(remediation, SHORT_TEXT))));
    }
    out.push('\n');
}

/// The two ends of a path with their code, and its length.
pub fn ends(path: &FlowPath) -> String {
    let end = |step: &FlowStep| {
        let code = step.code.split_whitespace().collect::<Vec<_>>().join(" ");
        let line = step.line.map(|n| format!(":{n}")).unwrap_or_default();
        format!("{}{line} {}", inline(&step.file), code_span(&clip(&code, 60)))
    };
    match (path.steps.first(), path.steps.last()) {
        (Some(first), Some(last)) => {
            format!("{} -> {} ({} steps)", end(first), end(last), path.steps.len())
        }
        _ => "no steps".to_string(),
    }
}

/// The numbered steps of a witness.
pub fn steps(path: &FlowPath) -> String {
    let mut out = String::new();
    for (n, step) in path.steps.iter().enumerate() {
        let method = if step.method.is_empty() {
            String::new()
        } else {
            format!(" in {}", code_span(&step.method))
        };
        let code = if step.code.is_empty() {
            String::new()
        } else {
            format!(": {}", code_span(&step.code))
        };
        out.push_str(&format!("{}. {}{method}{code}\n", n + 1, place(&step.file, step.line)));
    }
    out
}

fn detailed_finding(out: &mut String, report: &Report, f: &Finding, level: usize) {
    let section = |out: &mut String, name: &str| {
        out.push_str(&format!("{} {name}\n\n", "#".repeat(level + 1)));
    };
    title_and_rating(out, f, level, usize::MAX);
    out.push_str(&format!("- **Fingerprint:** {}\n", code_span(&f.fingerprint)));
    locations(out, f, usize::MAX);
    out.push_str(&format!("- **Impact:** {}\n\n", impact(f.cwe.as_deref())));

    section(out, "Evidence");
    out.push_str(&format!(
        "- **Proof:** {}: {}\n",
        f.proof.state.words(),
        inline(&f.proof.reason)
    ));
    if let Some(analyzer) = &f.proof.analyzer
        && f.proof.state != ProofState::Matched
    {
        let version = analyzer.version.as_deref().unwrap_or("version not recorded");
        out.push_str(&format!(
            "- **Analyzer:** {} ({}), {} path(s) returned\n",
            inline(&analyzer.name),
            inline(version),
            f.proof.path_count
        ));
    }
    if !f.sanitizers_checked.is_empty() {
        let names: Vec<String> = f.sanitizers_checked.iter().map(|s| code_span(s)).collect();
        out.push_str(&format!("- **Sanitizers checked:** {}\n", names.join(", ")));
    }
    if let Some(grounded) = f.grounded_by.as_deref().filter(|s| !s.is_empty()) {
        out.push_str(&format!("- **Grounded by:** {}\n", inline(grounded)));
    }
    out.push('\n');
    if let Some(witness) = &f.proof.witness {
        out.push_str(&steps(witness));
        out.push('\n');
    }

    section(out, "Repeat the check");
    if f.proof.state == ProofState::Matched {
        out.push_str(
            "Read the line that the sink names. A rule of chennai fits it, and another \
             `chennai scan` of the same code matches it again.\n\n",
        );
    } else if f.proof.reference.is_empty() {
        out.push_str("No expression or record id was kept for this claim.\n\n");
    } else {
        let atom = f.proof.kind == ProofKind::Dataflow
            && f.proof.analyzer.as_ref().is_some_and(|a| a.name == "atom");
        out.push_str(if atom {
            "Run this expression in the chennai console on an atom of the same code:\n\n"
        } else {
            "Look up this id in the analyzer's report of the same code:\n\n"
        });
        out.push_str(&fence(&f.proof.reference));
    }

    if let Some(triage) = &f.triage {
        section(out, "Decision");
        out.push_str(&format!("{}\n\n", capitalized(&inline(&triage.words()))));
    }

    section(out, "Review");
    out.push_str(&format!("{}\n\n", capitalized(&review_words(f))));
    if let Some(review) = &f.review {
        out.push_str(&format!("- **Reason:** {}\n", inline(&review.reason)));
        if !review.citations.is_empty() {
            let cited: Vec<String> = review.citations.iter().map(location).collect();
            out.push_str(&format!("- **Cited:** {}\n", cited.join(", ")));
        }
        if let Some(check) = &review.check {
            let state = if review.dismisses() { "Verified" } else { "Not verified" };
            out.push_str(&format!("- **{state}:** {}\n", inline(&check.reason)));
        }
        out.push('\n');
    }

    section(out, "Reproduction");
    out.push_str(&format!("{}\n\n", capitalized(reproduction_words(f))));
    if let Some(reproduction) = &f.reproduction {
        out.push_str(&format!("- **Reason:** {}\n", inline(&reproduction.reason)));
        out.push_str(&proof_runs(reproduction));
        if let Some(image) = &reproduction.image {
            out.push_str(&format!("- **Image:** {}\n", code_span(image)));
        }
        if !reproduction.files.is_empty() {
            let files: Vec<String> = reproduction.files.iter().map(|s| code_span(s)).collect();
            out.push_str(&format!("- **Test files:** {}\n", files.join(", ")));
        }
        out.push('\n');
        if let Some(command) = &reproduction.command {
            out.push_str("Command:\n\n");
            out.push_str(&fence(command));
        }
        if let Some(output) = &reproduction.output {
            out.push_str("Output:\n\n");
            out.push_str(&fence(output));
        }
    }

    if let Some(rating) = &f.rating {
        section(out, "Severity");
        out.push_str(&format!(
            "{:?} without a threat model, {:?} under the rubric.\n\n",
            rating.baseline, rating.severity
        ));
        for reason in &rating.reasons {
            out.push_str(&format!("- {}\n", inline(reason)));
        }
        out.push('\n');
    }

    if let Some(remediation) = &f.remediation {
        section(out, "Fix");
        out.push_str(&format!("- {}\n\n", inline(remediation)));
    }
    if let Some(group) = f.group.as_ref().and_then(|id| report.groups.iter().find(|g| &g.id == id))
        && group.findings.len() > 1
    {
        let others: Vec<String> =
            group.findings.iter().filter(|id| **id != f.id).map(|id| inline(id)).collect();
        out.push_str(&format!("Shares its cause with {}.\n\n", others.join(", ")));
    }
}

/// The coverage section, with at most `entries` entry points named.
/// The post-quantum section: what has to move, in the order to move it. These are not findings.
fn transition_section(out: &mut String, items: Option<&[TransitionItem]>, limit: usize) {
    let Some(items) = items.filter(|i| !i.is_empty()) else { return };
    out.push_str(
        "## Post-quantum transition\n\nThese items are not vulnerabilities and have no severity. \
         NIST IR 8547 deprecates quantum-vulnerable public-key algorithms after 2030 and disallows \
         them after 2035. Key establishment comes first, because recorded traffic can be decrypted \
         later.\n\n",
    );
    for item in items.iter().take(limit) {
        let group = match item.group.as_str() {
            "key_establishment" => "Key establishment",
            "signature" => "Signatures and certificates",
            _ => "Other",
        };
        out.push_str(&format!("- **{group}:** {}", code_span(&item.name)));
        let places: Vec<String> =
            item.places.iter().take(3).map(|p| code_span(&place(&p.file, p.line))).collect();
        if !places.is_empty() {
            out.push_str(&format!(" at {}", places.join(", ")));
        }
        if let Some(replacement) = &item.replacement {
            out.push_str(&format!(", to be replaced by {}", inline(replacement)));
        }
        if let Some(status) = &item.cnsa_status {
            out.push_str(&format!(" (CNSA 2.0: {})", inline(status)));
        }
        out.push('.');
        if let Some(step) = &item.step {
            out.push_str(&format!(" {}", inline(step)));
        }
        out.push('\n');
    }
    if items.len() > limit {
        out.push_str(&format!("\n{} more are in report.json.\n", items.len() - limit));
    }
    out.push('\n');
}

/// Weaknesses inside copies of other projects, for whoever updates or reports to those.
fn dependency_section(out: &mut String, findings: &[Finding], limit: usize) {
    let inside: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.scope == Scope::Dependency && !f.refuted() && asserted(f.proof.state, &f.confidence))
        .collect();
    if inside.is_empty() {
        return;
    }
    out.push_str(
        "## In dependencies\n\nThese start and end in code of other projects that is stored here. The \
         fix is an update, or a report to that project.\n\n",
    );
    for finding in inside.iter().take(limit) {
        out.push_str(&format!(
            "- {:?}: {} in {}\n",
            finding.severity,
            inline(&clip(&finding.title, SHORT_TITLE)),
            code_span(&place(&finding.sink.file, finding.sink.line)),
        ));
    }
    if inside.len() > limit {
        out.push_str(&format!("\n{} more are in report.json.\n", inside.len() - limit));
    }
    out.push('\n');
}

fn coverage_section(out: &mut String, coverage: &Coverage, entries: usize) {
    out.push_str("## Coverage\n\n");
    out.push_str(if coverage.complete {
        "Every stage of the run completed. That is the extent of this run, not of the code.\n\n"
    } else {
        "The run is incomplete.\n\n"
    });
    let list = |items: Vec<String>, none: &str| {
        if items.is_empty() { none.to_string() } else { items.join(", ") }
    };
    out.push_str(&format!(
        "- **Languages:** {}\n",
        list(coverage.languages.iter().map(|l| inline(l)).collect(), "not recorded")
    ));
    let analyzers = coverage
        .analyzers
        .iter()
        .map(|a| {
            let version = a.version.as_deref().unwrap_or("version not recorded");
            format!("{} ({})", inline(&a.name), inline(version))
        })
        .collect();
    out.push_str(&format!("- **Analyzers:** {}\n", list(analyzers, "none")));
    let mut points: Vec<String> =
        coverage.entry_points.iter().take(entries).map(|e| code_span(e)).collect();
    if coverage.entry_points.len() > entries {
        points.push(format!("and {} more", coverage.entry_points.len() - entries));
    }
    out.push_str(&format!(
        "- **Entry points:** {}\n",
        list(points, "none listed by the analyzer")
    ));
    if !coverage.stages.is_empty() {
        out.push_str("- **Stages:**\n");
        for stage in &coverage.stages {
            out.push_str(&format!("  - {}: {}\n", inline(&stage.name), stage.status.words()));
        }
    }
    if !coverage.not_assessed.is_empty() {
        out.push_str("- **Not assessed:**\n");
        for item in &coverage.not_assessed {
            out.push_str(&format!("  - {}\n", inline(item)));
        }
    }
}

pub fn capitalized(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

/// At most `limit` characters.
pub fn clip(text: &str, limit: usize) -> String {
    match text.char_indices().nth(limit) {
        Some((end, _)) => format!("{}...", &text[..end]),
        None => text.to_string(),
    }
}

/// Control characters are dropped, and those that reorder or hide text are written out.
pub fn visible(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\n' | '\t' => out.push(c),
            '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
            | '\u{feff}' => out.push_str(&format!("U+{:04X}", u32::from(c))),
            '\u{2028}' | '\u{2029}' => out.push('\n'),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn one_line(text: &str) -> String {
    visible(&text.replace('\r', " ")).split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Untrusted text as one line of prose.
pub fn inline(text: &str) -> String {
    let line = one_line(text);
    let mut out = String::with_capacity(line.len());
    for c in line.chars() {
        if matches!(c, '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '#' | '|' | '~' | '$' | '!' | '&')
        {
            out.push('\\');
        }
        out.push(c);
        // A mention, or a reference to an issue, where the text is pasted into a forge.
        if c == '@' || c == '#' {
            out.push(BREAK);
        }
    }
    let mut out = out.replace("://", &format!(":{BREAK}//"));
    // The match is ASCII, so the positions are character boundaries.
    let lower = out.to_ascii_lowercase();
    for (at, _) in lower.match_indices("www.").collect::<Vec<_>>().into_iter().rev() {
        out.insert(at + 3, BREAK);
    }
    out
}

/// Untrusted text as one line of prose, in which names between backticks stay code.
pub fn prose(text: &str) -> String {
    let line = one_line(text);
    // A name without an end, or a longer run of backticks, could take the text after it along.
    if line.contains("``") || line.matches('`').count() % 2 == 1 {
        return inline(&line);
    }
    let mut out = String::with_capacity(line.len());
    for (at, part) in line.split('`').enumerate() {
        if at % 2 == 1 {
            out.push_str(&code_span(part));
            continue;
        }
        // `inline` has no spaces at its ends, and those beside the code are wanted.
        let space = |there: bool| if there { " " } else { "" };
        let words = inline(part);
        out.push_str(space(part.starts_with(' ')));
        out.push_str(&words);
        out.push_str(space(part.ends_with(' ') && !words.is_empty()));
    }
    out
}

fn longest_backtick_run(text: &str) -> usize {
    text.split(|c| c != '`').map(str::len).max().unwrap_or(0)
}

/// Untrusted text as inline code.
pub fn code_span(text: &str) -> String {
    let line = one_line(text);
    if line.is_empty() {
        return "` `".to_string();
    }
    let ticks = "`".repeat(longest_backtick_run(&line) + 1);
    let pad = if line.starts_with('`') || line.ends_with('`') { " " } else { "" };
    format!("{ticks}{pad}{line}{pad}{ticks}")
}

/// Untrusted text as a code block.
pub fn fence(text: &str) -> String {
    let body = visible(&text.replace("\r\n", "\n").replace('\r', "\n"));
    let ticks = "`".repeat((longest_backtick_run(&body) + 1).max(3));
    format!("{ticks}text\n{}\n{ticks}\n\n", body.trim_end_matches('\n'))
}

/// A step as `file:line`.
pub fn step_position(step: &FlowStep) -> String {
    match step.line {
        Some(line) => format!("{}:{line}", step.file),
        None => step.file.clone(),
    }
}

/// The ends of a path with their code, and its length, as the model is told them.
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

/// The short form of a set of findings on its own, for tests of what a set holds.
#[cfg(test)]
impl super::finding::FindingSet {
    pub fn render_markdown(&self) -> String {
        self.render_markdown_filtered(true)
    }

    pub fn render_markdown_filtered(&self, include_low_value: bool) -> String {
        let report = Report::of_findings(self.findings.clone());
        short(&report, &View { min_severity: None, include_low_value })
    }
}
