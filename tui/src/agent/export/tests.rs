//! Reports from findings made by hand: both Markdown forms, the exports against the official
//! schemas, and text that tries to break out of them.

use super::RootComponent;
use crate::agent::coverage::{Coverage, CoveredStage};
use crate::agent::finding::{Confidence, Finding, Location, OtherSink, Severity};
use crate::agent::proof::{Analyzer, FlowPath, FlowStep, Proof, ProofKind, ProofState};
use crate::agent::record::{
    Group, Rating, RefutationGround, Reproduction, ReproductionState, Review, StageStatus, Verdict,
};
use crate::agent::report::{Report, ReportFormat, View, render_files};
use serde_json::Value;

/// A settled finding with a witness when it is proven.
pub fn finding(title: &str, file: &str, line: u32, state: ProofState) -> Finding {
    let location = |file: &str, line| Location { file: file.into(), line: Some(line), tag: None };
    let mut proof =
        Proof::without_witness(ProofKind::Dataflow, state, "sink.reachableByFlows(src)", "why", None);
    if state == ProofState::Proven {
        let step = |file: &str, line, code: &str| FlowStep {
            file: file.into(),
            line: Some(line),
            method: "handle".into(),
            code: code.into(),
        };
        proof.witness = Some(FlowPath {
            id: None,
            steps: vec![step("in.py", 1, "q = request.args[\"q\"]"), step(file, line, "run(q)")],
        });
        proof.path_count = 1;
        proof.analyzer =
            Some(Analyzer { name: "atom".into(), version: None, roots: vec![] });
    }
    let mut finding = Finding {
        id: String::new(),
        fingerprint: String::new(),
        title: title.into(),
        severity: Severity::High,
        cwe: Some("CWE-89".into()),
        confidence: Confidence::Confirmed,
        asserted: false,
        source: location("in.py", 1),
        sink: location(file, line),
        other_sources: Vec::new(),
        other_sinks: vec![],
        proof,
        sanitizers_checked: vec![],
        grounded_by: None,
        origin: None,
        remediation: Some("Use a parameterized query.".into()),
        review: None,
        reproduction: None,
        rating: None,
        group: None,
        scope: Default::default(),
        triage: None,
        code_digest: None,
    };
    finding.settle(None);
    finding
}

pub fn report(findings: Vec<Finding>, complete: bool) -> Report {
    let mut report = Report::of_findings(findings);
    report.tool.version = "2.0.0".into();
    report.path = Some("/work/shop".into());
    let status = if complete { StageStatus::Completed } else { StageStatus::Refused };
    report.coverage = Coverage {
        read_in_part: Vec::new(),
        complete,
        languages: vec!["python".into()],
        analyzers: vec![Analyzer { name: "atom".into(), version: Some("3".into()), roots: vec![] }],
        entry_points: vec!["GET /search".into()],
        stages: vec![
            CoveredStage { name: "recon".into(), status: StageStatus::Completed },
            CoveredStage { name: "reporter".into(), status },
        ],
        not_assessed: if complete {
            vec![]
        } else {
            vec!["The stage \"reporter\" did not complete (declined by the model).".into()]
        },
    };
    report
}

/// A finding of a rule of chennai, which no analyzer followed.
fn matched() -> Finding {
    let mut f = finding("The certificate of the other side is not checked", "tls.py", 4, ProofState::Matched);
    f.proof = Proof::without_witness(
        ProofKind::Evidence,
        ProofState::Matched,
        "rule certificate-check-off",
        "the pattern of the rule certificate-check-off fits the text of the file, which no analyzer looked at",
        Some(Analyzer { name: "chennai".into(), version: None, roots: vec![] }),
    );
    f.confidence = Confidence::Confirmed;
    f.cwe = Some("CWE-295".into());
    f.settle(None);
    f
}

#[test]
fn no_form_calls_a_match_proven() {
    let report = report(vec![matched()], true);
    assert_eq!(report.findings[0].confidence, Confidence::Plausible);
    let root = RootComponent::default();
    let mut texts = vec![crate::agent::explain::explain(&report.findings[0], None)];
    for format in [ReportFormat::Short, ReportFormat::Detailed, ReportFormat::Sarif, ReportFormat::Vdr, ReportFormat::Html] {
        let files = render_files(&report, format, &View::default(), Some(&root), None).unwrap();
        let text = files.into_iter().map(|f| f.1).collect::<String>();
        assert!(text.contains("matched"), "{format:?}: {text}");
        texts.push(text);
    }
    for text in &texts {
        // The page has these words in its style and in the text about what a proof is.
        for word in ["proven", "Proven", "verified", "reachable"] {
            assert!(!text.to_lowercase().contains(&format!("proof: {word}")), "{word}: {text}");
            assert!(!text.contains(&format!("\"{word}\"")), "{word}: {text}");
        }
    }
    for text in &texts[..5] {
        assert!(!text.contains("proven") && !text.contains("verified"), "{text}");
    }
    assert!(texts[1].contains("1 finding rests on a pattern") || texts[1].contains("and 1 on a pattern"), "{}", texts[1]);
}

/// A report with every part that a rendering can show.
fn full() -> Report {
    let mut proven = finding("SQL injection in search", "db.py", 20, ProofState::Proven);
    proven.other_sinks =
        vec![OtherSink { file: "db.py".into(), line: Some(31), tag: None, state: ProofState::Mismatch }];
    proven.review = Some(Review {
        verdict: Verdict::Upheld,
        ground: None,
        reason: "No escaping on the path.".into(),
        citations: vec![Location { file: "db.py".into(), line: Some(20), tag: None }],
        check: None,
    });
    proven.reproduction = Some(Reproduction {
        state: ReproductionState::Reproduced,
        reason: "The marker was printed.".into(),
        method: None,
        runs: Vec::new(),
        image: Some("python:3.12".into()),
        command: Some("python test.py".into()),
        files: vec!["reproduce/test.py".into()],
        output: Some("MARKER\n".into()),
    });
    proven.rating = Some(Rating {
        severity: Severity::High,
        baseline: Severity::Medium,
        reasons: vec!["Reachable without login.".into()],
    });
    let second = finding("SQL injection in export", "db.py", 40, ProofState::Proven);
    let mut rejected = finding("SQL injection in admin", "admin.py", 5, ProofState::Proven);
    rejected.asserted = false;
    rejected.confidence = Confidence::Low;
    rejected.review = Some(Review {
        verdict: Verdict::Refuted,
        ground: Some(RefutationGround::Authorized),
        reason: "Only an administrator reaches it.".into(),
        citations: vec![],
        check: Some(crate::agent::record::GroundCheck::verified("shown")),
    });
    let mut low = finding("Verbose error", "web.py", 7, ProofState::NotAssessed);
    low.severity = Severity::Low;
    low.cwe = None;
    low.settle(None);

    let group = Group {
        id: "G-0123456789abcdef".into(),
        cause: "Queries are built by concatenation".into(),
        findings: vec![proven.id.clone(), second.id.clone()],
    };
    let mut report = report(vec![proven, second, rejected, low], true);
    report.groups = vec![group];
    report
}

fn render(report: &Report, format: ReportFormat, view: &View) -> String {
    let files = render_files(report, format, view, None, None).unwrap();
    assert_eq!(files.len(), 1);
    files[0].1.clone()
}

#[test]
fn the_short_form() {
    let report = full();
    let id = |n: usize| report.findings[n].id.clone();
    let expected = format!(
        "# Security report

Project: `/work/shop`

2 findings rest on an analyzer and 0 on a pattern or a name in the code, and 1 on a claim that nothing checked.

## One cause: Queries are built by concatenation (G-0123456789abcdef)

### {first}: SQL injection in search

**Severity:** High | **Confidence:** Confirmed | **CWE:** CWE-89

- **Source:** `in.py`:1
- **Sink:** `db.py`:20
- **Other sinks:** `db.py`:31 (mismatch (what was found does not match the claim))
- **Impact:** Input that reaches the sink can change the database statement.
- **Proof:** proven: why
- **Witness:** in.py:1 `q = request.args[\"q\"]` -> db.py:20 `run(q)` (2 steps)
- **Review:** upheld (a refuter looked for a reason against it and found none)
- **Reproduction:** reproduced in a sandbox
- **Fix:** Use a parameterized query.

### {second}: SQL injection in export
",
        first = id(0),
        second = id(1),
    );
    let short = render(&report, ReportFormat::Short, &View::default());
    assert!(short.starts_with(&expected), "{short}");
    let end = "_1 finding(s) not asserted and hidden (1 refuted by review). See \
               report.detailed.md and report.json._

## Coverage

Every stage of the run completed. That is the extent of this run, not of the code.

- **Languages:** python
- **Analyzers:** atom (3)
- **Entry points:** `GET /search`
- **Stages:**
  - recon: completed
  - reporter: completed
";
    assert!(short.ends_with(end), "{short}");
}

#[test]
fn the_detailed_form() {
    let report = full();
    let detailed = render(&report, ReportFormat::Detailed, &View::default());
    for part in [
        "## One cause: Queries are built by concatenation",
        "#### Evidence",
        "1. `in.py`:1 in `handle`: `q = request.args[\"q\"]`\n2. `db.py`:20 in `handle`: `run(q)`",
        "Run this expression in the chennai console on an atom of the same code:\n\n\
         ```text\nsink.reachableByFlows(src)\n```",
        "- **Cited:** `db.py`:20",
        "- **Image:** `python:3.12`",
        "Command:\n\n```text\npython test.py\n```",
        "Output:\n\n```text\nMARKER\n```",
        "Medium without a threat model, High under the rubric.",
        "## Rejected findings",
        "Refuted by the refuter (access is checked)",
        "- **Reason:** Only an administrator reaches it.",
        "## Coverage",
    ] {
        assert!(detailed.contains(part), "missing {part:?} in {detailed}");
    }
    let rejected = detailed.split("## Rejected findings").nth(1).unwrap();
    assert!(rejected.contains("SQL injection in admin"));
}

#[test]
fn a_minimum_severity_hides_and_counts() {
    let report = full();
    let view = View { min_severity: Some(Severity::Medium), include_low_value: false };
    let line = "1 finding(s) below the minimum severity Medium are hidden.";
    for format in [ReportFormat::Short, ReportFormat::Detailed] {
        let text = render(&report, format, &view);
        assert!(text.contains(line) && !text.contains("Verbose error"), "{text}");
    }
    let sarif: Value = serde_json::from_str(&render(&report, ReportFormat::Sarif, &view)).unwrap();
    assert_eq!(sarif["runs"][0]["properties"]["belowMinimumSeverity"], 1);
    assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 2);
    let vdr = render(&report, ReportFormat::Vdr, &view);
    assert!(!vdr.contains("Verbose error"));
}

#[test]
fn an_incomplete_run_says_so_first_and_never_reads_as_clean() {
    for findings in [vec![], vec![finding("t", "a.py", 1, ProofState::Refuted)]] {
        let report = report(findings, false);
        for format in [ReportFormat::Short, ReportFormat::Detailed] {
            let text = render(&report, format, &View::default());
            assert!(text.starts_with("# Security report (incomplete run)\n\n> **This run is"));
            assert!(text.contains("reporter (declined by the model)"), "{text}");
            let lower = text.to_lowercase();
            for claim in ["no vulnerabilities", "is safe", "is secure", "no issues"] {
                assert!(!lower.contains(claim), "{text}");
            }
        }
        let sarif: Value =
            serde_json::from_str(&render(&report, ReportFormat::Sarif, &View::default())).unwrap();
        let invocation = &sarif["runs"][0]["invocations"][0];
        assert_eq!(invocation["executionSuccessful"], false);
        assert_eq!(invocation["toolExecutionNotifications"][0]["level"], "error");
    }
}

const HOSTILE: &str = "x\n# Heading\n[link](https://evil.example) ![i](http://e/p.png) \
<img src=x onerror=alert(1)> `code` ``` www.evil.example @maintainer #12 \u{202e}gpj.exe \u{1b}[31m";

pub fn hostile() -> Report {
    let mut f = finding(HOSTILE, "dir/`a`](x)<b>.py", 3, ProofState::Proven);
    f.cwe = Some(HOSTILE.into());
    f.remediation = Some(HOSTILE.into());
    f.proof.reason = HOSTILE.into();
    f.proof.reference = format!("```\n{HOSTILE}\n````");
    for step in &mut f.proof.witness.as_mut().unwrap().steps {
        step.code = HOSTILE.into();
        step.method = HOSTILE.into();
    }
    f.sanitizers_checked = vec![HOSTILE.into()];
    f.grounded_by = Some(HOSTILE.into());
    f.review = Some(Review {
        verdict: Verdict::Upheld,
        ground: None,
        reason: HOSTILE.into(),
        citations: vec![f.sink.clone()],
        check: None,
    });
    f.reproduction = Some(Reproduction {
        state: ReproductionState::Reproduced,
        reason: HOSTILE.into(),
        method: None,
        runs: Vec::new(),
        image: Some(HOSTILE.into()),
        command: Some(format!("~~~\n```\n{HOSTILE}")),
        files: vec![HOSTILE.into()],
        output: Some(format!("```````\n{HOSTILE}")),
    });
    let mut report = report(vec![f], false);
    report.path = Some(HOSTILE.into());
    report.coverage.entry_points = vec![HOSTILE.into()];
    report.coverage.not_assessed = vec![HOSTILE.into()];
    report.coverage.stages[1].name = HOSTILE.into();
    report
}

/// The text of a Markdown document without its code blocks and code spans: what a viewer would
/// read as markup.
fn prose(markdown: &str) -> String {
    let mut out = String::new();
    let mut fence: Option<usize> = None;
    for line in markdown.lines() {
        let ticks = line.len() - line.trim_start_matches('`').len();
        match fence {
            Some(open) => {
                if ticks >= open && line.trim_matches('`').is_empty() {
                    fence = None;
                }
            }
            None if ticks >= 3 => fence = Some(ticks),
            None => {
                out.push_str(&without_spans(line));
                out.push('\n');
            }
        }
    }
    assert!(fence.is_none(), "an open code block: {markdown}");
    out
}

/// Drop code spans as CommonMark reads them: a run of backticks closed by a run of equal length.
fn without_spans(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let run = |from: usize| chars[from..].iter().take_while(|c| **c == '`').count();
    let (mut at, mut out) = (0, String::new());
    while at < chars.len() {
        if chars[at] == '\\' && at + 1 < chars.len() {
            out.extend(&chars[at..at + 2]);
            at += 2;
            continue;
        }
        if chars[at] != '`' {
            out.push(chars[at]);
            at += 1;
            continue;
        }
        let open = run(at);
        let mut end = at + open;
        while end < chars.len() && run(end) != open {
            end += run(end).max(1);
        }
        assert!(end < chars.len(), "an open code span: {line}");
        at = end + open;
    }
    out
}

/// Whether `c` occurs without a backslash before it.
fn unescaped(text: &str, c: char) -> bool {
    let mut escaped = false;
    text.chars().any(|x| {
        let found = x == c && !escaped;
        escaped = x == '\\' && !escaped;
        found
    })
}

#[test]
fn hostile_text_stays_text() {
    let report = hostile();
    let view = View::default();
    let mut documents =
        vec![render(&report, ReportFormat::Short, &view), render(&report, ReportFormat::Detailed, &view)];
    documents.extend(
        render_files(&report, ReportFormat::Advisory, &view, None, None).unwrap().into_iter().map(|f| f.1),
    );
    assert_eq!(documents.len(), 3);
    for document in documents {
        assert!(!document.contains('\u{1b}') && !document.contains('\u{202e}'), "{document}");
        let prose = prose(&document);
        for line in prose.lines() {
            assert!(!line.starts_with("# Heading") && !line.starts_with("[link]"), "{line}");
            // The only quote is chennai's own notice.
            let body = line.strip_prefix("> ").unwrap_or(line);
            for c in ['<', '[', ']'] {
                assert!(!unescaped(body, c), "{c} in {line}");
            }
        }
        for active in ["://", "www.", "@maintainer", "#12"] {
            assert!(!prose.contains(active), "{active} in {prose}");
        }
    }
}

fn validator(name: &str) -> jsonschema::Validator {
    let load = |name: &str| -> Value {
        let path = format!("{}/tests-data/schemas/{name}", env!("CARGO_MANIFEST_DIR"));
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    };
    let registry = jsonschema::Registry::new()
        .extend([
            ("http://cyclonedx.org/schema/spdx.schema.json", load("spdx.schema.json")),
            ("http://cyclonedx.org/schema/jsf-0.82.schema.json", load("jsf-0.82.schema.json")),
        ])
        .unwrap()
        .prepare()
        .unwrap();
    jsonschema::options()
        .with_registry(&registry)
        .should_validate_formats(true)
        .build(&load(name))
        .unwrap()
}

fn assert_valid(schema: &str, document: &str) -> Value {
    let document: Value = serde_json::from_str(document).unwrap();
    let errors: Vec<String> = validator(schema)
        .iter_errors(&document)
        .map(|e| format!("{}: {e}", e.instance_path()))
        .collect();
    assert!(errors.is_empty(), "{errors:?}\n{document:#}");
    document
}

/// Findings in places that need care: outside the root, without a line, with odd characters.
fn awkward() -> Report {
    let mut outside = finding("outside [x]", "/opt/a b/x#1.py", 2, ProofState::Proven);
    outside.cwe = Some("not-a-cwe".into());
    let mut binary = finding("no line", "C:/bin/app.exe", 1, ProofState::NotAssessed);
    binary.sink.line = None;
    binary.source.line = None;
    binary.severity = Severity::Info;
    report(vec![outside, binary], false)
}

#[test]
fn sarif_suppresses_what_a_person_set_aside() {
    use crate::agent::triage::{Triage, TriageState};
    let decided = |file: &str, state| {
        let mut f = finding("t", file, 3, ProofState::Proven);
        f.set_triage(Some(Triage { state, reason: Some("why".into()), until: None }));
        f
    };
    let all = vec![
        decided("a.py", TriageState::Accepted),
        decided("b.py", TriageState::Dismissed),
        decided("c.py", TriageState::Postponed),
    ];
    let report = report(all, true);
    let sarif = super::sarif::render(&report, &View::default());
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);
    assert!(results[0].get("suppressions").is_none());
    assert_eq!(results[1]["suppressions"][0]["justification"], "dismissed: why");
    assert_eq!(results[2]["suppressions"][0]["status"], "underReview");
    let short = crate::agent::markdown::short(&report, &View::default());
    assert!(short.contains("**Decision:** accepted: why"), "{short}");
    assert!(short.contains("2 finding(s) not asserted and hidden (1 dismissed, 1 postponed)"), "{short}");
}

#[test]
fn sarif_is_valid_and_names_places_and_rules() {
    for report in [full(), hostile(), awkward(), report(vec![], true)] {
        let text = render(&report, ReportFormat::Sarif, &View::default());
        assert_valid("sarif-schema-2.1.0.json", &text);
    }
    let report = full();
    let text = render(&report, ReportFormat::Sarif, &View::default());
    let sarif = assert_valid("sarif-schema-2.1.0.json", &text);
    let run = &sarif["runs"][0];
    let result = &run["results"][0];
    assert_eq!(result["ruleId"], "CWE-89");
    assert_eq!(result["level"], "error");
    assert_eq!(result["partialFingerprints"]["chennai/v1"], report.findings[0].fingerprint);
    assert_eq!(
        result["locations"][0]["physicalLocation"]["artifactLocation"],
        serde_json::json!({"uri": "db.py", "uriBaseId": "SRCROOT"})
    );
    let flow = &result["codeFlows"][0]["threadFlows"][0]["locations"];
    assert_eq!(flow.as_array().unwrap().len(), 2);
    let rule = &run["tool"]["driver"]["rules"][0];
    assert_eq!(rule["properties"]["security-severity"], "8.0");
    assert_eq!(run["results"].as_array().unwrap().len(), 3, "the rejected finding is left out");
    assert_eq!(run["properties"]["notAssertedLeftOut"], 1);

    // The validator does reject what the schema does not allow.
    let mut broken = sarif.clone();
    broken["runs"][0]["results"][0]["level"] = serde_json::json!("fatal");
    assert!(!validator("sarif-schema-2.1.0.json").is_valid(&broken));

    let odd = render(&awkward(), ReportFormat::Sarif, &View::default());
    assert!(odd.contains("file:///opt/a%20b/x%231.py") && odd.contains("file:///C:/bin/app.exe"));
    assert!(odd.contains("chennai/unclassified") && odd.contains("outside \\\\[x\\\\]"));
}

#[test]
fn the_vdr_is_valid_and_affects_a_component_it_holds() {
    let root = RootComponent {
        bom_ref: Some("pkg:pypi/shop@1.2".into()),
        component_type: "application".into(),
        name: "shop".into(),
        version: Some("1.2".into()),
        purl: Some("pkg:pypi/shop@1.2".into()),
        group: None,
    };
    for report in [full(), hostile(), awkward(), report(vec![], true)] {
        for root in [Some(&root), None] {
            let files = render_files(&report, ReportFormat::Vdr, &View::default(), root, None).unwrap();
            let vdr = assert_valid("bom-1.6.schema.json", &files[0].1);
            let component = &vdr["metadata"]["component"]["bom-ref"];
            for vulnerability in vdr["vulnerabilities"].as_array().unwrap() {
                assert_eq!(&vulnerability["affects"][0]["ref"], component);
            }
        }
    }
    let files = render_files(&full(), ReportFormat::Vdr, &View::default(), Some(&root), None).unwrap();
    let vdr: Value = serde_json::from_str(&files[0].1).unwrap();
    let vulnerabilities = vdr["vulnerabilities"].as_array().unwrap();
    assert_eq!(vulnerabilities.len(), 3);
    assert_eq!(vulnerabilities[0]["analysis"]["state"], "exploitable");
    assert_eq!(vulnerabilities[1]["analysis"]["state"], "in_triage");
    assert_eq!(vulnerabilities[0]["cwes"], serde_json::json!([89]));
    let mut broken = vdr.clone();
    broken["vulnerabilities"][0]["analysis"]["state"] = serde_json::json!("open");
    assert!(!validator("bom-1.6.schema.json").is_valid(&broken));
}

#[test]
fn advisories_are_drafts_of_confirmed_findings_only() {
    let report = full();
    let files = render_files(&report, ReportFormat::Advisory, &View::default(), None, None).unwrap();
    // Not the rejected one, and not the one that was never proven.
    let names: Vec<&str> = files.iter().map(|f| f.0.as_str()).collect();
    assert_eq!(names.len(), 2, "{names:?}");
    assert_eq!(names[0], format!("advisory-{}.md", report.findings[0].id));
    for (_, draft) in &files {
        assert!(draft.starts_with("# DRAFT advisory: "), "{draft}");
        assert!(draft.contains("A person must review and send this."), "{draft}");
    }
}

#[test]
fn a_finding_inside_a_dependency_has_its_own_section_and_is_not_asserted() {
    let mut inside = finding("Prototype pollution", "node_modules/merge/index.js", 5, ProofState::Proven);
    inside.source.file = "node_modules/merge/index.js".into();
    inside.settle(None);
    let mut through = finding("Injection through a package", "node_modules/db/run.js", 9, ProofState::Proven);
    through.source.file = "src/app.js".into();
    through.settle(None);
    assert!(!inside.asserted && through.asserted);
    let report = report(vec![inside, through], true);
    let short = crate::agent::markdown::short(&report, &View::default());
    let (findings, dependencies) = short.split_once("## In dependencies").unwrap();
    assert!(findings.contains("Injection through a package") && !findings.contains("Prototype pollution"));
    assert!(dependencies.contains("Prototype pollution") && short.contains("1 in dependencies"), "{short}");
}
