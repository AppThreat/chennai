//! Checking a claim against the records of a blint report.
//!
//! A binary has no source paths, so a finding about one is backed by a record: a hardening
//! finding, a capability review or a disassembled function. A reference names it as
//! `<kind>:<id>[@<file or symbol>]`, where `<kind>` is `finding`, `review` or `function`.
//! The record is proven when it belongs to the file or symbol the claim's sink names.

use super::BlintReports;
use crate::agent::proof::{Analyzer, Claim, Proof, ProofKind, ProofState, same_file};
use serde_json::Value;

const FORMAT: &str = "give finding:<id>, review:<id> or function:<id> as blint_findings, \
                      blint_capabilities and blint_disassembly print them";

/// One record of a report, reduced to what a reference and a claim can be compared with.
struct Record<'a> {
    ids: Vec<&'a str>,
    files: Vec<&'a str>,
    symbols: Vec<&'a str>,
}

impl Record<'_> {
    /// Whether `place` is one of the record's symbols, its file, or the archive that holds it.
    fn is_in(&self, place: &str) -> bool {
        // blint writes a member of an archive as `app.apk!lib/arm64-v8a/x.so`.
        let split = |p: &str| p.replace('!', "/");
        self.symbols.contains(&place)
            || self.files.iter().any(|file| {
                same_file(&split(place), &split(file))
                    || file.split_once('!').is_some_and(|(archive, _)| same_file(place, archive))
            })
    }
}

fn strings<'a>(object: &'a Value, keys: &[&str]) -> Vec<&'a str> {
    keys.iter()
        .filter_map(|k| object[*k].as_str())
        .filter(|s| !s.is_empty())
        .collect()
}

/// The records of one kind, or `None` when the report does not have that section.
fn records<'a>(reports: &'a BlintReports, kind: &str) -> Option<Vec<Record<'a>>> {
    let metadata = &reports.metadata.report;
    let (section, key) = match kind {
        "finding" => (&reports.findings, "findings"),
        "review" => (&reports.reviews, "reviews"),
        _ => {
            let functions = metadata["disassembled_functions"].as_object()?;
            let records = functions.iter().map(|(key, function)| {
                let mut symbols = strings(function, &["name", "address"]);
                symbols.push(key);
                Record {
                    ids: [vec![key.as_str()], strings(function, &["name"])].concat(),
                    files: strings(metadata, &["name", "file_path"]),
                    symbols,
                }
            });
            return Some(records.collect());
        }
    };
    let list = section.as_ref()?.report[key].as_array()?;
    let records = list.iter().map(|r| {
        let evidence = r["evidence"].as_array().into_iter().flatten();
        Record {
            ids: strings(r, &["id", "finding_id", "review_id"]),
            files: strings(r, &["filename", "exe_name"]),
            symbols: evidence.flat_map(|e| strings(e, &["function", "pattern"])).collect(),
        }
    });
    Some(records.collect())
}

/// blint states its version only in the SBOM it writes.
fn analyzer(reports: &BlintReports) -> Analyzer {
    let version = reports.sbom.as_ref().and_then(|sbom| {
        sbom.report["metadata"]["tools"]["components"]
            .as_array()?
            .iter()
            .find(|t| t["name"] == "blint")?["version"]
            .as_str()
            .map(String::from)
    });
    let artifact = reports.metadata.report["name"]
        .as_str()
        .and_then(|n| n.rsplit(['/', '\\']).next())
        .filter(|n| !n.is_empty());
    Analyzer {
        name: "blint".into(),
        version,
        roots: artifact.map(String::from).into_iter().collect(),
    }
}

pub fn prove(reports: &BlintReports, claim: Claim<'_>, reference: Option<&str>) -> Proof {
    let reference = reference.map(str::trim).unwrap_or("");
    let proof = |state, reason: String| {
        Proof::without_witness(
            ProofKind::Evidence,
            state,
            reference,
            reason,
            Some(analyzer(reports)),
        )
    };
    if reference.is_empty() {
        return proof(
            ProofState::NotAssessed,
            format!("no blint record was cited; {FORMAT}"),
        );
    }
    let Some((kind @ ("finding" | "review" | "function"), rest)) = reference.split_once(':') else {
        return proof(
            ProofState::Error,
            format!("`{reference}` is not a blint reference; {FORMAT}"),
        );
    };
    // Symbol names may hold an `@`, as in `puts@plt`, and rule ids never do.
    let (id, place) = match rest.split_once('@') {
        Some((id, place)) if kind != "function" => (id, Some(place)),
        _ => (rest, None),
    };
    let Some(records) = records(reports, kind) else {
        return proof(
            ProofState::NotAssessed,
            format!("the blint report has no {kind} records"),
        );
    };
    let cited: Vec<&Record> = records.iter().filter(|r| r.ids.contains(&id)).collect();
    if cited.is_empty() {
        return proof(
            ProofState::Error,
            format!("the blint report has no {kind} `{id}`; {FORMAT}"),
        );
    }
    let claimed = claim.sink.file.as_str();
    let belonging = cited
        .iter()
        .filter(|r| r.is_in(claimed) && place.is_none_or(|p| r.is_in(p)))
        .count();
    let mut result = if belonging > 0 {
        proof(
            ProofState::Proven,
            format!("the report has this {kind} for {claimed}"),
        )
    } else {
        let mut files: Vec<&str> = cited.iter().filter_map(|r| r.files.first().copied()).collect();
        files.dedup();
        files.truncate(3);
        proof(
            ProofState::Mismatch,
            format!(
                "the {kind} `{id}` is for {}, not for what the claim names",
                files.join(", ")
            ),
        )
    };
    result.path_count = if belonging > 0 { belonging } else { cited.len() };
    result
}

#[cfg(test)]
mod tests {
    use crate::agent::proof::ProofState::{self, *};
    use crate::agent::proof::{Proof, ProofKind};
    use crate::blint::{BlintCtx, BlintReports};
    use crate::shared::LoadedReport;
    use crate::shared::flow_proof::testing::check;
    use serde_json::{Value, json};

    fn loaded(report: &str) -> Option<LoadedReport> {
        let report: Value = serde_json::from_str(report).unwrap();
        Some(LoadedReport { report: report.into(), report_path: String::new() })
    }

    /// Cut from blint 4.2.0 reports: the reviews, disassembly and SBOM of a small Mach-O
    /// executable that calls `system`, and the findings of an APK with two native libraries.
    fn ctx() -> BlintCtx {
        BlintCtx {
            reports: BlintReports {
                metadata: loaded(include_str!("fixtures/metadata-4.2.0.json")).unwrap(),
                findings: loaded(include_str!("fixtures/apk-findings-4.2.0.json")),
                reviews: loaded(include_str!("fixtures/reviews-4.2.0.json")),
                fuzzables: None,
                sbom: loaded(include_str!("fixtures/sbom-4.2.0.cdx.json")),
                callgraph_path: None,
                extra_callgraphs: Vec::new(),
                artifact_type: "MachO".to_string(),
            },
            artifact_path: String::new(),
        }
    }

    fn claim(file: &str, reference: &str) -> Proof {
        check(&ctx(), (file, 0), (file, 0), (!reference.is_empty()).then_some(reference))
    }

    fn assert_state(file: &str, reference: &str, state: ProofState) {
        let proof = claim(file, reference);
        assert_eq!(proof.state, state, "{file} {reference}: {}", proof.reason);
        assert_eq!(proof.kind, ProofKind::Evidence);
        assert!(proof.witness.is_none());
    }

    #[test]
    fn a_record_of_the_claimed_file_or_symbol_is_proven() {
        for (file, reference) in [
            ("vuln", "review:PROCESS_EXECUTION"),
            ("_system", "review:49838bd8fb1863146c347358578d17b9"),
            ("vuln", "review:PROCESS_EXECUTION@_system"),
            ("lib/arm64-v8a/libjnidyn.so", "finding:CHECK_CANARY"),
            ("libjnistat.so", "finding:CHECK_CANARY@libjnistat.so"),
            ("a5-jni-arm64-v8a.apk", "finding:d6d2e5d0b82a299d26ae1b9837b6d188"),
            ("_run_command", "function:0x100000460::_run_command"),
            ("bin/vuln", "function:_main"),
        ] {
            assert_state(file, reference, Proven);
        }
        let analyzer = claim("vuln", "review:PROCESS_EXECUTION").analyzer.unwrap();
        assert_eq!(analyzer.version.as_deref(), Some("4.2.0"));
        assert_eq!(analyzer.roots, ["vuln"]);
    }

    #[test]
    fn a_record_of_another_file_or_symbol_is_a_mismatch() {
        for (file, reference) in [
            ("other", "review:PROCESS_EXECUTION"),
            ("vuln", "review:PROCESS_EXECUTION@_execve"),
            ("libssl.so", "finding:CHECK_CANARY"),
            // The id names the finding of libjnidyn.so.
            ("libjnistat.so", "finding:d6d2e5d0b82a299d26ae1b9837b6d188"),
            ("_main", "function:_run_command"),
        ] {
            assert_state(file, reference, Mismatch);
        }
    }

    #[test]
    fn an_unknown_record_or_a_malformed_reference_is_an_error() {
        for reference in ["finding:CHECK_NOPE", "review:", "function:_exit", "CHECK_CANARY", "dataflow:1"] {
            assert_state("vuln", reference, Error);
        }
    }

    #[test]
    fn no_reference_and_no_section_are_not_assessed() {
        assert_state("vuln", "", NotAssessed);
        let mut bare = ctx();
        bare.reports.findings = None;
        bare.reports.reviews = None;
        bare.reports.metadata.report = json!({}).into();
        for reference in ["finding:CHECK_CANARY", "review:PROCESS_EXECUTION", "function:_main"] {
            let proof = check(&bare, ("vuln", 0), ("vuln", 0), Some(reference));
            assert_eq!(proof.state, NotAssessed, "{reference}");
        }
    }

    #[test]
    fn malformed_reports_do_not_panic() {
        for report in [
            json!(null),
            json!([1]),
            json!({ "findings": "x", "reviews": 2, "disassembled_functions": [] }),
            json!({ "findings": [null, { "id": 3 }], "reviews": [{ "id": "R", "evidence": "x" }], "disassembled_functions": { "": null }, "name": 1 }),
        ] {
            let mut broken = ctx();
            let report: Value = report;
            let as_loaded = || Some(LoadedReport { report: report.clone().into(), report_path: String::new() });
            broken.reports.findings = as_loaded();
            broken.reports.reviews = as_loaded();
            broken.reports.sbom = as_loaded();
            broken.reports.metadata.report = report.clone().into();
            for reference in ["finding:CHECK_CANARY", "review:R", "function:_main"] {
                let proof = check(&broken, ("a", 1), ("a", 1), Some(reference));
                assert_ne!(proof.state, Proven);
            }
            broken.query("findings", None, 5);
            broken.query("capabilities", None, 5);
        }
    }
}
