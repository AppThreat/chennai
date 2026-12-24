//! What an analyzer objects to at one place, without a path that leads there.

use serde_json::Value;

/// One record of an analyzer's report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fact {
    /// The analyzer's name for the check.
    pub rule: String,
    pub cwe: Option<String>,
    pub severity: String,
    /// The analyzer itself is not sure.
    pub unsure: bool,
    pub title: String,
    pub file: String,
    pub line: Option<u32>,
    pub advice: Option<String>,
    /// How the report names the record.
    pub reference: String,
}

fn text(value: &Value) -> String {
    value.as_str().unwrap_or_default().trim().to_string()
}

fn some(value: &Value) -> Option<String> {
    Some(text(value)).filter(|t| !t.is_empty())
}

fn line(value: &Value) -> Option<u32> {
    value.as_u64().and_then(|n| u32::try_from(n).ok()).filter(|n| *n > 0)
}

/// The objections of dosai's framework rules, in its report of methods.
pub fn of_dosai_methods(report: &Value) -> Vec<Fact> {
    let findings = report["SecurityFindings"].as_array().into_iter().flatten();
    findings
        .map(|f| Fact {
            rule: text(&f["Kind"]),
            cwe: some(&f["Cwe"]),
            severity: text(&f["Severity"]),
            unsure: text(&f["Confidence"]).eq_ignore_ascii_case("low"),
            title: text(&f["Title"]),
            file: text(&f["FileName"]),
            line: line(&f["LineNumber"]),
            advice: some(&f["Remediation"]),
            reference: text(&f["Id"]),
        })
        .collect()
}

/// The objections in dosai's report of cryptography.
pub fn of_dosai_crypto(report: &Value) -> Vec<Fact> {
    let findings = report["Findings"].as_array().into_iter().flatten();
    findings
        .map(|f| Fact {
            rule: text(&f["RuleId"]),
            cwe: some(&f["Cwe"]),
            severity: text(&f["Severity"]),
            unsure: text(&f["Confidence"]).eq_ignore_ascii_case("low"),
            title: text(&f["Summary"]),
            file: some(&f["Location"]["Path"]).unwrap_or_else(|| text(&f["Location"]["FileName"])),
            line: line(&f["Location"]["LineNumber"]),
            advice: some(&f["Recommendation"]),
            reference: text(&f["Id"]),
        })
        .collect()
}

/// What blint found missing or wrong in a binary. There are no lines in one.
pub fn of_blint(report: &Value) -> Vec<Fact> {
    let findings = report["findings"].as_array().into_iter().flatten();
    findings
        .map(|f| {
            let id = text(&f["id"]);
            Fact {
                // A missing hardening flag makes other weaknesses easier to use.
                cwe: Some("CWE-693".into()),
                severity: text(&f["severity"]),
                unsure: false,
                title: text(&f["title"]),
                file: some(&f["filename"]).unwrap_or_else(|| text(&f["exe_name"])),
                line: None,
                advice: some(&f["description"]),
                reference: format!("finding:{id}"),
                rule: id,
            }
        })
        .collect()
}

/// The findings of `atom memory-safety`.
pub fn of_memory_safety(report: &Value) -> Vec<Fact> {
    let findings = report.as_array().into_iter().flatten();
    findings
        .map(|f| Fact {
            rule: text(&f["rule"]),
            cwe: some(&f["cwe"]),
            severity: text(&f["severity"]),
            unsure: text(&f["confidence"]) == "low",
            title: text(&f["message"]),
            file: text(&f["file"]),
            line: line(&f["line"]),
            advice: None,
            reference: text(&f["fingerprint"]),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn blint_records_have_no_line() {
        let report = include_str!("../blint/fixtures/apk-findings-4.2.0.json");
        let facts = of_blint(&serde_json::from_str(report).unwrap());
        assert_eq!(facts.len(), 4);
        assert_eq!((facts[0].rule.as_str(), facts[0].line), ("CHECK_CANARY", None));
        assert_eq!(facts[0].reference, "finding:CHECK_CANARY");
        assert!(facts[0].file.ends_with("libjnidyn.so"));
    }

    #[test]
    fn dosai_records_come_from_two_reports() {
        let methods = json!({"SecurityFindings": [{"Id": "s1", "Kind": "ConfigSecurity", "Title": "t",
            "Severity": "medium", "Cwe": "CWE-16", "FileName": "a.json", "LineNumber": 0, "Confidence": "low"}]});
        let fact = &of_dosai_methods(&methods)[0];
        assert_eq!((fact.cwe.as_deref(), fact.line, fact.unsure), (Some("CWE-16"), None, true));
        let crypto = json!({"Findings": [{"Id": "c1", "RuleId": "DOSAI-CRYPTO-ECB-MODE", "Severity": "high",
            "Summary": "ECB", "Location": {"Path": "src/A.cs", "FileName": "A.cs", "LineNumber": 4}}]});
        let fact = &of_dosai_crypto(&crypto)[0];
        assert_eq!((fact.file.as_str(), fact.line), ("src/A.cs", Some(4)));
        assert!(of_dosai_methods(&json!({})).is_empty() && of_dosai_crypto(&json!(null)).is_empty());
    }

    #[test]
    fn memory_errors_have_a_place() {
        let report = json!([{"rule": "MS-1", "cwe": "CWE-787", "severity": "high", "confidence": "low",
            "message": "m", "file": "a.c", "line": 3, "fingerprint": "f"}]);
        let fact = &of_memory_safety(&report)[0];
        assert_eq!((fact.line, fact.unsure, fact.reference.as_str()), (Some(3), true, "f"));
    }
}
