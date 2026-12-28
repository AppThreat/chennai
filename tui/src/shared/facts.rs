//! What an analyzer objects to at one place, without a path that leads there.

use regex::Regex;
use serde_json::Value;
use std::sync::LazyLock;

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
            // An action that the code opens to anyone by name, such as a sign-in, is open on purpose.
            severity: if text(&f["Kind"]) == "SensitiveUnauthenticatedEndpoint" && text(&f["Evidence"]).contains("[AllowAnonymous]") {
                "low".into()
            } else {
                text(&f["Severity"])
            },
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

/// The settings of TLS that atom writes beside its slices.
pub fn of_tls_records(report: &Value) -> Vec<Fact> {
    let records = report["records"].as_array().into_iter().flatten();
    records
        .flat_map(|r| match text(&r["type"]).as_str() {
            "tls-setting" => of_tls_record(r),
            CIPHER => vec![cipher_fact(r)],
            _ => Vec::new(),
        })
        .collect()
}

/// The type of a record that [`broken_ciphers`] makes.
const CIPHER: &str = "broken-cipher";

/// Records of the broken ciphers that the crypto flows of `atom reachables --include-crypto` name,
/// also those that reach no operation, such as a cipher that is only stored or returned. They have
/// the shape of the records that atom writes, so that they are kept with them.
pub fn broken_ciphers(slices: &Value) -> Vec<Value> {
    let flows = slices.as_array().or_else(|| slices["reachables"].as_array()).into_iter().flatten();
    let tagged = |step: &Value, tag: &str| text(&step["tags"]).split(", ").any(|t| t == tag);
    let steps = flows.flat_map(|flow| {
        let steps: Vec<&Value> = flow["flows"].as_array().into_iter().flatten().collect();
        // Each step, with the lines of the calls that a name written as text goes to, which a rule
        // about calls may report. A call that stands for an algorithm is named on its own.
        steps.clone().into_iter().enumerate().map(move |(at, step)| {
            let literal = text(&step["label"]) == "LITERAL";
            let later = steps[at..].iter().filter(|s| literal && text(&s["label"]) == "CALL");
            let here = later.filter(|s| s["parentFileName"] == step["parentFileName"]);
            (step, here.map(|s| s["lineNumber"].clone()).collect::<Vec<_>>())
        })
    });
    let mut found: Vec<Value> = steps
        .filter(|(step, _)| tagged(step, "crypto-algorithm"))
        .filter_map(|(step, uses)| {
            // A literal holds the name of a transformation, a call is named after the algorithm.
            let literal = text(&step["label"]) == "LITERAL";
            let name = if literal { &step["code"] } else { &step["name"] };
            let name = text(name).trim_matches(['"', '\'', '`']).to_string();
            crate::scan::calls::is_weak_transformation(&name).then(|| {
                serde_json::json!({
                    "type": CIPHER, "name": name,
                    "file": step["parentFileName"], "line": step["lineNumber"], "uses": uses,
                })
            })
        })
        .collect();
    found.sort_by_key(|r| (text(&r["file"]), line(&r["line"]), text(&r["name"])));
    // One record for a place, with the operations of all flows from it.
    found.dedup_by(|next, kept| {
        let same = ["file", "line", "name"].iter().all(|k| next[*k] == kept[*k]);
        if same && let (Some(more), Some(uses)) = (next["uses"].as_array().cloned(), kept["uses"].as_array_mut()) {
            uses.extend(more.into_iter().filter(|line| !uses.contains(line)).collect::<Vec<_>>());
        }
        same
    });
    found
}

fn cipher_fact(record: &Value) -> Fact {
    Fact {
        rule: "weak-cipher".into(),
        cwe: Some("CWE-327".into()),
        severity: "high".into(),
        unsure: false,
        title: format!("A broken cipher or ECB mode is named ({})", text(&record["name"])),
        file: text(&record["file"]),
        line: line(&record["line"]),
        advice: Some("Use an authenticated mode such as AES-GCM with a new nonce for each message.".into()),
        reference: "rule weak-cipher".into(),
    }
}

fn of_tls_record(record: &Value) -> Vec<Fact> {
    let setting = text(&record["setting"]);
    // Only what the code fixes. The value of a parameter is not known.
    let is_fixed = |v: &&Value| matches!(text(&v["kind"]).as_str(), "literal" | "constant");
    let values: Vec<String> =
        record["values"].as_array().into_iter().flatten().filter(is_fixed).map(|v| text(&v["value"])).collect();
    let weak = match setting.as_str() {
        "protocol" | "protocols" | "min-version" | "max-version" => {
            values.iter().find(|v| is_old_tls(v)).map(|v| ("old-tls-version", format!("TLS is set to a version that is no longer safe ({v})")))
        }
        "cipher-suites" | "cipher-suites-tls13" => {
            values.iter().find_map(|v| weak_suite(v)).map(|v| ("weak-tls-cipher", format!("TLS is allowed to use a broken cipher ({v})")))
        }
        _ => None,
    };
    weak.map(|(rule, title)| tls_fact(rule, title, text(&record["file"]), line(&record["line"]))).into_iter().collect()
}

pub fn tls_fact(rule: &str, title: String, file: String, line: Option<u32>) -> Fact {
    Fact {
        rule: rule.into(),
        cwe: Some("CWE-327".into()),
        severity: "medium".into(),
        unsure: false,
        title,
        file,
        line,
        advice: Some("Allow only TLS 1.2 and 1.3, with the cipher suites that the library has as its default.".into()),
        reference: format!("rule {rule}"),
    }
}

/// Whether a value names SSL or a version of TLS before 1.2. Names that stand for all versions, such as
/// `SSLv23_method` or `PROTOCOL_TLS`, do not count.
pub fn is_old_tls(value: &str) -> bool {
    static OLD: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(^|[^a-z0-9]|_)(ssl_?v?[23](_version|_method|_client|_server)?|tls_?v?1([._]?[01])?(_version|_(client_|server_)?method|_client|_server)?)$").unwrap()
    });
    // For curl this is "1.0 or later".
    OLD.is_match(value.trim()) && !value.contains("CURL_SSLVERSION_TLSv1") || value.contains("CURL_SSLVERSION_TLSv1_0") || value.contains("CURL_SSLVERSION_TLSv1_1")
}

/// The first broken cipher suite in a list for OpenSSL or a name of the standard.
pub fn weak_suite(value: &str) -> Option<String> {
    static WEAK: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(^|[-_+])(RC4|ARCFOUR|DES|3DES|DES40|RC2|NULL|eNULL|aNULL|EXPORT|EXPORT40|EXP|anon|ADH|AECDH|MD5)([-_+]|$)").unwrap()
    });
    let names = value.split([':', ',', ' ', ';']).map(str::trim);
    names.filter(|n| !n.starts_with(['!', '-'])).find(|n| WEAK.is_match(n)).map(String::from)
}

/// Keys that are too short and broken cipher suites in the inventory of golem.
pub fn of_golem_crypto(crypto: &Value) -> Vec<Fact> {
    let place = |record: &Value| {
        let start = &record["range"]["start"];
        (text(&start["filename"]), line(&start["line"]))
    };
    let list = |key: &str| crypto[key].as_array().into_iter().flatten().filter(|r| text(&r["usageScope"]) != "test");
    let short = |r: &&Value| {
        let size: Option<u32> = r["properties"]["keySize"].as_str().and_then(|s| s.parse().ok());
        text(&r["operationType"]) == "key-generation" && size.is_some_and(|s| s < MIN_RSA_BITS)
    };
    let keys = list("operations").filter(short).map(|r| {
        let (file, line) = place(r);
        short_key(&text(&r["algorithm"]), file, line)
    });
    let suites = list("protocols").filter_map(|r| {
        let suite = weak_suite(r["properties"]["cipherSuites"].as_str()?)?;
        let (file, line) = place(r);
        Some(tls_fact("weak-tls-cipher", format!("TLS is allowed to use a broken cipher ({suite})"), file, line))
    });
    keys.chain(suites).collect()
}

/// Shorter keys of RSA, DSA and Diffie-Hellman can be broken.
pub const MIN_RSA_BITS: u32 = 2048;

pub fn short_key(name: &str, file: String, line: Option<u32>) -> Fact {
    Fact {
        rule: "short-key".into(),
        cwe: Some("CWE-326".into()),
        severity: "medium".into(),
        unsure: false,
        title: format!("A key is made that is too short ({name})"),
        file,
        line,
        advice: Some("Use at least 3072 bits for a new key of RSA, or a key on the curve P-256 or X25519.".into()),
        reference: "rule short-key".into(),
    }
}

/// The findings in the shape that golem, rusi and kosi share for code that opts out of memory safety.
pub fn of_memory_contract(findings: &Value) -> Vec<Fact> {
    let findings = findings.as_array().into_iter().flatten();
    findings
        .map(|f| Fact {
            rule: text(&f["ruleId"]),
            cwe: f["cwe"].as_u64().map(|n| format!("CWE-{n}")),
            severity: text(&f["severity"]),
            unsure: text(&f["confidence"]) == "low",
            title: text(&f["message"]),
            file: text(&f["file"]),
            line: line(&f["line"]),
            advice: Some("Check the bounds and the lifetime of the memory before the unchecked access, or use the safe API.".into()),
            reference: text(&f["fingerprint"]),
        })
        .collect()
}

/// The memory findings of a golem report. It names a file from the directory of its module, and here the
/// name starts at the directory that was analyzed.
pub fn of_golem_memory(report: &Value) -> Vec<Fact> {
    let items = |key: &str| report[key].as_array().into_iter().flatten();
    let root = std::path::Path::new(report["options"]["directory"].as_str().unwrap_or(""));
    let mut found = of_memory_contract(&report["memorySafetyFindings"]);
    for (fact, finding) in found.iter_mut().zip(items("memorySafetyFindings")) {
        let function = finding["function"].as_str().unwrap_or("");
        let inside = |module: &Value| {
            let name = module["path"].as_str().unwrap_or("");
            let rest = function.trim_start_matches(['(', '*']).strip_prefix(name);
            rest.is_some_and(|r| r.starts_with(['.', '/']))
        };
        let place = |module: &Value| {
            let file = std::path::Path::new(module["dir"].as_str()?).join(&fact.file);
            let known = items("files").any(|f| f["path"].as_str().is_some_and(|p| file == std::path::Path::new(p)));
            let own = file.strip_prefix(root).ok()?;
            known.then(|| own.to_string_lossy().replace('\\', "/"))
        };
        let modules = || items("modules");
        let named = modules().filter(|m| inside(m)).find_map(place).or_else(|| modules().find_map(place));
        if let Some(file) = named {
            fact.file = file;
        }
    }
    found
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
    fn old_versions_and_broken_ciphers_of_tls_are_told_apart() {
        for old in ["SSLv3", "TLSv1", "TLSv1.1", "ssl.PROTOCOL_TLSv1", "ssl.TLSVersion.TLSv1_1", "TLS1_VERSION",
            "SSL3_VERSION", "TLSv1_1_client_method", "CURL_SSLVERSION_TLSv1_0", "STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT",
            "OpenSSL::SSL::TLS1_1_VERSION", ":TLSv1"]
        {
            assert!(is_old_tls(old), "{old}");
        }
        for new in ["TLS", "TLSv1.2", "TLSv1.3", "ssl.PROTOCOL_TLS_CLIENT", "SSLv23_method", "ssl.PROTOCOL_SSLv23",
            "TLS1_2_VERSION", "CURL_SSLVERSION_TLSv1", "CURL_SSLVERSION_TLSv1_2", "TLS_method", "ssl.TLSVersion.TLSv1_2"]
        {
            assert!(!is_old_tls(new), "{new}");
        }
        assert_eq!(weak_suite("HIGH:!aNULL:!MD5:!RC4"), None);
        assert_eq!(weak_suite("TLS_AES_128_GCM_SHA256"), None);
        assert_eq!(weak_suite("ECDHE-RSA-AES128-SHA:DES-CBC3-SHA").as_deref(), Some("DES-CBC3-SHA"));
        assert_eq!(weak_suite("TLS_RSA_WITH_RC4_128_SHA").as_deref(), Some("TLS_RSA_WITH_RC4_128_SHA"));
        let record = |setting: &str, value: &str, kind: &str| {
            let r = json!({"type": "tls-setting", "file": "a.py", "line": 3, "setting": setting,
                "values": [{"value": value, "kind": kind}]});
            of_tls_records(&json!({"version": 1, "records": [r, {"type": "other"}]})).len()
        };
        assert_eq!(record("min-version", "TLS1_VERSION", "constant"), 1);
        assert_eq!(record("min-version", "TLS1_VERSION", "unknown"), 0);
        assert_eq!(record("options", "SSL_OP_NO_TLSv1", "constant"), 0);
        assert_eq!(record("cipher-suites", "RC4-SHA", "literal"), 1);
    }

    #[test]
    fn a_broken_cipher_of_the_crypto_flows_is_a_record() {
        let step = |label: &str, name: &str, code: &str, tags: &str, line: u32| json!({"label": label, "name": name,
            "code": code, "tags": tags, "parentFileName": "a.py", "lineNumber": line});
        let slices = json!([
            {"flows": [step("CALL", "TripleDES", "algorithms.TripleDES(k)", "crypto, crypto-algorithm", 3)]},
            {"flows": [step("LITERAL", "", "\"des-ede3-cbc\"", "crypto-algorithm", 4),
                step("CALL", "createCipheriv", "createCipheriv(a)", "crypto, crypto-generate", 4)]},
            {"flows": [step("CALL", "SHA1", "hashes.SHA1()", "crypto, crypto-algorithm", 5)]},
            {"flows": [step("CALL", "TripleDES", "algorithms.TripleDES(k)", "crypto, crypto-algorithm", 3)]},
        ]);
        let records = json!({"records": broken_ciphers(&slices)});
        let found: Vec<_> = of_tls_records(&records).into_iter().map(|f| (f.rule, f.line)).collect();
        assert_eq!(found, [("weak-cipher".to_string(), Some(3)), ("weak-cipher".to_string(), Some(4))]);
    }

    #[test]
    fn a_cipher_that_is_named_as_text_is_used_by_the_calls_it_goes_to() {
        let step = |label: &str, code: &str, tags: &str, line: u32| json!({"label": label, "name": "getInstance",
            "code": code, "tags": tags, "parentFileName": "A.java", "lineNumber": line});
        let slices = json!([{"flows": [
            step("LITERAL", "\"DES\"", "crypto-algorithm", 5),
            step("CALL", "Cipher.getInstance(MODE)", "crypto", 10),
            step("CALL", "c.doFinal(x)", "crypto, crypto-generate", 11),
        ]}]);
        assert_eq!(broken_ciphers(&slices)[0]["uses"], json!([10, 11]));
    }

    #[test]
    fn a_call_before_a_cipher_in_a_flow_does_not_use_it() {
        let step = |name: &str, tags: &str, line: u32| json!({"label": "CALL", "name": name, "tags": tags,
            "parentFileName": "a.py", "lineNumber": line});
        let slices = json!([{"flows": [
            step("TripleDES", "crypto, crypto-algorithm", 12),
            step("new", "crypto, crypto-generate", 14),
        ]}]);
        assert_eq!(broken_ciphers(&slices)[0]["uses"], json!([]));
    }

    #[test]
    fn golem_gives_the_sizes_of_keys() {
        let key = |size: &str, scope: &str| json!({"operationType": "key-generation", "algorithm": "RSA",
            "usageScope": scope, "properties": {"keySize": size}, "range": {"start": {"filename": "/a.go", "line": 4}}});
        let report = json!({"operations": [key("1024", "runtime"), key("1024", "test"), key("3072", "runtime")],
            "protocols": [{"properties": {"cipherSuites": "TLS_RSA_WITH_RC4_128_SHA"},
                "range": {"start": {"filename": "/a.go", "line": 9}}}, {"properties": {}}]});
        let found: Vec<_> = of_golem_crypto(&report).into_iter().map(|f| (f.rule, f.line)).collect();
        assert_eq!(found, [("short-key".to_string(), Some(4)), ("weak-tls-cipher".to_string(), Some(9))]);
        assert!(of_golem_crypto(&json!(null)).is_empty());
    }

    #[test]
    fn three_analyzers_share_one_shape_for_memory() {
        let found = of_memory_contract(&json!([{"ruleId": "RUSI-MS-SEND-001", "cwe": 362, "severity": "high",
            "confidence": "low", "message": "m", "file": "src/a.rs", "line": 11, "fingerprint": "ab"}]));
        assert_eq!((found[0].cwe.as_deref(), found[0].line, found[0].unsure), (Some("CWE-362"), Some(11), true));
        assert!(of_memory_contract(&Value::Null).is_empty());
    }

    #[test]
    fn a_go_file_is_named_from_the_analyzed_directory() {
        let module = |path: &str, dir: &str| json!({"path": path, "dir": dir});
        let report = json!({
            "options": {"directory": "/w"},
            "modules": [module("example.com/a", "/w/a"), module("example.com/b", "/w/b")],
            "files": [{"path": "/w/a/m.go"}, {"path": "/w/b/m.go"}],
            "memorySafetyFindings": [
                {"file": "m.go", "line": 3, "function": "example.com/b.peek"},
                {"file": "gone.go", "line": 3, "function": "example.com/b.peek"},
            ],
        });
        let files: Vec<String> = of_golem_memory(&report).into_iter().map(|f| f.file).collect();
        assert_eq!(files, ["b/m.go", "gone.go"]);
    }

    #[test]
    fn memory_errors_have_a_place() {
        let report = json!([{"rule": "MS-1", "cwe": "CWE-787", "severity": "high", "confidence": "low",
            "message": "m", "file": "a.c", "line": 3, "fingerprint": "f"}]);
        let fact = &of_memory_safety(&report)[0];
        assert_eq!((fact.line, fact.unsure, fact.reference.as_str()), (Some(3), true, "f"));
    }
}
