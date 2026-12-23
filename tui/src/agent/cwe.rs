//! CWE families, shared by finding fingerprints and the benchmark scorer.
//!
//! `bench` includes this file by path, so it must not depend on the rest of the crate.

/// The family of a CWE identifier such as `CWE-89`, `cwe-89` or `89`.
///
/// Analysts and models often pick neighbouring identifiers for one weakness, so identifiers that
/// describe the same mistake share a family. Weaknesses with different fixes stay apart: SQL and
/// command injection are separate families. An identifier without a family is its own, as `CWE-n`.
pub fn cwe_family(cwe: &str) -> String {
    let trimmed = cwe.trim();
    let digits = match trimmed.get(..4) {
        Some(prefix) if prefix.eq_ignore_ascii_case("cwe-") => &trimmed[4..],
        _ => trimmed,
    };
    let Ok(n) = digits.parse::<u32>() else {
        return trimmed.to_ascii_uppercase();
    };
    let family = match n {
        77 | 78 | 88 => "command-injection",
        89 | 564 | 943 => "sql-injection",
        79 | 80 | 83 | 87 => "xss",
        94 | 95 | 96 | 1336 => "code-injection",
        93 | 113 | 117 => "crlf-injection",
        90 => "ldap-injection",
        611 | 776 | 827 => "xxe",
        22 | 23 | 35 | 36 | 73 => "path-traversal",
        502 => "deserialization",
        918 => "ssrf",
        601 => "open-redirect",
        284 | 285 | 639 | 862 | 863 => "authorization",
        287 | 288 | 290 | 306 => "authentication",
        259 | 321 | 798 => "hardcoded-secret",
        326 | 327 | 328 | 916 => "weak-crypto",
        330 | 331 | 338 => "weak-randomness",
        295 | 297 => "certificate-validation",
        200 | 209 | 497 | 532 => "info-leak",
        400 | 770 | 1333 => "resource-exhaustion",
        119..=122 | 125 | 787 | 788 => "memory-bounds",
        415 | 416 => "use-after-free",
        190 | 191 => "integer-overflow",
        362 | 367 => "race-condition",
        _ => return format!("CWE-{n}"),
    };
    family.to_string()
}

#[cfg(test)]
mod cwe_tests {
    use super::cwe_family;

    #[test]
    fn neighbouring_identifiers_share_a_family() {
        assert_eq!(cwe_family("CWE-77"), cwe_family("cwe-78"));
        assert_eq!(cwe_family("22"), cwe_family(" CWE-23 "));
        assert_eq!(cwe_family("CWE-787"), cwe_family("CWE-120"));
    }

    #[test]
    fn different_mistakes_stay_apart() {
        assert_ne!(cwe_family("CWE-78"), cwe_family("CWE-89"));
        assert_ne!(cwe_family("CWE-502"), cwe_family("CWE-400"));
        assert_ne!(cwe_family("CWE-119"), cwe_family("CWE-79"));
    }

    #[test]
    fn unknown_identifiers_are_their_own_family() {
        assert_eq!(cwe_family("cwe-9999"), "CWE-9999");
        assert_eq!(cwe_family("custom"), "CUSTOM");
        assert_eq!(cwe_family("ééé"), "ééé");
    }
}
