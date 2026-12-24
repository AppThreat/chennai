//! What C# code shows over several lines: a serializer whose type a string chooses, and a secret that is
//! made from something that others know. Settings of one line are in the table of the text rules.

use super::files;
use super::source::without_comments;
use super::text::Texts;
use crate::agent::shell::confine_path;
use crate::shared::facts::Fact;
use regex::Regex;
use std::path::Path;
use std::sync::LazyLock;

/// Larger files are not read.
const MAX_BYTES: u64 = 1024 * 1024;
/// How far before a serializer the type that it gets is looked for.
const TYPE_LINES: usize = 30;
/// How many lines after a digest its result is looked for.
const RESULT_LINES: usize = 6;

/// A serializer that is made for a type that a string names. A text in quotes is fixed.
static BY_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\bnew\s+(?:XmlSerializer|DataContractSerializer|DataContractJsonSerializer)\s*\(\s*",
        r#"(?:Type\.GetType\(\s*(?:[^"\s)]|$)|(?P<variable>[a-z_]\w*)\s*[,)])"#,
    ))
    .unwrap()
});
/// A digest of a value that others know.
static KNOWN_DIGEST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:ComputeHash|HashData)\s*\([^;]*(?:email|user_?name|user_?id|login|DateTime\b)").unwrap()
});
/// A name that says that the value lets someone in.
static LETS_IN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)(?:\b\w*(?:reset|token|otp|invit|activation|verification|session)\w*(?:\.(?:key|code|token|value))?",
        r"|\b\w*(?:key|code)\s*)\s*=[^=]",
    ))
    .unwrap()
});

fn fact(rule: &str, cwe: &str, severity: &str, title: &str, file: &str, line: usize, advice: &str) -> Fact {
    Fact {
        rule: rule.into(),
        cwe: Some(cwe.into()),
        severity: severity.into(),
        unsure: true,
        title: title.into(),
        file: file.into(),
        line: Some(line as u32),
        advice: Some(advice.into()),
        reference: format!("rule {rule}"),
    }
}

fn findings(lines: &[String], file: &str) -> Vec<Fact> {
    let mut found = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if let Some(made) = BY_NAME.captures(line) {
            let from_name = made.name("variable").is_none_or(|v| {
                let given = format!(r"\b{}\s*=\s*(?:System\.)?Type\.GetType\(\s*[^\x22\s)]", regex::escape(v.as_str()));
                Regex::new(&given).is_ok_and(|g| lines[i.saturating_sub(TYPE_LINES)..i].iter().any(|l| g.is_match(l)))
            });
            if from_name {
                found.push(fact(
                    "serializer-type-from-text",
                    "CWE-502",
                    "high",
                    "The type that a serializer creates may be chosen by input",
                    file,
                    i + 1,
                    "Create the serializer for a fixed type, or choose the type from a fixed list of names.",
                ));
            }
        }
        if KNOWN_DIGEST.is_match(line)
            && lines.iter().skip(i).take(RESULT_LINES).any(|l| LETS_IN.is_match(l))
        {
            found.push(fact(
                "predictable-token",
                "CWE-340",
                "medium",
                "A key may be made from something that others know",
                file,
                i + 1,
                "Make the value with RandomNumberGenerator, and keep what it belongs to beside it.",
            ));
        }
    }
    found
}

/// Add what the C# files of the project show.
pub fn read(root: &Path, reports_dir: &Path, texts: &mut Texts) {
    let Some(files) = files::own_files(root, reports_dir) else { return };
    for file in files.iter().filter(|f| f.ends_with(".cs")) {
        let Ok(path) = confine_path(root, file) else { continue };
        if !path.metadata().is_ok_and(|m| m.is_file() && m.len() <= MAX_BYTES) {
            continue;
        }
        // The text rules say which files were too large or could not be read.
        let Ok(bytes) = std::fs::read(path) else { continue };
        let lines: Vec<String> =
            String::from_utf8_lossy(&bytes).lines().map(|l| without_comments(l, file)).collect();
        texts.facts.extend(findings(&lines, file));
    }
}

#[cfg(test)]
mod tests {
    use super::findings;

    fn lines(text: &str) -> Vec<(String, u32)> {
        let lines: Vec<String> = text.lines().map(String::from).collect();
        findings(&lines, "a.cs").into_iter().map(|f| (f.rule, f.line.unwrap())).collect()
    }

    #[test]
    fn a_type_from_a_string_is_reported_and_a_fixed_one_is_not() {
        let weak = "var a = new XmlSerializer(Type.GetType(name));\nvar type = Type.GetType(name);\nvar b = new XmlSerializer(type);\n";
        assert_eq!(lines(weak).iter().map(|f| f.1).collect::<Vec<_>>(), [1, 3]);
        let repaired = "var a = new XmlSerializer(typeof(Product[]), root);\nvar b = new XmlSerializer(Type.GetType(\"A.B\"));\n\
                        var type = typeof(Product);\nvar c = new XmlSerializer(type);\n";
        assert!(lines(repaired).is_empty());
    }

    #[test]
    fn a_key_from_a_known_value_is_reported_and_a_random_one_is_not() {
        let weak = "var hash = md5.ComputeHash(Encoding.ASCII.GetBytes(request.email));\n\nrequest.key = BitConverter.ToString(hash);\n";
        assert_eq!(lines(weak), [("predictable-token".to_string(), 1)]);
        for repaired in [
            "request.key = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));\n",
            "var etag = md5.ComputeHash(Encoding.ASCII.GetBytes(user.email));\nvar avatar = Convert.ToHexString(etag);\n",
        ] {
            assert!(lines(repaired).is_empty(), "{repaired}");
        }
    }
}
