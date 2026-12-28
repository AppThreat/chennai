//! Unicode that hides what source code does: names that look alike, bidirectional controls, and
//! Java escapes that turn a comment into code. atom tags them in every atom that it builds with data
//! dependencies, with the findings that `atom usages` lists as `sourceIntegrity`.

use crate::engine::Engine;
use crate::shared::facts::Fact;
use serde_json::{Value, json};
use std::collections::BTreeMap;

const CONFUSABLE: &str = "unicode-confusable";
const BIDI: &str = "unicode-bidi-control";
const HIDDEN: &str = "unicode-hidden-code";

/// The most tagged nodes that are read.
const LIMIT: usize = 20_000;

/// The records of the open atom, and whether there are more than were read.
pub fn source_integrity(engine: &mut Engine) -> Result<(Vec<Fact>, bool), String> {
    let pattern = format!("{CONFUSABLE}|{BIDI}|{HIDDEN}");
    let ask = json!({"kind": "tags", "pattern": pattern, "limit": LIMIT});
    let reply: Value = engine.request("query", ask).map_err(|e| e.to_string())?;
    let rows = reply["rows"].as_array().ok_or("the engine's reply has no rows")?;
    Ok((of_tags(rows), reply["total"].as_u64().unwrap_or(0) > LIMIT as u64))
}

/// The file of a thing that was found, its tag and what it is.
type Thing<'a> = (String, &'a str, String);
/// The line to report, whether it is that of the name that imitates, and what was found.
type Seen = (Option<u32>, bool, String);

/// One record of each thing that a row of the query shows. A row holds the tag, its value, the kind
/// of the node, the name or code of the node, the file and the line.
fn of_tags(rows: &[Value]) -> Vec<Fact> {
    // By file and what was found, the line to report and whether it is of the name that imitates.
    let mut found: BTreeMap<Thing, Seen> = BTreeMap::new();
    for row in rows {
        let cell = |i: usize| row[i]["v"].as_str().unwrap_or_default();
        let (tag, value, file) = (cell(0), cell(1), cell(4).to_string());
        let mut line: Option<u32> = cell(5).parse().ok();
        let (tag, key, odd, detail) = match tag {
            CONFUSABLE => {
                // The code of a call has its arguments, and its name stands before them.
                let name = cell(3).split('(').next().unwrap_or_default();
                let mut names: Vec<&str> = value.split(',').chain([name]).filter(|n| !n.is_empty()).collect();
                names.sort_unstable();
                names.dedup();
                let odd = !name.is_ascii() || name.contains("\\u");
                (CONFUSABLE, names.join(" "), odd, confusable(name, value))
            }
            BIDI | HIDDEN => {
                // A tag on a method names the line in its value, one on a literal is on that line.
                let what = match value.split_once(':').and_then(|(at, rest)| Some((at.parse().ok()?, rest))) {
                    Some((at, rest)) => {
                        line = Some(at);
                        rest
                    }
                    None => value,
                };
                let tag = if tag == BIDI { BIDI } else { HIDDEN };
                (tag, format!("{} {what}", line.unwrap_or(0)), true, what.to_string())
            }
            _ => continue,
        };
        let known = found.entry((file, tag, key)).or_insert((line, odd, detail.clone()));
        let better = (odd && !known.1) || (odd == known.1 && line.is_some() && known.0.is_none_or(|at| line < Some(at)));
        if better {
            *known = (line, odd, detail);
        }
    }
    found.into_iter().map(|((file, tag, _), (line, _, detail))| fact(tag, &detail, file, line)).collect()
}

/// Which characters of `name` are not ASCII, so that a reader can tell the names apart.
fn confusable(name: &str, others: &str) -> String {
    if name.contains("\\u") {
        return format!("The name {name} is spelled with escapes");
    }
    let odd: std::collections::BTreeSet<String> =
        name.chars().filter(|c| !c.is_ascii()).map(|c| format!("U+{:04X}", u32::from(c))).collect();
    let odd = odd.into_iter().collect::<Vec<_>>().join(", ");
    let with = if odd.is_empty() { String::new() } else { format!(" (with {odd})") };
    format!("The name {name}{with} looks like {others} and is another name")
}

fn fact(tag: &str, detail: &str, file: String, line: Option<u32>) -> Fact {
    let (rule, cwe, title, advice) = match tag {
        CONFUSABLE => (
            "lookalike-name",
            "CWE-1007",
            detail.to_string(),
            "Spell the name in one script, so that it cannot be taken for another one.",
        ),
        BIDI => (
            "bidirectional-control",
            "CWE-451",
            format!("Bidirectional control characters ({detail}) can make the code read differently from how it runs"),
            "Remove the characters, or write them as escapes where a text needs them.",
        ),
        _ => (
            "hidden-code",
            "CWE-451",
            format!("A Unicode escape ({detail}) ends a line, comment or literal, so hidden text is compiled"),
            "Remove the escape, and write the code that runs where a reader sees it.",
        ),
    };
    Fact {
        rule: rule.into(),
        cwe: Some(cwe.into()),
        severity: "medium".into(),
        unsure: false,
        title,
        file,
        line,
        advice: Some(advice.into()),
        reference: format!("rule {rule}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(cells: [&str; 6]) -> Value {
        Value::Array(cells.iter().map(|c| json!({"v": c})).collect())
    }

    #[test]
    fn one_record_for_a_pair_of_names_at_the_one_that_imitates() {
        let other = "is_adm\u{456}n";
        let facts = of_tags(&[
            row(["unicode-confusable", other, "METHOD", "is_admin", "a.py", "1"]),
            row(["unicode-confusable", "is_admin", "CALL", "is_adm\u{456}n(u)", "a.py", "10"]),
            row(["unicode-confusable", "is_admin", "METHOD", other, "a.py", "4"]),
            row(["unicode-confusable", "is_admin", "LOCAL", other, "a.py", ""]),
        ]);
        assert_eq!(facts.len(), 1);
        assert_eq!((facts[0].rule.as_str(), facts[0].line), ("lookalike-name", Some(4)));
        assert!(facts[0].title.contains("U+0456") && facts[0].title.contains("is_admin"), "{}", facts[0].title);
    }

    #[test]
    fn the_line_of_a_control_is_read_from_the_tag_of_a_method() {
        let facts = of_tags(&[
            row(["unicode-bidi-control", "U+202E", "LITERAL", "\"x\"", "A.java", "5"]),
            row(["unicode-bidi-control", "7:U+2066,U+2069", "METHOD", "check", "A.java", "3"]),
            row(["unicode-hidden-code", "4:\\u000a", "METHOD", "check", "A.java", "3"]),
            row(["sql", "", "CALL", "q()", "A.java", "9"]),
        ]);
        let found: Vec<_> = facts.iter().map(|f| (f.rule.as_str(), f.line)).collect();
        assert_eq!(found, [("bidirectional-control", Some(5)), ("bidirectional-control", Some(7)), ("hidden-code", Some(4))]);
    }
}
