//! Changes one entry of a JSON settings file and leaves the rest of the text as it is: the order, the
//! spacing, and the comments and trailing commas that several agents allow in theirs.

use serde_json::{Map, Value};
use std::ops::Range;

struct Member {
    key: String,
    start: usize,
    value: Range<usize>,
}

struct Object {
    open: usize,
    close: usize,
    members: Vec<Member>,
    /// Where the comma after the last member ends.
    trailing_comma: Option<usize>,
}

const NOT_JSON: &str = "it is not valid JSON";

/// The first place from `at` on that is neither space nor comment.
fn skip(text: &str, mut at: usize) -> usize {
    let bytes = text.as_bytes();
    loop {
        while bytes.get(at).is_some_and(u8::is_ascii_whitespace) {
            at += 1;
        }
        let rest = &text[at..];
        at += if rest.starts_with("//") {
            rest.find('\n').unwrap_or(rest.len())
        } else if rest.starts_with("/*") {
            rest.find("*/").map_or(rest.len(), |n| n + 2)
        } else {
            return at;
        };
    }
}

fn string_end(text: &str, start: usize) -> Result<usize, String> {
    let mut escaped = false;
    for (i, byte) in text.bytes().enumerate().skip(start + 1) {
        match byte {
            _ if escaped => escaped = false,
            b'\\' => escaped = true,
            b'"' => return Ok(i + 1),
            _ => {}
        }
    }
    Err(NOT_JSON.into())
}

fn value_end(text: &str, start: usize) -> Result<usize, String> {
    let bytes = text.as_bytes();
    match bytes.get(start) {
        Some(b'"') => return string_end(text, start),
        Some(b'{' | b'[') => {}
        Some(b',' | b':' | b'}' | b']') | None => return Err(NOT_JSON.into()),
        Some(_) => {
            let ends = |b: &u8| b.is_ascii_whitespace() || b",]}/".contains(b);
            return Ok(bytes[start..].iter().position(ends).map_or(bytes.len(), |n| start + n));
        }
    }
    let (mut at, mut depth) = (start, 0usize);
    loop {
        at = skip(text, at);
        match bytes.get(at) {
            Some(b'"') => at = string_end(text, at)?,
            Some(b'{' | b'[') => (at, depth) = (at + 1, depth + 1),
            Some(b'}' | b']') if depth == 1 => return Ok(at + 1),
            Some(b'}' | b']') => (at, depth) = (at + 1, depth - 1),
            Some(_) => at += 1,
            None => return Err(NOT_JSON.into()),
        }
    }
}

fn object(text: &str, open: usize) -> Result<Object, String> {
    let bytes = text.as_bytes();
    if bytes.get(open) != Some(&b'{') {
        return Err("a part of it that has to be an object is something else".into());
    }
    let mut found = Object { open, close: open, members: Vec::new(), trailing_comma: None };
    let mut at = skip(text, open + 1);
    loop {
        match bytes.get(at) {
            Some(b'}') => {
                found.close = at;
                return Ok(found);
            }
            Some(b'"') if found.members.is_empty() || found.trailing_comma.is_some() => {}
            _ => return Err(NOT_JSON.into()),
        }
        let key_end = string_end(text, at)?;
        let key = serde_json::from_str(&text[at..key_end]).map_err(|_| NOT_JSON)?;
        let colon = skip(text, key_end);
        if bytes.get(colon) != Some(&b':') {
            return Err(NOT_JSON.into());
        }
        let start = skip(text, colon + 1);
        let end = value_end(text, start)?;
        found.members.push(Member { key, start: at, value: start..end });
        at = skip(text, end);
        found.trailing_comma = (bytes.get(at) == Some(&b',')).then_some(at + 1);
        if found.trailing_comma.is_some() {
            at = skip(text, at + 1);
        }
    }
}

/// The value of a text that may have comments and trailing commas. An empty text is an empty object.
pub fn parse(text: &str) -> Result<Value, String> {
    if text.trim().is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    let (mut plain, mut at) = (String::new(), 0);
    while at < text.len() {
        let next = skip(text, at);
        let Some(c) = text[next..].chars().next() else { break };
        let end = if c == '"' { string_end(text, next)? } else { next + c.len_utf8() };
        if next > at {
            plain.push(' ');
        }
        if c != ',' || !matches!(text.as_bytes().get(skip(text, end)), Some(b'}' | b']')) {
            plain.push_str(&text[next..end]);
        }
        at = end;
    }
    serde_json::from_str(&plain).map_err(|_| NOT_JSON.to_string())
}

/// The spaces in front of `at` when nothing else is before it in its line.
fn indent(text: &str, at: usize) -> Option<&str> {
    let line = &text[text[..at].rfind('\n').map_or(0, |n| n + 1)..at];
    line.trim().is_empty().then_some(line)
}

fn pretty(value: &Value, indent: &str) -> String {
    serde_json::to_string_pretty(value).unwrap_or_default().replace('\n', &format!("\n{indent}"))
}

/// The text with `value` at `path`.
pub fn set(text: &str, path: &[&str], value: &Value) -> Result<String, String> {
    let nested = |path: &[&str]| {
        path.iter().rev().fold(value.clone(), |inner, key| Value::Object(Map::from_iter([(key.to_string(), inner)])))
    };
    if text.trim().is_empty() {
        return Ok(pretty(&nested(path), "") + "\n");
    }
    let mut at = skip(text, 0);
    for (depth, key) in path.iter().enumerate() {
        let here = object(text, at)?;
        let rest = &path[depth + 1..];
        if let Some(member) = here.members.iter().rfind(|m| m.key == *key) {
            if rest.is_empty() {
                let line = &text[text[..member.start].rfind('\n').map_or(0, |n| n + 1)..member.start];
                let margin = &line[..line.len() - line.trim_start().len()];
                let new = pretty(value, margin);
                return checked(text, path, Some(value), format!("{}{new}{}", &text[..member.value.start], &text[member.value.end..]));
            }
            at = member.value.start;
            continue;
        }
        let margin = here.members.first().and_then(|m| indent(text, m.start)).map(String::from);
        let margin = margin.unwrap_or_else(|| "  ".repeat(depth + 1));
        let entry = format!("\n{margin}{}: {}", Value::from(*key), pretty(&nested(rest), &margin));
        let new = match (here.members.last(), here.trailing_comma) {
            (_, Some(end)) => format!("{}{entry}{}", &text[..end], &text[end..]),
            (Some(last), None) => format!("{},{entry}{}", &text[..last.value.end], &text[last.value.end..]),
            (None, None) => {
                let outer = &margin[..margin.len().saturating_sub(2)];
                format!("{}{entry}\n{outer}{}", &text[..here.open + 1], text[here.open + 1..].trim_start_matches([' ', '\t', '\r', '\n']))
            }
        };
        return checked(text, path, Some(value), new);
    }
    Err("no entry was named".into())
}

/// The text without the entry at `path`, and without the objects that only held it.
pub fn remove(text: &str, path: &[&str]) -> Result<String, String> {
    if text.trim().is_empty() {
        return Ok(text.to_string());
    }
    let mut objects = vec![object(text, skip(text, 0))?];
    for key in &path[..path.len() - 1] {
        let last = &objects[objects.len() - 1];
        let Some(member) = last.members.iter().rfind(|m| m.key == *key) else { return Ok(text.to_string()) };
        objects.push(object(text, member.value.start)?);
    }
    let mut depth = path.len() - 1;
    while depth > 0 && objects[depth].members.len() == 1 && objects[depth].members[0].key == path[depth] {
        depth -= 1;
    }
    let here = &objects[depth];
    let Some(i) = here.members.iter().rposition(|m| m.key == path[depth]) else { return Ok(text.to_string()) };
    let gone = match (here.members.get(i + 1), i) {
        (Some(next), _) => here.members[i].start..next.start,
        (None, 0) => here.open + 1..here.close,
        (None, _) => here.members[i - 1].value.end..here.members[i].value.end,
    };
    checked(text, &path[..=depth], None, format!("{}{}", &text[..gone.start], &text[gone.end..]))
}

/// `new`, when it differs from `old` in the entry at `path` and in nothing else.
fn checked(old: &str, path: &[&str], value: Option<&Value>, new: String) -> Result<String, String> {
    let mut expected = parse(old)?;
    let mut at = &mut expected;
    let (last, parents) = path.split_last().ok_or("no entry was named")?;
    for key in parents {
        at = at.as_object_mut().ok_or(NOT_JSON)?.entry(*key).or_insert_with(|| Value::Object(Map::new()));
    }
    let object = at.as_object_mut().ok_or(NOT_JSON)?;
    match value {
        Some(value) => object.insert(last.to_string(), value.clone()),
        None => object.remove(*last),
    };
    if parse(&new)? == expected { Ok(new) } else { Err("it could not be changed safely".into()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SERVER: [&str; 2] = ["servers", "chennai"];

    fn round(text: &str) -> String {
        let with = set(text, &SERVER, &json!({"command": "chennai"})).unwrap();
        assert_eq!(parse(&with).unwrap()["servers"]["chennai"]["command"], "chennai", "{with}");
        assert_eq!(set(&with, &SERVER, &json!({"command": "chennai"})).unwrap(), with);
        let without = remove(&with, &SERVER).unwrap();
        assert!(!without.contains("chennai"), "{without}");
        with
    }

    #[test]
    fn a_new_entry_leaves_the_rest_of_the_text() {
        let text = "// mine\n{\n    \"z\": 1, // last\n    \"servers\": {\n        \"b\": {\"x\": \"}\"},\n    },\n    \"a\": [1, 2,],\n}\n";
        let with = round(text);
        assert_eq!(remove(&with, &SERVER).unwrap(), text.replace("},\n    },", "}\n    },"));
        for kept in ["// mine\n", "\"z\": 1, // last", "\"a\": [1, 2,],", "\"b\": {\"x\": \"}\"},\n        \"chennai\": {"] {
            assert!(with.contains(kept), "{kept} in {with}");
        }
    }

    #[test]
    fn every_shape_of_a_file_takes_an_entry() {
        for text in [
            "", "{}", "{ }\n", "{/* none */}", "{\"a\":1}", "{\"servers\":{}}", "{\"servers\": {\n}}", "{\"a\":{\"servers\":2},}",
            "{\"servers\":{\"b\":1}}", "{\"servers\":{\"chennai\":null,\"b\":[\"\\\"\"]}}", "{\"ü\": \"é//\"}",
        ] {
            round(text);
        }
        assert_eq!(remove("{\"a\": 1}", &SERVER).unwrap(), "{\"a\": 1}");
        assert_eq!(remove(&round("{\n  \"a\": 1\n}"), &SERVER).unwrap(), "{\n  \"a\": 1\n}");
    }

    #[test]
    fn a_text_that_is_no_object_is_left_alone() {
        for text in ["[]", "{", "{\"servers\": 1}", "{\"a\" 1}", "{\"a\": 1 \"b\": 2}", "{\"a\": nope}", "nothing"] {
            assert!(set(text, &SERVER, &json!(1)).is_err(), "{text}");
        }
    }
}
