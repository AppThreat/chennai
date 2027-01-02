//! The fuzz tests that a project has.

use super::spec::Language;
use super::targets::{Source, Target};
use regex::Regex;
use std::sync::LazyLock;

fn regex(text: &str) -> Regex {
    Regex::new(text).expect("the pattern is valid")
}

static GO_TEST: LazyLock<Regex> = LazyLock::new(|| regex(r"(?m)^func (Fuzz\w*)\(\s*\w+ \*testing\.F\s*\)"));
static GO_TAKES: LazyLock<Regex> = LazyLock::new(|| regex(r"\.Fuzz\(\s*func\(\s*\w+ \*testing\.T\s*,([^)]*)\)"));
static RUST_TARGET: LazyLock<Regex> = LazyLock::new(|| regex(r"(?m)^\s*(?:libfuzzer_sys::)?fuzz_target!\s*[({]"));
static C_TARGET: LazyLock<Regex> = LazyLock::new(|| regex(r"(?m)^(?:extern\s+.C.\s+)?int\s+LLVMFuzzerTestOneInput\s*\("));
static NODE_TARGET: LazyLock<Regex> = LazyLock::new(|| {
    regex(r"(?m)^\s*(?:(?:module\.)?exports\.fuzz\s*=|export\s+(?:async\s+)?function\s+fuzz\s*\(|export\s+const\s+fuzz\s*=)")
});
static ATHERIS: LazyLock<Regex> = LazyLock::new(|| regex(r"\batheris\.Setup\s*\("));
static JAZZER: LazyLock<Regex> = LazyLock::new(|| regex(r"(?:\bvoid|\bfun)\s+fuzzerTestOneInput\s*\(\s*(?:final\s+)?(?:\w+\s*:\s*)?(byte\s*\[\]|ByteArray)?|@FuzzTest\b"));
static PACKAGE: LazyLock<Regex> = LazyLock::new(|| regex(r"(?m)^\s*package\s+([\w.]+)"));

fn line_of(text: &str, at: usize) -> Option<u32> {
    Some(text[..at].lines().count() as u32 + u32::from(text[..at].ends_with('\n') || at == 0))
}

pub fn find(source: &Source<'_>) -> Vec<Target> {
    let (file, text) = (source.file, source.text);
    let ending = file.rsplit('.').next().unwrap_or_default();
    let base = |language, function: &str, at: usize, why: &str| Target {
        language,
        function: function.into(),
        file: file.into(),
        line: line_of(text, at),
        existing: function.into(),
        why: vec![why.into()],
        score: 12,
        ..Target::default()
    };
    match ending {
        "go" if file.ends_with("_test.go") => GO_TEST
            .captures_iter(text)
            .filter_map(|c| {
                let (whole, name) = (c.get(0)?, c.get(1)?.as_str());
                let takes = GO_TAKES.captures(&text[whole.end()..]).map_or("", |t| t.get(1).map_or("", |t| t.as_str()));
                let kind = takes.split_whitespace().skip(1).collect::<Vec<_>>().join(" ");
                let input = match kind.trim_end_matches(',') {
                    "[]byte" => "bytes",
                    "string" => "string",
                    _ => "other",
                };
                let mut target = base(Language::Go, name, whole.start(), "the project has this fuzz test, for go test -fuzz");
                target.input = input.into();
                target.directory = source.folder().into();
                Some(target)
            })
            .collect(),
        "rs" if file.contains("fuzz_targets/") => RUST_TARGET
            .find(text)
            .map(|found| {
                let name = file.rsplit('/').next().unwrap_or(file).trim_end_matches(".rs");
                let mut target = base(Language::Rust, name, found.start(), "the project has this fuzz target, for cargo fuzz");
                target.input = "bytes".into();
                target.directory = file.split("/fuzz_targets/").next().unwrap_or("fuzz").into();
                target
            })
            .into_iter()
            .collect(),
        "c" | "cc" | "cpp" | "cxx" => C_TARGET
            .find(text)
            .map(|found| {
                let name = file.rsplit('/').next().unwrap_or(file).split('.').next().unwrap_or(file);
                let mut target = base(Language::C, name, found.start(), "the project has this fuzz target, for libFuzzer");
                target.input = "bytes".into();
                target
            })
            .into_iter()
            .collect(),
        "js" | "mjs" | "cjs" | "ts" | "mts" | "cts" if !file.contains("node_modules/") => NODE_TARGET
            .find(text)
            .map(|found| {
                let name = file.rsplit('/').next().unwrap_or(file).split('.').next().unwrap_or(file);
                let mut target = base(Language::Javascript, name, found.start(), "the project has this fuzz target, for Jazzer.js");
                target.input = "bytes".into();
                if text.contains("FuzzedDataProvider") {
                    target.cannot = Some("it takes its input through the FuzzedDataProvider of Jazzer.js, which chennai does not have".into());
                }
                target
            })
            .into_iter()
            .collect(),
        "py" => ATHERIS
            .find(text)
            .map(|found| {
                let mut target = base(Language::Python, stem(file), found.start(), "the project has this fuzz test, for Atheris");
                target.input = "bytes".into();
                target
            })
            .into_iter()
            .collect(),
        "java" | "kt" => JAZZER
            .captures(text)
            .map(|c| {
                let language = if ending == "kt" { Language::Kotlin } else { Language::Java };
                let at = c.get(0).map_or(0, |m| m.start());
                let mut target = base(language, stem(file), at, "the project has this fuzz test, for Jazzer");
                // The class, which the driver loads by its full name.
                target.existing = PACKAGE.captures(text).map_or(String::new(), |p| format!("{}.", &p[1])) + stem(file);
                target.input = "bytes".into();
                if c.get(1).is_none() {
                    target.score = 1;
                    target.cannot = Some("only fuzz tests of Jazzer that take a byte array run here".into());
                }
                target
            })
            .into_iter()
            .collect(),
        _ => Vec::new(),
    }
}

fn stem(file: &str) -> &str {
    file.rsplit('/').next().unwrap_or(file).split('.').next().unwrap_or(file)
}

/// The one value of a corpus file of `go test`, when it has one of bytes or text.
pub fn go_value(text: &str) -> Option<Vec<u8>> {
    let mut lines = text.lines();
    lines.next().filter(|l| l.starts_with("go test fuzz v1"))?;
    let value = lines.next()?;
    let quoted = value.strip_prefix("[]byte(").or_else(|| value.strip_prefix("string("))?.strip_suffix(')')?;
    if lines.any(|l| !l.trim().is_empty()) {
        return None;
    }
    if let Some(raw) = quoted.strip_prefix('`') {
        return Some(raw.strip_suffix('`')?.as_bytes().to_vec());
    }
    let inner = quoted.strip_prefix('"')?.strip_suffix('"')?;
    let (mut out, mut chars) = (Vec::new(), inner.chars().peekable());
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.extend(c.to_string().bytes());
            continue;
        }
        let kind = chars.next()?;
        let mut number = |digits: usize, base: u32, first: Option<char>| {
            let text: String = first.into_iter().chain((0..digits).filter_map(|_| chars.next())).collect();
            u32::from_str_radix(&text, base).ok()
        };
        match kind {
            'n' => out.push(b'\n'),
            't' => out.push(b'\t'),
            'r' => out.push(b'\r'),
            'a' => out.push(7),
            'b' => out.push(8),
            'f' => out.push(12),
            'v' => out.push(11),
            'x' => out.push(number(2, 16, None)? as u8),
            'u' => out.extend(char::from_u32(number(4, 16, None)?)?.to_string().bytes()),
            'U' => out.extend(char::from_u32(number(8, 16, None)?)?.to_string().bytes()),
            '0'..='7' => out.push(number(2, 8, Some(kind))? as u8),
            c => out.extend(c.to_string().bytes()),
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_of_a_corpus() {
        let of = |v: &str| go_value(&format!("go test fuzz v1\n{v}\n"));
        assert_eq!(of(r#"[]byte("a\x00\n\"\\\101")"#), Some(b"a\0\n\"\\A".to_vec()));
        assert_eq!(of("string(`x`)"), Some(b"x".to_vec()));
        assert_eq!(of("int(3)"), None);
        assert_eq!(of("string(\"a\")\nint(3)"), None);
        assert_eq!(go_value("other"), None);
    }
}
