//! The languages that run in a virtual machine or an interpreter: how their functions are found and
//! called, and what it takes to run them.
//!
//! Each has a driver, a file in `../drivers` that is written in the language itself and needs nothing but
//! what comes with it. The driver gives the inputs to the function `fuzz` of a harness, tells a defect
//! from an error that a reader raises on purpose, says where a hang is, and answers the search of the
//! helper with the code that each input reached.

pub mod php;
pub mod python;
pub mod ruby;

use super::spec::{Language, Spec};
use std::path::Path;

/// A function that was found in the source.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Method {
    /// With its type, such as `Reader.parse`.
    pub name: String,
    /// Where it begins in the text.
    pub at: usize,
    pub parameters: String,
    /// `bytes`, `string`, `stream` or `path`, when it takes input.
    pub input: Option<&'static str>,
    /// Where its code is.
    pub body: std::ops::Range<usize>,
    /// How it is called from outside, up to its arguments. Empty when that takes more than a name.
    pub call: String,
}

/// What a language needs in a container.
pub struct Driver {
    /// The name of the driver in `/work`.
    pub file: &'static str,
    pub text: &'static str,
    /// The file of the harness in `harness/`, and of the generator in `generator/`.
    pub harness: &'static str,
    pub generator: &'static str,
    /// How a generator is run, up to its file.
    pub runs: &'static str,
    /// The endings of the files with code.
    pub endings: &'static [&'static str],
    /// The name of the language for a person.
    pub title: &'static str,
    /// What puts packages on the computer that are missing.
    pub fetch: &'static str,
}

/// The file of the harness below the folder of the target.
pub fn harness_file(language: Language) -> Option<String> {
    driver(language).map(|d| format!("harness/{}", d.harness))
}

pub fn driver(language: Language) -> Option<&'static Driver> {
    match language {
        Language::Python => Some(&python::DRIVER),
        Language::Php => Some(&php::DRIVER),
        Language::Ruby => Some(&ruby::DRIVER),
        _ => None,
    }
}

/// The functions in a file, with the language that it is in.
pub fn methods(file: &str, text: &str) -> Option<(Language, Vec<Method>)> {
    Some(match file.rsplit('.').next()? {
        "py" => (Language::Python, python::methods(text)),
        "php" => (Language::Php, php::methods(text)),
        "rb" => (Language::Ruby, ruby::methods(text)),
        _ => return None,
    })
}

/// The file with the harness, in the container.
pub fn harness(spec: &Spec, driver: &Driver) -> String {
    if spec.existing.is_empty() { format!("/work/target/harness/{}", driver.harness) } else { format!("/work/src/{}", spec.file) }
}

/// How the driver is started, up to the files.
pub fn command(spec: &Spec, memory_mb: u64) -> Option<Vec<String>> {
    let driver = driver(spec.language)?;
    let at = format!("/work/{}", driver.file);
    let mut out: Vec<String> = match spec.language {
        Language::Php => vec!["php".into(), "-d".into(), format!("memory_limit={}M", memory_mb / 2), at],
        Language::Ruby => vec!["ruby".into(), at],
        _ => vec!["python3".into(), at],
    };
    out.push(harness(spec, driver));
    Some(out)
}

/// How the driver is started for a search, where that differs: PHP says which lines ran only in its debugger.
pub fn search_command(spec: &Spec, memory_mb: u64) -> Option<Vec<String>> {
    let command = command(spec, memory_mb)?;
    if spec.language != Language::Php {
        return Some(command);
    }
    let choose = "if command -v phpdbg > /dev/null; then exec phpdbg -qrr \"$@\"; else exec php \"$@\"; fi";
    Some(["sh", "-c", choose, "php"].into_iter().map(String::from).chain(command.into_iter().skip(1)).collect())
}

/// Where the code of the project and its packages is looked for. `work` is the work folder on the host.
pub fn paths(spec: &Spec, work: &Path) -> Vec<String> {
    let own = format!("/work/src/{}", spec.directory).trim_end_matches('/').to_string();
    match spec.language {
        Language::Python => vec![own.clone(), format!("{own}/src"), "/work/src".into(), "/work/packages/site".into()],
        Language::Php => vec![own],
        Language::Ruby => {
            let gems = std::fs::read_dir(work.join("packages/gems")).into_iter().flatten().flatten();
            let mut gems: Vec<String> = gems.map(|g| format!("/work/packages/gems/{}/lib", g.file_name().to_string_lossy())).collect();
            gems.sort();
            [vec![format!("{own}/lib"), own], gems].concat()
        }
        _ => Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Reading signatures
// ---------------------------------------------------------------------------

/// The parts of a list between its outermost commas. A comma inside of a type, a default or a text
/// divides nothing.
pub fn split(text: &str) -> Vec<String> {
    let (mut out, mut depth, mut quote, mut before) = (vec![String::new()], 0i32, None, ' ');
    for c in text.chars() {
        match (quote, c) {
            (Some(q), _) => {
                if c == q && before != '\\' {
                    quote = None;
                }
            }
            (None, '"' | '\'') => quote = Some(c),
            (None, '(' | '{' | '[' | '<') => depth += 1,
            // The end of an arrow closes nothing.
            (None, '>') if matches!(before, '-' | '=') => {}
            (None, ')' | '}' | ']' | '>') => depth -= 1,
            (None, ',') if depth <= 0 => {
                out.push(String::new());
                before = c;
                continue;
            }
            _ => {}
        }
        before = c;
        out.last_mut().expect("there is one").push(c);
    }
    out.iter().map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect()
}

/// Where the parenthesis closes that is open at the beginning.
pub fn closing(text: &str) -> Option<usize> {
    let mut depth = 1;
    for (at, c) in text.char_indices().take(2000) {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            return Some(at);
        }
    }
    None
}

/// The lines after `from` that are deeper than `indent` or empty: the body in a language where the
/// indentation tells, and nearly always in the others.
pub fn indented(text: &str, from: usize, indent: usize) -> std::ops::Range<usize> {
    let mut end = from + text[from..].find('\n').map_or(text.len() - from, |n| n + 1);
    for line in text[end..].split_inclusive('\n') {
        let deep = line.len() - line.trim_start().len();
        if !line.trim().is_empty() && deep <= indent && !line.trim_start().starts_with(['{', ')']) {
            break;
        }
        end += line.len();
    }
    from..end
}

/// The words of a name, in lower case: `lockData` and `lock_data` have two.
fn last_word(name: &str) -> String {
    let name = name.trim_matches(|c: char| !c.is_alphanumeric());
    let mut out = String::new();
    for c in name.chars() {
        if c.is_uppercase() && out.ends_with(char::is_lowercase) {
            out.clear();
        }
        if c.is_alphanumeric() { out.extend(c.to_lowercase()) } else { out.clear() }
    }
    out
}

/// What the name of a parameter says about its value, where no type does.
pub fn by_name(name: &str) -> Option<&'static str> {
    Some(match last_word(name).as_str() {
        "buffer" | "buf" | "bytes" | "blob" | "binary" | "payload" => "bytes",
        "stream" | "fp" | "fh" | "fileobj" | "io" | "reader" | "fd" => "stream",
        "file" | "path" | "filename" | "filepath" | "fname" => "path",
        "data" | "content" | "contents" | "text" | "string" | "str" | "s" | "source" | "src" | "xml" | "json" | "yaml" | "toml" | "html"
        | "line" | "lines" | "raw" | "input" | "body" | "url" | "uri" | "header" | "query" | "code" | "output" | "version" | "manifest"
        | "value" | "message" | "msg" | "markup" | "expression" | "expr" | "css" | "csv" | "document" | "doc" | "token" => "string",
        _ => return None,
    })
}

/// A plain value for a parameter that has to be given, by what its name says it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Plain {
    Map,
    List,
    Path,
    Folder,
    No,
    Number,
    Word,
}

pub fn plain(name: &str) -> Option<Plain> {
    let lower = name.trim_matches(|c: char| !c.is_alphanumeric()).to_lowercase();
    Some(match last_word(name).as_str() {
        "options" | "opts" | "config" | "map" | "metadata" | "props" | "cache" | "env" | "context" | "kwargs" | "headers" | "params" => Plain::Map,
        "list" | "array" | "names" | "args" | "packages" | "files" | "dirs" | "lines" | "items" => Plain::List,
        "file" | "filename" | "path" => Plain::Path,
        "dir" | "root" | "directory" | "folder" | "cwd" | "base" => Plain::Folder,
        "name" | "type" | "version" | "url" | "language" | "group" | "scope" | "prefix" | "kind" | "encoding" | "key" | "id" => Plain::Word,
        "count" | "size" | "length" | "offset" | "index" | "limit" | "depth" | "start" | "end" | "pos" | "position" => Plain::Number,
        _ if ["is", "has", "should", "allow", "include", "only", "skip", "use", "strict"].iter().any(|w| lower.starts_with(w)) => Plain::No,
        _ => return None,
    })
}

/// The first parameter that is input, and what the others are given. `value` says what a parameter gets:
/// the input when it is asked for it the first time, and a plain value otherwise.
pub fn arguments(parameters: &[String], mut value: impl FnMut(&str, bool) -> Option<String>, optional: impl Fn(&str) -> bool) -> Option<String> {
    let mut out = Vec::new();
    for (n, parameter) in parameters.iter().enumerate() {
        // What may be left out is left to the function.
        if n > 0 && optional(parameter) {
            break;
        }
        out.push(value(parameter, n == 0)?);
    }
    (!out.is_empty()).then(|| out.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_are_divided_at_their_outermost_commas() {
        assert_eq!(split("a, Map<String, List<X>> b, c = [1, 2], f: (Int, Int) -> Unit, d=\"x, y\""), ["a", "Map<String, List<X>> b", "c = [1, 2]", "f: (Int, Int) -> Unit", "d=\"x, y\""]);
        assert!(split(" ").is_empty());
    }

    #[test]
    fn names_say_what_a_parameter_is() {
        for (name, is) in [("lockData", Some("string")), ("raw_bytes", Some("bytes")), ("$filePath", Some("path")), ("node", None), ("s", Some("string"))] {
            assert_eq!(by_name(name), is, "{name}");
        }
        assert_eq!((plain("parseOptions"), plain("is_dev"), plain("visitor")), (Some(Plain::Map), Some(Plain::No), None));
    }
}
