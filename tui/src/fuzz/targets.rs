//! Which functions of a project are worth fuzzing: those that read bytes, a stream, text or a file.
//!
//! This reads the source and nothing else. It finds functions by their signature, in Go, Rust and C,
//! and the fuzz tests that the project has. The order is a guess, and each target says what it is
//! based on.

use super::spec::Language;
use super::{existing, store};
use crate::agent::patch::project_files;
use crate::agent::seal;
use regex::Regex;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::LazyLock;

/// A file that is read, with the folder of its module or crate.
pub struct Source<'a> {
    pub file: &'a str,
    pub text: &'a str,
}

impl Source<'_> {
    pub fn folder(&self) -> &str {
        self.file.rsplit_once('/').map_or("", |(folder, _)| folder)
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Target {
    pub name: String,
    #[serde(serialize_with = "language")]
    pub language: Language,
    pub function: String,
    pub file: String,
    pub line: Option<u32>,
    /// The folder of its package, for what the project has.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub directory: String,
    /// The fuzz test of the project.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub existing: String,
    /// What it reads: `bytes`, `string`, `stream`, `path` or `other`.
    pub input: String,
    pub score: u32,
    /// Why it is worth fuzzing, in sentences without a full stop.
    pub why: Vec<String>,
    /// How untrusted input gets to it. `None` when that is not known, which is not a no.
    pub untrusted: Option<String>,
    /// A harness is there, so that it can run.
    pub ready: bool,
    /// Why it cannot run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cannot: Option<String>,
    /// The parameters as they are written, for a template.
    #[serde(skip)]
    pub parameters: String,
}

fn language<S: serde::Serializer>(language: &Language, to: S) -> Result<S::Ok, S::Error> {
    to.serialize_str(language.name())
}

fn regex(text: &str) -> Regex {
    Regex::new(text).expect("the pattern is valid")
}

static GO: LazyLock<Regex> =
    LazyLock::new(|| regex(r"(?m)^func (?:\(\s*\w*\s*(\*?\w+)(?:\[[^\]]*\])?\s*\) )?([A-Z]\w*)\(([^()]*)\)([^\n{]*)\{"));
static RUST: LazyLock<Regex> = LazyLock::new(|| regex(r"(?m)^( *)pub fn (\w+)\s*(?:<[^>(]*>)?\s*\(([^()]*(?:\(\))?[^()]*)\)"));
static C: LazyLock<Regex> = LazyLock::new(|| regex(r"(?m)^((?:[A-Za-z_][\w*]*[ \t*]+)+)\**(\w+)\s*\(([^;{}()]*)\)\s*\{"));
static TELLS: LazyLock<Regex> = LazyLock::new(|| {
    regex(r"(?i)^(?:\w*_)?(?:parse|decode|read|unmarshal|load|deserialize|unpack|decompress|extract|scan|from_(?:bytes|slice|str|reader)|open|import|lex|tokenize)|(?:parse|decode|unmarshal|deserialize|unpack)(?:[A-Z_]\w*)?$")
});

const MOST_FILE: u64 = 2 << 20;

/// Code that no person gives input to, or that is somebody else's.
fn is_left_out(file: &str) -> bool {
    let parts: Vec<&str> = file.split('/').collect();
    parts.iter().any(|p| {
        matches!(
            *p,
            "vendor" | "third_party" | "node_modules" | "testdata" | "examples" | "example" | "benches" | "tests"
                | "test" | "mocks" | ".chennai"
        )
    })
}

/// The functions of a file that read input.
fn functions(source: &Source<'_>) -> Vec<Target> {
    let (file, text) = (source.file, source.text);
    if is_left_out(file) || file.ends_with("_test.go") {
        return Vec::new();
    }
    let line = |at: usize| Some(text[..at].matches('\n').count() as u32 + 1);
    let mut out = Vec::new();
    let mut add = |language, name: &str, at: usize, parameters: &str, input: Option<&str>, body: &str| {
        let Some(input) = input else { return };
        let mut target = Target {
            language,
            function: name.into(),
            file: file.into(),
            line: line(at),
            input: input.into(),
            parameters: parameters.split_whitespace().collect::<Vec<_>>().join(" "),
            ..Target::default()
        };
        let (points, what) = match input {
            "bytes" => (4, "it takes raw bytes"),
            "stream" => (4, "it reads a stream"),
            "path" => (2, "it opens a file"),
            _ => (2, "it takes text"),
        };
        target.score = points;
        target.why.push(what.into());
        let bare = name.rsplit(['.', ':']).next().unwrap_or(name);
        let tells = TELLS.is_match(bare);
        // Text, and a path, say little by themselves.
        if !tells && matches!(input, "string" | "path") {
            return;
        }
        if tells {
            target.score += 4;
            target.why.push("its name says that it reads a format".into());
        }
        let risky = risks(language, body);
        if !risky.is_empty() {
            target.score += risky.len() as u32;
            target.why.push(format!("it {}", risky.join(", ")));
        }
        out.push(target);
    };
    match file.rsplit('.').next().unwrap_or_default() {
        "go" => {
            if text.lines().any(|l| l.trim() == "package main") {
                return Vec::new();
            }
            for c in GO.captures_iter(text) {
                let (Some(whole), Some(name), Some(takes)) = (c.get(0), c.get(2), c.get(3)) else { continue };
                let input = go_input(takes.as_str());
                let name = match c.get(1) {
                    Some(of) => format!("{}.{}", of.as_str().trim_start_matches('*'), name.as_str()),
                    None => name.as_str().into(),
                };
                add(Language::Go, &name, whole.start(), takes.as_str(), input, body(&text[whole.end()..], "\n}"));
            }
        }
        "rs" => {
            let text_ends = text.find("#[cfg(test)]").unwrap_or(text.len());
            for c in RUST.captures_iter(&text[..text_ends]) {
                let (Some(whole), Some(indent), Some(name), Some(takes)) = (c.get(0), c.get(1), c.get(2), c.get(3)) else {
                    continue;
                };
                let input = rust_input(takes.as_str());
                let name = match type_around(&text[..whole.start()]).filter(|_| !indent.is_empty()) {
                    Some(of) => format!("{of}::{}", name.as_str()),
                    None => name.as_str().into(),
                };
                let end = format!("\n{}}}", indent.as_str());
                add(Language::Rust, &name, whole.start(), takes.as_str(), input, body(&text[whole.end()..], &end));
            }
        }
        "c" | "cc" | "cpp" | "cxx" => {
            for c in C.captures_iter(text) {
                let (Some(whole), Some(before), Some(name), Some(takes)) = (c.get(0), c.get(1), c.get(2), c.get(3)) else {
                    continue;
                };
                let first = before.as_str().split_whitespace().next().unwrap_or_default();
                let no_function = matches!(name.as_str(), "main" | "if" | "while" | "for" | "switch" | "LLVMFuzzerTestOneInput");
                if no_function || matches!(first, "static" | "else" | "return" | "typedef") {
                    continue;
                }
                let input = c_input(takes.as_str());
                add(Language::C, name.as_str(), whole.start(), takes.as_str(), input, body(&text[whole.end()..], "\n}"));
            }
        }
        _ => {}
    }
    out
}

fn body<'a>(from: &'a str, end: &str) -> &'a str {
    from.find(end).map_or(from, |at| &from[..at])
}

/// The type of the `impl` block that a method is in.
fn type_around(before: &str) -> Option<String> {
    let line = before.lines().rev().find(|l| l.starts_with("impl"))?;
    let of = line.split(" for ").last()?.trim_start_matches("impl").trim();
    let of = if of.starts_with('<') { of.split_once('>')?.1.trim() } else { of };
    let name: String = of.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
    (!name.is_empty()).then_some(name)
}

fn go_input(takes: &str) -> Option<&'static str> {
    let is = |what: &str| takes.split(',').any(|p| p.trim() == what || p.trim().ends_with(&format!(" {what}")));
    let path = ["path", "file", "filename", "name"].iter().any(|n| takes.split(',').any(|p| p.trim() == format!("{n} string")));
    if is("[]byte") {
        Some("bytes")
    } else if ["io.Reader", "io.ReaderAt", "io.ReadSeeker", "io.ReadCloser", "*bufio.Reader", "*bytes.Reader"].iter().any(|t| is(t)) {
        Some("stream")
    } else if path {
        Some("path")
    } else {
        is("string").then_some("string")
    }
}

fn rust_input(takes: &str) -> Option<&'static str> {
    let flat: String = takes.split_whitespace().collect::<Vec<_>>().join(" ");
    let has = |what: &[&str]| what.iter().any(|w| flat.contains(w));
    if has(&["&[u8]", "Vec<u8>", "&mut &[u8]", "Bytes"]) {
        Some("bytes")
    } else if has(&["impl Read", "impl std::io::Read", ": R", "dyn Read", "impl BufRead"]) {
        Some("stream")
    } else if has(&["&Path", "AsRef<Path>", "PathBuf"]) {
        Some("path")
    } else {
        has(&["&str", ": String"]).then_some("string")
    }
}

fn c_input(takes: &str) -> Option<&'static str> {
    let parts: Vec<&str> = takes.split(',').map(str::trim).collect();
    let bytes = |p: &str| {
        p.contains('*') && !p.contains("**") && ["uint8_t", "char", "void", "u8", "u_char", "byte"].iter().any(|t| p.contains(t))
    };
    let length = |p: &str| {
        !p.contains('*') && ["size_t", "int", "long", "uint32_t", "unsigned"].iter().any(|t| p.split_whitespace().any(|w| w == *t))
    };
    if parts.windows(2).any(|w| bytes(w[0]) && !w[0].ends_with("out") && length(w[1])) {
        return Some("bytes");
    }
    if parts.iter().any(|p| p.contains("FILE")) {
        return Some("stream");
    }
    let path = |p: &&str| p.contains("char") && p.contains('*') && ["path", "file", "filename", "fname"].iter().any(|n| p.ends_with(n));
    if parts.iter().any(|p| path(&p)) {
        return Some("path");
    }
    (parts.len() == 1 && parts[0].contains("char") && parts[0].contains('*')).then_some("string")
}

/// What the body of a function does that goes wrong with damaged input.
fn risks(language: Language, body: &str) -> Vec<&'static str> {
    let has = |what: &[&str]| what.iter().any(|w| body.contains(w));
    let mut out = Vec::new();
    match language {
        Language::Go => {
            if has(&["make("]) {
                out.push("allocates by a computed size");
            }
            if has(&["binary.", "Uint32(", "Uint16("]) {
                out.push("reads numbers out of bytes");
            }
            if has(&["unsafe."]) {
                out.push("uses unsafe");
            }
        }
        Language::Rust => {
            if has(&["with_capacity(", "vec![0"]) {
                out.push("allocates by a computed size");
            }
            if has(&["from_le_bytes", "from_be_bytes", "read_u32", "read_u16"]) {
                out.push("reads numbers out of bytes");
            }
            if has(&["unsafe {"]) {
                out.push("uses unsafe");
            }
            if has(&[".unwrap()", ".expect("]) {
                out.push("ends with a panic when something is missing");
            }
        }
        _ => {
            if has(&["memcpy(", "memmove(", "strcpy(", "strcat(", "sprintf("]) {
                out.push("copies memory");
            }
            if has(&["malloc(", "calloc(", "realloc(", "alloca("]) {
                out.push("allocates memory");
            }
            if has(&["<<", "ntohl(", "ntohs("]) {
                out.push("reads numbers out of bytes");
            }
        }
    }
    if has(&["for ", "while ", "while(", "loop {"]) {
        out.push("loops over what it reads");
    }
    out
}

/// A name for a folder out of the place and the name of a function.
fn name_for(target: &Target, taken: &BTreeSet<String>) -> String {
    let stem = target.file.rsplit('/').next().unwrap_or(&target.file).split('.').next().unwrap_or_default();
    let short: String = target.function.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect();
    let short = short.split('-').filter(|p| !p.is_empty()).collect::<Vec<_>>().join("-");
    let short: String = short.chars().take(50).collect();
    let stem: String = stem.chars().filter(|c| c.is_ascii_alphanumeric()).take(20).collect::<String>().to_lowercase();
    let wanted = [short.clone(), format!("{stem}-{short}")];
    let free = wanted.into_iter().find(|n| super::spec::is_name(n) && !taken.contains(n));
    free.unwrap_or_else(|| (2..).map(|n| format!("t{n}-{stem}-{short}")).find(|n| !taken.contains(n)).unwrap_or_default())
}

/// What is known about where untrusted input goes: the file and the function, and what brings it there.
pub type Reach = BTreeMap<(String, String), String>;

/// The targets of a project, the best first. With `only`, those in these files.
pub fn find(project: &Path, reach: &Reach, only: Option<&BTreeSet<String>>) -> Result<Vec<Target>, String> {
    let mut all: Vec<Target> = Vec::new();
    for file in project_files(project)? {
        let ending = file.rsplit('.').next().unwrap_or_default();
        let known = ["go", "rs", "c", "cc", "cpp", "cxx", "java", "kt", "py", "js", "ts", "mjs", "cjs"].contains(&ending);
        if !known || only.is_some_and(|o| !o.contains(&file)) || crate::agent::change::is_output(&file) {
            continue;
        }
        let Ok(bytes) = store::read_back(&project.join(&file), MOST_FILE) else { continue };
        let Ok(text) = String::from_utf8(bytes) else { continue };
        let source = Source { file: &file, text: &text };
        if !file.starts_with(".chennai/") {
            all.extend(existing::find(&source));
        }
        all.extend(functions(&source));
    }
    for target in &mut all {
        let bare = target.function.rsplit(['.', ':']).next().unwrap_or_default();
        if let Some(how) = reach.get(&(target.file.clone(), bare.to_string())) {
            target.score += 6;
            target.untrusted = Some(how.clone());
        }
    }
    all.sort_by(|a, b| (b.score, &a.file, a.line).cmp(&(a.score, &b.file, b.line)));
    // Those that were prepared keep their names.
    let ready = store::names(project);
    let mut taken: BTreeSet<String> = ready.iter().cloned().collect();
    let mut of_target: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut left: Vec<super::spec::Spec> = Vec::new();
    for name in &ready {
        if let Ok(target) = store::load(project, name) {
            of_target.insert((target.spec.file.clone(), target.spec.function.clone()), name.clone());
            left.push(target.spec);
        }
    }
    for target in &mut all {
        let key = (target.file.clone(), target.function.clone());
        match of_target.get(&key) {
            Some(name) => {
                (target.name, target.ready) = (name.clone(), true);
                left.retain(|s| s.name != *name);
            }
            None => {
                target.name = name_for(target, &taken);
                taken.insert(target.name.clone());
            }
        }
        target.ready |= target.cannot.is_none() && !target.existing.is_empty();
    }
    // A target that a person described need not be a function that was found.
    let described = left.into_iter().filter(|s| only.is_none_or(|o| o.contains(&s.file))).map(|spec| Target {
        name: spec.name,
        language: spec.language,
        function: spec.function,
        file: spec.file,
        line: spec.line,
        input: "file".into(),
        why: vec![if spec.about.is_empty() { "it has a harness".into() } else { spec.about }],
        ready: true,
        score: 12,
        ..Target::default()
    });
    let mut out: Vec<Target> = described.collect();
    out.extend(all);
    out.sort_by_key(|t| (!t.ready, std::cmp::Reverse(t.score)));
    Ok(out)
}

/// Where untrusted input gets to, by the analysis that `chennai surface` makes.
pub fn reach(project: &Path, engine: Option<&str>) -> Result<Reach, String> {
    let options = crate::scan::run::Options { path: project.to_path_buf(), engine: engine.map(String::from), ..Default::default() };
    let surface = crate::scan::run::surface(&options)?;
    let bare = |name: &str| name.split('(').next().unwrap_or(name).rsplit(['.', ':']).next().unwrap_or(name).to_string();
    let mut out = Reach::new();
    for hub in &surface.hubs {
        out.insert((hub.file.clone(), bare(&hub.function)), format!("paths from {} places where input enters go through it", hub.entries));
    }
    for entry in &surface.entries {
        out.insert((entry.file.clone(), bare(&entry.function)), "untrusted input enters here".into());
    }
    let listed: Vec<(&str, &str, &str)> = out.iter().map(|((file, function), how)| (file.as_str(), function.as_str(), how.as_str())).collect();
    // For the interfaces, which do not analyze only to list targets. Without it they say that it is not known.
    if let Ok(text) = serde_json::to_string(&listed)
        && store::make(&store::folder(project)).is_ok()
    {
        seal::write(&store::folder(project).join(store::REACH), &text).ok();
    }
    Ok(out)
}

/// What [`reach`] found when it was last asked.
pub fn known_reach(project: &Path) -> Reach {
    let text = seal::read(&store::folder(project).join(store::REACH)).unwrap_or_default();
    let listed: Vec<(String, String, String)> = serde_json::from_str(&text).unwrap_or_default();
    listed.into_iter().map(|(file, function, how)| ((file, function), how)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(file: &str, text: &str) -> Vec<(String, String)> {
        functions(&Source { file, text }).into_iter().map(|t| (t.function, t.input)).collect()
    }

    #[test]
    fn functions_that_read_input() {
        let go = "package a\n\nfunc Parse(data []byte) (*T, error) {\n\tx := make([]int, n)\n}\nfunc (d *Dec) Next(r io.Reader) {\n}\n\
                  func Open(path string) {\n}\nfunc Greet(name string) {\n}\nfunc parse(b []byte) {\n}\n";
        let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!(of("a/a.go", go), [pair("Parse", "bytes"), pair("Dec.Next", "stream"), pair("Open", "path")]);
        assert!(of("a/a.go", &go.replace("package a", "package main")).is_empty());
        assert!(of("vendor/a.go", go).is_empty());
        let rust = "pub fn parse(data: &[u8]) -> u8 {\n}\nimpl<'a> Reader<'a> {\n    pub fn from_bytes(b: &'a [u8]) -> Self {\n    }\n}\n\
                    fn hidden(b: &[u8]) {}\npub fn load_all(p: &Path) {\n}\n";
        assert_eq!(of("src/lib.rs", rust)[0], pair("parse", "bytes"));
        assert!(of("src/lib.rs", rust).contains(&pair("load_all", "path")));
        let c = "int parse_header(const uint8_t *data, size_t size)\n{\n  memcpy(a, data, size);\n}\nstatic int x(const char *d, int n) {\n}\n\
                 int main(int argc, char **argv) {\n}\nvoid load(const char *path) {\n}\n";
        assert_eq!(of("a.c", c), [pair("parse_header", "bytes"), pair("load", "path")]);
    }

    #[test]
    fn fuzz_tests_of_a_project() {
        let find = |file, text| existing::find(&Source { file, text });
        let go = "package a\nfunc FuzzParse(f *testing.F) {\n\tf.Fuzz(func(t *testing.T, data []byte) {\n})\n}\n\
                  func FuzzTwo(f *testing.F) {\n\tf.Fuzz(func(t *testing.T, a string, b int) {\n})\n}\n";
        let found = find("p/a_test.go", go);
        let all: Vec<_> = found.iter().map(|t| (t.existing.as_str(), t.input.as_str(), t.line, t.directory.as_str())).collect();
        assert_eq!(all, [("FuzzParse", "bytes", Some(2), "p"), ("FuzzTwo", "other", Some(6), "p")]);
        let found = find("fuzz/fuzz_targets/parse.rs", "fuzz_target!(|data: &[u8]| {});");
        assert_eq!((found[0].existing.as_str(), found[0].directory.as_str()), ("parse", "fuzz"));
        assert!(find("a.py", "atheris.Setup(sys.argv, t)")[0].cannot.is_some());
        assert_eq!(find("f.c", "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {")[0].existing, "f");
    }
}
