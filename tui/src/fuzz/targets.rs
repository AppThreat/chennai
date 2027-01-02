//! Which functions of a project are worth fuzzing: those that read bytes, a stream, text or a file.
//!
//! This reads the source and nothing else. It finds functions by their signature, in each language that
//! chennai can fuzz, and the fuzz tests that the project has. The order is a guess, and each target says what it is
//! based on.

use super::spec::Language;
use super::known::{self, Reach};
use crate::agent::mentor;
use super::languages::{self, closing};
use super::{existing, store};
use crate::agent::patch::project_files;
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

/// Names of functions that go through what others read.
static GATHERS: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)^(?:get_?|try_?)?(?:collect|detect|resolve|analy[sz]e|inspect|process|convert|create_?\w*from)"));

/// A call in JavaScript that opens the file that its first argument names.
static OPENS: LazyLock<Regex> =
    LazyLock::new(|| regex(r"\b(?:\w*[eE]xistsSync|readFile(?:Sync)?|openSync|createReadStream|l?statSync|readdirSync)\(\s*(\w+)\s*[,)]"));

/// An exported function, or one that is defined at the left edge of a CommonJS module.
static JAVASCRIPT: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"(?m)^(?:(export\s+(?:default\s+)?)?(?:async\s+)?function\s+(\w+)\s*\(|(export\s+)?(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s+)?(?:function\s*\w*\s*)?\(|(?:module\.)?exports\.(\w+)\s*=\s*(?:async\s+)?(?:function\s*\w*\s*)?\()",
    )
});

const MOST_FILE: u64 = 2 << 20;

/// A folder of tools, such as a cache with the code of others. Git says so for its own projects only.
fn is_hidden(part: &str) -> bool {
    part.starts_with('.') && !matches!(part, ".chennai" | ".clusterfuzzlite")
}

/// Code that no person gives input to, or that is somebody else's.
fn is_left_out(file: &str) -> bool {
    let parts: Vec<&str> = file.split('/').collect();
    // .NET has its tests in a project of their own.
    parts.iter().any(|p| [".Tests", ".Test", ".TestData", ".Benchmarks"].iter().any(|e| p.ends_with(e))) || parts.iter().any(|p| {
        p.starts_with('.') || matches!(
            *p,
            "vendor" | "third_party" | "node_modules" | "testdata" | "examples" | "example" | "benches" | "tests"
                | "test" | "spec" | "mocks" | "__tests__" | "__mocks__" | "fixtures"
        )
    }) || [".test.", ".spec.", ".poku.", ".min.", ".d.", ".config."].iter().any(|m| parts.last().is_some_and(|p| p.contains(m)))
}

/// Whether the code of a function calls it again: by its name alone, or on the object that it belongs to. The same
/// name on another object is another function.
pub(super) fn calls_itself(name: &str, body: &str) -> bool {
    regex(&format!(r"(?:^|[^\w.>:$]|\b(?:this|self|cls|super|Self)(?:\.|->|::))\$?{}\(", regex::escape(name))).is_match(body)
}

/// The functions of a file that read input, and those through which untrusted input gets to a dangerous call,
/// whatever they take.
fn functions(source: &Source<'_>, reach: &Reach) -> Vec<Target> {
    let (file, text) = (source.file, source.text);
    let of_tests = ["_test.go", "_test.rs", "_tests.rs", "/tests.rs", "/test.rs", "_test.py", "/conftest.py", "/setup.py", "Test.php", "_test.rb", "_spec.rb", "Test.java", "Tests.java", "Test.kt", "Tests.kt", "Test.scala", "Spec.scala", "Suite.scala", "Test.cs", "Tests.cs", "Tests.fs", "Tests.vb"]
        .iter()
        .any(|e| file.ends_with(e))
        || file.rsplit('/').next().is_some_and(|n| n.starts_with("test_"));
    if is_left_out(file) || of_tests {
        return Vec::new();
    }
    let line = |at: usize| Some(text[..at].matches('\n').count() as u32 + 1);
    let mut out = Vec::new();
    let mut add = |language, name: &str, at: usize, parameters: &str, input: Option<&str>, body: &str| {
        let reached = || known::of(reach, file, name).is_some_and(|k| !mentor::harm(k.calls.iter().map(|c| c.kind.as_str())).is_empty());
        let Some(input) = input.or_else(|| reached().then_some("other")) else { return };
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
            "other" => (0, "it takes what others made of the input"),
            _ => (2, "it takes text"),
        };
        target.score = points;
        target.why.push(what.into());
        let bare = name.rsplit(['.', ':']).next().unwrap_or(name);
        let tells = TELLS.is_match(bare);
        // Text, and a path, say little by themselves.
        let gathers = GATHERS.is_match(bare);
        if !tells && !gathers && matches!(input, "string" | "path") {
            return;
        }
        if gathers && !tells {
            target.score += 1;
            target.why.push("its name says that it goes through what it is given".into());
        }
        if tells {
            target.score += 4;
            target.why.push("its name says that it reads a format".into());
        }
        let mut risky = risks(language, body);
        if calls_itself(bare, body) {
            risky.push("calls itself");
        }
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
        "js" | "mjs" | "cjs" | "ts" | "mts" => {
            for c in JAVASCRIPT.captures_iter(text) {
                let whole = c.get(0).expect("there is a whole");
                let Some(name) = c.get(2).or(c.get(4)).or(c.get(5)) else { continue };
                let exported = c.get(1).is_some() || c.get(3).is_some() || c.get(5).is_some() || {
                    // `module.exports = { parse, other }`
                    let list = text.split("module.exports").nth(1).unwrap_or_default();
                    let list = list.split('}').next().unwrap_or_default();
                    list.split(|c: char| !c.is_alphanumeric() && c != '_' && c != '$').any(|w| w == name.as_str())
                };
                let Some(end) = closing(&text[whole.end()..]).filter(|_| exported) else { continue };
                let takes = &text[whole.end()..whole.end() + end];
                let code = body(&text[whole.end() + end..], "\n}");
                let first = super::templates::javascript_parameters(takes).into_iter().next().unwrap_or_default();
                let first = first.split([':', '=', '?']).next().unwrap_or_default().trim().to_string();
                // What the function opens is a path, whatever its name says.
                let opens = OPENS.captures_iter(code).any(|c| c[1] == first);
                let input = if opens { Some("path") } else { javascript_input(takes) };
                add(Language::Javascript, name.as_str(), whole.start(), takes, input, code);
            }
        }
        _ => {
            if let Some((language, found)) = languages::methods(file, text) {
                for m in found {
                    add(language, &m.name, m.at, &m.parameters, m.input, &text[m.body.clone()]);
                }
            }
        }
    }
    out
}

/// JavaScript has no types, so the name of the first parameter has to say what it is.
fn javascript_input(takes: &str) -> Option<&'static str> {
    let first = super::templates::javascript_parameters(takes).into_iter().next()?;
    let (name, kind) = first.split_once([':', '=']).map_or((first.as_str(), ""), |(n, k)| (n.trim_end_matches('?'), k));
    let name = name.trim().to_lowercase();
    let kind = kind.trim();
    let ends = |words: &[&str]| words.iter().any(|w| name.ends_with(w));
    if kind.starts_with("Buffer") || kind.starts_with("Uint8Array") || ends(&["buffer", "buf", "bytes"]) {
        Some("bytes")
    } else if ends(&["file", "path", "filename", "dir"]) {
        Some("path")
    } else if kind.starts_with("string")
        || ends(&[
            "data", "content", "contents", "text", "string", "str", "source", "src", "xml", "json", "yaml", "toml", "html", "line", "lines",
            "raw", "input", "body", "url", "uri", "header", "query", "spec", "code", "output", "version", "range", "manifest", "value",
        ])
    {
        Some("string")
    } else {
        None
    }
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
    if parts.iter().any(path) {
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
        Language::Javascript => {
            if has(&[".match(", ".matchAll(", ".replace(/", ".split(/", ".test(", ".exec(", "RegExp("]) {
                out.push("matches regular expressions");
            }
            if has(&["spawn", "execSync(", "execFile", "exec("]) {
                out.push("starts programs");
            }
            if has(&["writeFile", "mkdir", "createWriteStream", "readFile", "join(", "resolve("]) {
                out.push("works with files");
            }
            if has(&["] = ", "]["]) {
                out.push("sets properties by name");
            }
        }
        Language::Python | Language::Php | Language::Ruby => {
            if has(&["re.", "preg_", "=~", ".match", ".gsub", ".scan("]) {
                out.push("matches regular expressions");
            }
            if has(&["subprocess", "os.system", "shell_exec", "proc_open", "exec(", "popen", "system(", "Open3", "spawn("]) {
                out.push("starts programs");
            }
            if has(&["open(", "extractall", ".extract", "file_put_contents", "fopen", "File.", "FileUtils", "mkdir", "shutil", "unlink"]) {
                out.push("works with files");
            }
            if has(&["eval(", "pickle", "marshal", "yaml.load", "unserialize(", "Marshal", "YAML.load", "unsafe_load", "getattr(", "send(", "constantize"]) {
                out.push("makes code or objects out of data");
            }
            if has(&["struct.unpack", "unpack(", "from_bytes", "ord("]) {
                out.push("reads numbers out of bytes");
            }
        }
        Language::Java | Language::Kotlin | Language::Scala => {
            if has(&["Pattern.", ".matches(", ".replaceAll(", "Regex(", ".toRegex(", ".r.", ".matcher("]) {
                out.push("matches regular expressions");
            }
            if has(&["ProcessBuilder", ".exec(", "sys.process", "ProcessImpl"]) {
                out.push("starts programs");
            }
            if has(&["FileOutputStream", "FileWriter", "Files.", "new File(", "File(", "ZipEntry", ".resolve(", "mkdirs"]) {
                out.push("works with files");
            }
            if has(&["ObjectInputStream", "readObject", "Class.forName", "ScriptEngine", "XMLDecoder", ".lookup(", "loadClass", "newInstance"]) {
                out.push("makes code or objects out of data");
            }
            if has(&["ByteBuffer", "readInt(", "readShort(", "getInt(", "readUnsigned", "& 0xff", "& 0xFF", "and 0xff"]) {
                out.push("reads numbers out of bytes");
            }
            if has(&["new byte[", "ByteArray(", "allocate(", "new Array["]) {
                out.push("allocates by a computed size");
            }
        }
        Language::Dotnet => {
            if has(&["Regex.", "Regex(", ".IsMatch(", "GeneratedRegex"]) {
                out.push("matches regular expressions");
            }
            if has(&["Process.Start", "ProcessStartInfo"]) {
                out.push("starts programs");
            }
            if has(&["File.", "Path.Combine", "FileStream", "ExtractToDirectory", "ExtractToFile", "Directory.", "ZipArchive", "StreamWriter("]) {
                out.push("works with files");
            }
            if has(&["Assembly.Load", "Activator.", "BinaryFormatter", "Type.GetType(", "TypeNameHandling", "XamlReader", "CSharpScript"]) {
                out.push("makes code or objects out of data");
            }
            if has(&["BinaryPrimitives", "BitConverter", "ReadInt32(", "ReadUInt", "ReadInt16("]) {
                out.push("reads numbers out of bytes");
            }
            if has(&["new byte[", "stackalloc", "ArrayPool", "unsafe"]) {
                out.push("allocates by a computed size");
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
    if has(&["for ", "while ", "while(", "loop {", "foreach", ".each"]) {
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

static HEAD: LazyLock<Regex> = LazyLock::new(|| regex(r"([A-Za-z_$][\w$]*[?!]?)\s*(?:<[^()]*>|\[[^()\]]*\])?\s*(?:=\s*(?:async\s+)?(?:function\s*)?)?\("));
static DEFINES: LazyLock<Regex> = LazyLock::new(|| {
    regex(r"(?i)\b(?:def|fn|func|fun|function|sub|let|const|member|public|private|protected|internal|static|async|override|virtual|void|inline|extern)\b|^\s*[\w$<>\[\],.?*&:\s]+\)?\s*(?:\{|$)")
});

/// The function of a project that `asked` means: the name of a target, its function, or a place as
/// `file:line`, which a hunter and a refuter name. A function at a place need not be on the list.
pub fn meant(project: &Path, found: &[Target], asked: &str) -> Option<Target> {
    if let Some(target) = found.iter().find(|t| t.name == asked || t.function == asked) {
        return Some(target.clone());
    }
    let (file, line) = asked.rsplit_once(':')?;
    let line: u32 = line.parse().ok()?;
    let language = match file.rsplit('.').next()? {
        "go" => Language::Go,
        "rs" => Language::Rust,
        "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" => Language::C,
        "js" | "ts" | "mjs" | "cjs" | "mts" | "cts" => Language::Javascript,
        _ => languages::methods(file, "")?.0,
    };
    if !super::advisory::is_place(project, asked) {
        return None;
    }
    let text = String::from_utf8_lossy(&store::read_back(&project.join(file), MOST_FILE).ok()?).into_owned();
    let (at, function) = function_at(&text, line)?;
    let bare = |name: &str| name.rsplit(['.', ':']).next().unwrap_or_default().to_string();
    // The list knows the class, and has its name already.
    if let Some(target) = found.iter().find(|t| t.file == file && bare(&t.function) == function && t.line.is_none_or(|l| l.abs_diff(at) <= 3)) {
        return Some(target.clone());
    }
    let mut target = Target {
        language,
        function,
        file: file.into(),
        line: Some(at),
        input: "other".into(),
        why: vec![format!("line {line} was asked for")],
        ..Target::default()
    };
    target.name = name_for(&target, &found.iter().map(|t| t.name.clone()).chain(store::names(project)).collect());
    Some(target)
}

/// The function around a line, with the line of its name. It goes by how far the lines are indented.
fn function_at(text: &str, line: u32) -> Option<(u32, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let from = (line as usize).checked_sub(1)?;
    let indent = |l: &str| l.len() - l.trim_start().len();
    let names = |l: &str| {
        let plain = l.trim_start();
        if ["//", "#", "*", "/*", "'"].iter().any(|c| plain.starts_with(c)) || plain.ends_with(';') || !DEFINES.is_match(l) {
            return None;
        }
        let name = HEAD.captures_iter(l).map(|c| c[1].to_string()).find(|n| n != "function" && n != "func" && n != "async")?;
        let word = name.to_lowercase();
        let no_function = ["if", "for", "foreach", "while", "switch", "catch", "using", "lock", "fixed", "match", "return", "when", "with", "elseif", "until", "unless", "synchronized", "new"];
        (!no_function.contains(&word.as_str()) && !plain.starts_with("return ") && !plain.starts_with("else") && !plain.starts_with("} ")).then_some(name)
    };
    // The line may be the one that names the function.
    let own = lines.get(from)?;
    if let Some(name) = names(own).filter(|_| lines.iter().skip(from + 1).find(|l| !l.trim().is_empty()).is_some_and(|l| indent(l) > indent(own) || l.trim() == "{")) {
        return Some((line, name));
    }
    let mut least = if own.trim().is_empty() { usize::MAX } else { indent(own) };
    for at in (0..from).rev() {
        let l = lines[at];
        if l.trim().is_empty() || indent(l) >= least {
            continue;
        }
        if let Some(name) = names(l) {
            return Some((at as u32 + 1, name));
        }
        // A parameter list over several lines ends with a line of its own.
        if !l.trim_start().starts_with([')', '{']) {
            least = indent(l);
        }
    }
    None
}

/// The targets of a project, the best first. With `only`, those in these files.
pub fn find(project: &Path, reach: &Reach, only: Option<&BTreeSet<String>>) -> Result<Vec<Target>, String> {
    let mut all: Vec<Target> = Vec::new();
    let mut texts: Vec<(String, String)> = Vec::new();
    for file in project_files(project)? {
        let ending = file.rsplit('.').next().unwrap_or_default();
        let known = ["go", "rs", "c", "cc", "cpp", "cxx", "js", "ts", "mjs", "cjs", "mts", "cts"].contains(&ending) || languages::methods(&file, "").is_some();
        if !known || crate::agent::change::is_output(&file) {
            continue;
        }
        let Ok(bytes) = store::read_back(&project.join(&file), MOST_FILE) else { continue };
        let Ok(text) = String::from_utf8(bytes) else { continue };
        if only.is_some_and(|o| !o.contains(&file)) {
            texts.push((file, text));
            continue;
        }
        let source = Source { file: &file, text: &text };
        if !file.starts_with(".chennai/") {
            // What lies in the folders of test data or of others is their test and not one of the project.
            let of_others = file.split('/').any(|p| is_hidden(p) || matches!(p, "testdata" | "vendor" | "third_party" | "node_modules"));
            all.extend(existing::find(&source).into_iter().filter(|_| !of_others).map(|mut t| {
                if languages::is_jvm(t.language) {
                    t.directory = super::templates::jvm_folder(project, &t.file);
                }
                t
            }));
        }
        all.extend(functions(&source, reach));
        if !is_left_out(&file) {
            texts.push((file, text));
        }
    }
    let layers = super::layers::find(&texts);
    let hunt = super::hunt::kept(project);
    let bare = |t: &Target| t.function.rsplit(['.', ':']).next().unwrap_or_default().to_string();
    // A part of the files says nothing of who calls a function from the others.
    let alone = if only.is_none() { super::named::once(&texts, &all.iter().map(bare).collect()) } else { BTreeSet::new() };
    for target in &mut all {
        let bare = bare(target);
        if target.existing.is_empty() && alone.contains(&bare) && known::of(reach, &target.file, &target.function).is_none() {
            target.score = target.score.saturating_sub(4);
            target.why.push("no other line of the project names it, so only something that registers it or users of a library get there".into());
        }
        if let Some(deep) = layers.get(&(target.file.clone(), bare)).filter(|_| target.existing.is_empty()) {
            target.score += 4;
            target.why.push(format!("it gets to {deep}, which calls itself for each thing that a name refers to and remembers none, so layers that refer to each other several times can multiply the work"));
        }
        let suspected = hunt.of(&target.file, &target.function).count();
        if suspected > 0 {
            // More than any sign in the text can add, since someone read the code for it.
            target.score += 30 + suspected.min(5) as u32;
            target.why.insert(0, format!("a hunter suspects {} here, which prepare makes cases of", super::words::many(suspected as u64, "defect")));
        }
        if let Some(known) = known::of(reach, &target.file, &target.function) {
            target.score += 6;
            target.untrusted = Some(known.how.clone());
            let kinds = mentor::harm(known.calls.iter().map(|c| c.kind.as_str()));
            if !kinds.is_empty() {
                // What the input can do there is worth more than one more place in a parser.
                target.score += 2 * kinds.len().min(3) as u32;
                target.why.push(format!("the input gets to {}", kinds.into_iter().take(5).collect::<Vec<_>>().join(", ")));
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn of(file: &str, text: &str) -> Vec<(String, String)> {
        functions(&Source { file, text }, &Reach::new()).into_iter().map(|t| (t.function, t.input)).collect()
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
        assert!(of("src/parse_tests.rs", rust).is_empty());
        assert!(of("src/lib.rs", rust).contains(&pair("load_all", "path")));
        let c = "int parse_header(const uint8_t *data, size_t size)\n{\n  memcpy(a, data, size);\n}\nstatic int x(const char *d, int n) {\n}\n\
                 int main(int argc, char **argv) {\n}\nvoid load(const char *path) {\n}\n";
        assert_eq!(of("a.c", c), [pair("parse_header", "bytes"), pair("load", "path")]);
        let js = "export function parseLock(lockData, options = {}) {\n}\nexport const readPlist = async (plistFile) => {\n};\n\
                  function decode(buf) {\n}\nfunction parseOwn(text) {\n}\nexport function parseTree(node) {\n}\nmodule.exports = { decode };\n\
                  exports.parseIt = function (text) {\n};\n";
        assert_eq!(
            of("lib/a.js", js),
            [pair("parseLock", "string"), pair("readPlist", "path"), pair("decode", "bytes"), pair("parseIt", "string")]
        );
        assert!(of("lib/a.test.js", js).is_empty());
    }

    #[test]
    fn a_place_means_the_function_around_it() {
        let at = |text: &str, line| function_at(text, line).map(|(l, n)| (l, n));
        let cs = "class A\n{\n    /// Reads (one).\n    private void ReadOne(string path)\n    {\n        try\n        {\n            var d = Parse(path);\n            foreach (var x in d.All(\"y\"))\n            {\n                Use(x);\n            }\n        }\n        catch (Exception) { }\n    }\n\n    static int Two(\n        string a,\n        int b)\n    {\n        return a.Length;\n    }\n}\n";
        for line in [4, 8, 11] {
            assert_eq!(at(cs, line), Some((4, "ReadOne".into())), "{line}");
        }
        assert_eq!(at(cs, 21), Some((17, "Two".into())));
        assert_eq!(at(cs, 1), None);
        let py = "class B:\n    def _read(self, x):\n        if f(x):\n            return g(x)\n\n    def other(self):\n        pass\n";
        assert_eq!((at(py, 4), at(py, 7)), (Some((2, "_read".into())), Some((6, "other".into()))));
        let js = "const readIt = async (a) => {\n  for (const b of c(a)) {\n    use(b);\n  }\n};\nfunction two(a) {\n  return one(a);\n}\n";
        assert_eq!((at(js, 3), at(js, 7)), (Some((1, "readIt".into())), Some((6, "two".into()))));
        let go = "func (d *Dec) next(r io.Reader) error {\n\treturn d.read(r)\n}\n";
        assert_eq!(at(go, 2), Some((1, "next".into())));

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("A.cs"), cs).unwrap();
        let found = find(dir.path(), &Reach::new(), None).unwrap();
        let meant_by = |asked: &str| meant(dir.path(), &found, asked);
        let target = meant_by("A.cs:8").unwrap();
        assert!(target.function.ends_with("ReadOne") && target.language == Language::Dotnet && super::super::spec::is_name(&target.name), "{target:?}");
        assert!(meant_by("A.cs:800").is_none() && meant_by("../A.cs:8").is_none() && meant_by("what reads packages").is_none());
    }

    #[test]
    fn a_function_that_untrusted_input_goes_through_is_one_whatever_it_takes() {
        let js = "export function install(pkg) {\n  exec(pkg.name);\n}\nexport function other(pkg) {\n}\n";
        let call = crate::scan::surface::Reached { kind: "command".into(), call: "exec".into(), file: "a.js".into(), line: Some(2) };
        let known = known::Known { calls: vec![call], ..Default::default() };
        let reach = Reach::from([(("a.js".to_string(), "install".to_string()), known)]);
        let found = functions(&Source { file: "a.js", text: js }, &reach);
        assert_eq!(found.iter().map(|t| (t.function.as_str(), t.input.as_str())).collect::<Vec<_>>(), [("install", "other")]);
        let dir = tempfile::tempdir().unwrap();
        assert!(super::super::templates::write(dir.path(), &found[0]).unwrap_err().contains("a model or a person"));
    }

    #[test]
    fn a_function_calls_itself_by_its_own_name_only() {
        for body in ["return read(a)", "x = this.read(a);", "self.read(a)", "$this->read($a)", "Self::read(a)", "$read(a)"] {
            assert!(calls_itself("read", body), "{body}");
        }
        for body in ["stream.read(a)", "a->read(1)", "Other::read(a)", "myread(a)", "reader(a)"] {
            assert!(!calls_itself("read", body), "{body}");
        }
    }

    #[test]
    fn hidden_folders_hold_no_targets() {
        let dir = tempfile::tempdir().unwrap();
        for folder in ["src", ".cache/other/src", ".cache/other/fuzz/fuzz_targets", "fuzz/fuzz_targets"] {
            std::fs::create_dir_all(dir.path().join(folder)).unwrap();
        }
        let put = |file: &str, text: &str| std::fs::write(dir.path().join(file), text).unwrap();
        put("src/lib.rs", "pub fn parse(data: &[u8]) -> u8 {\n}\n");
        put(".cache/other/src/lib.rs", "pub fn parse_other(data: &[u8]) -> u8 {\n}\n");
        put(".cache/other/fuzz/fuzz_targets/other.rs", "fuzz_target!(|data: &[u8]| {});");
        put("fuzz/fuzz_targets/own.rs", "fuzz_target!(|data: &[u8]| {});");
        let found = find(dir.path(), &Reach::default(), None).unwrap();
        let mut names: Vec<&str> = found.iter().map(|t| t.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, ["own", "parse"]);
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
        assert_eq!(find("fuzz/a.js", "module.exports.fuzz = function (data) {")[0].language, Language::Javascript);
        let found = find("fuzz/a.py", "def t(data):\n    pass\natheris.Setup(sys.argv, t)");
        assert_eq!((found[0].language, found[0].line, found[0].cannot.is_none()), (Language::Python, Some(3), true));
        let java = "package a.b;\nclass T {\n  public static void fuzzerTestOneInput(byte[] data) {";
        let found = find("src/a/b/T.java", java);
        assert_eq!((found[0].existing.as_str(), found[0].line, found[0].cannot.is_none()), ("a.b.T", Some(3), true));
        let kotlin = "object T {\n  @JvmStatic fun fuzzerTestOneInput(data: ByteArray) {";
        assert!(find("T.kt", kotlin)[0].cannot.is_none());
        let provider = java.replace("byte[]", "FuzzedDataProvider");
        assert!(find("T.java", &provider)[0].cannot.is_some());
        assert_eq!(find("f.c", "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {")[0].existing, "f");
    }
}
