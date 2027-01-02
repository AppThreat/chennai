//! Harnesses that chennai writes without a model, and how each language is built.
//!
//! A harness is a program that reads the files named on its command line, one after the other. It says
//! `Running: <file>` on standard error before each, so that a failure has an input. It can say what it
//! read on standard output, `record <text>` for each record and `ok` at the end, and then files with
//! a list of their records show when a reader leaves some out without an error.

use super::deps::UNPACK_CRATES;
use super::languages;
use super::spec::{Language, Program, Spec};
use super::store;
use super::targets::Target;
use regex::Regex;
use std::path::Path;
use std::sync::LazyLock;

/// Something to start from where no valid file is known.
const SEEDS: [(&str, &[u8]); 4] = [
    ("counting.bin", &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23]),
    ("small-numbers.bin", &[1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 4, b'a', b'b', b'c', 0, 1, 0, 2, 0]),
    ("text.txt", b"name = value\n[part]\nlist: 1, 2, 3\n\"text\" <a b=\"c\">d</a>\n"),
    ("object.json", b"{\"name\": \"a\", \"list\": [1, 2.5, -3e2, true, null], \"more\": {\"x\": \"\\u00e9\"}}"),
];

/// What the C harness is linked with where there is no libFuzzer.
pub const C_MAIN: &str = r#"/* Gives each file named on the command line to LLVMFuzzerTestOneInput, as libFuzzer does. */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#ifdef __cplusplus
extern "C"
#endif
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        FILE *file = fopen(argv[i], "rb");
        if (!file) return 3;
        fseek(file, 0, SEEK_END);
        long size = ftell(file);
        rewind(file);
        /* Exactly as large as the input, so that a read behind its end is seen. */
        uint8_t *data = (uint8_t *)malloc(size > 0 ? (size_t)size : 1);
        size_t got = fread(data, 1, (size_t)size, file);
        fclose(file);
        fprintf(stderr, "Running: %s\n", argv[i]);
        LLVMFuzzerTestOneInput(data, got);
        free(data);
    }
    return 0;
}
"#;

/// Gives inputs to a harness in JavaScript, and looks for those that reach new code.
pub const NODE: &str = include_str!("drivers/node.mjs");
/// Where it is in the container.
pub const NODE_AT: &str = "/work/driver.mjs";

pub type Files = Vec<(String, Vec<u8>)>;

/// The nearest folder above `file` that has a file `name`, relative to the project.
pub fn folder_with(project: &Path, file: &str, name: &str) -> Option<String> {
    let mut at = Path::new(file).parent();
    while let Some(folder) = at {
        if project.join(folder).join(name).is_file() {
            return Some(folder.to_string_lossy().replace('\\', "/"));
        }
        at = folder.parent();
    }
    None
}

fn text_of(project: &Path, file: &str) -> Result<String, String> {
    Ok(String::from_utf8_lossy(&store::read_back(&project.join(file), 4 << 20)?).into_owned())
}

/// The most sample files of the project that a template starts from, and the size of one.
const MOST_SAMPLES: usize = 24;
const MOST_SAMPLE: u64 = 1 << 20;

static QUOTED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"["'`]([^"'`\n\s]{3,200}\.[\w-]{1,20}|[^"'`\n\s]*/[^"'`\n\s]{1,200})["'`]"#).expect("the pattern is valid"));

/// The files of the project that its tests give to `function`: those that are named right after it.
pub fn samples(project: &Path, function: &str) -> Vec<String> {
    let bare = function.rsplit(['.', ':']).next().unwrap_or(function);
    let Ok(all) = crate::agent::patch::project_files(project) else { return Vec::new() };
    let all: std::collections::BTreeSet<String> = all.into_iter().collect();
    let mut out: Vec<String> = Vec::new();
    for file in all.iter().filter(|f| super::fix::is_test(f)) {
        let code = ["go", "rs", "c", "cc", "cpp", "js", "mjs", "cjs", "ts", "py", "php", "rb", "java", "kt", "scala", "cs", "fs", "vb"].contains(&file.rsplit('.').next().unwrap_or_default());
        let Some(text) = code.then(|| text_of(project, file).ok()).flatten() else { continue };
        for (at, _) in text.match_indices(bare) {
            let after = &text[at + bare.len()..];
            let called = after.starts_with('(') && !text[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_');
            if !called {
                continue;
            }
            let end = after.char_indices().nth(240).map_or(after.len(), |(at, _)| at);
            let Some(path) = QUOTED.captures(&after[..end]).and_then(|c| c.get(1)) else { continue };
            let path = path.as_str().trim_start_matches("./");
            let folder = file.rsplit_once('/').map_or("", |(folder, _)| folder);
            // From the root of the project, or from the folder of the test.
            let mut beside: Vec<&str> = folder.split('/').filter(|p| !p.is_empty()).collect();
            for part in path.split('/') {
                if part == ".." { beside.pop(); } else { beside.push(part) }
            }
            let named = [path.to_string(), beside.join("/")].into_iter().find(|p| all.contains(p));
            let Some(named) = named.filter(|n| !out.contains(n)) else { continue };
            if project.join(&named).symlink_metadata().is_ok_and(|m| m.is_file() && m.len() <= MOST_SAMPLE) {
                out.push(named);
            }
            if out.len() == MOST_SAMPLES {
                return out;
            }
        }
    }
    out
}

/// Sample files of the project, as files of `seeds/`.
pub fn sample_files(project: &Path, samples: &[String]) -> Result<Files, String> {
    let give = |(number, sample): (usize, &String)| {
        let name: String = sample.rsplit('/').next().unwrap_or(sample).chars().map(|c| if c.is_ascii_alphanumeric() || "-_.".contains(c) { c } else { '-' }).collect();
        Ok((format!("seeds/sample-{number}-{}", name.trim_start_matches('.')), store::read_back(&project.join(sample), MOST_SAMPLE)?))
    };
    samples.iter().enumerate().map(give).collect()
}

/// The target and its files for a function or a fuzz test that was found.
pub fn write(project: &Path, target: &Target) -> Result<(Spec, Files), String> {
    if let Some(why) = &target.cannot {
        return Err(why.clone());
    }
    let mut spec = Spec {
        name: target.name.clone(),
        language: target.language,
        about: format!("{} in {}", target.function, target.file),
        function: target.function.clone(),
        file: target.file.clone(),
        line: target.line,
        directory: target.directory.clone(),
        generic_seeds: true,
        ..Spec::default()
    };
    let mut files: Files = SEEDS.iter().map(|(name, bytes)| (format!("seeds/{name}"), bytes.to_vec())).collect();
    if !target.existing.is_empty() {
        spec.existing = target.existing.clone();
        spec.input = target.input.clone();
        if target.language == Language::C {
            files.push(("harness/main.c".into(), C_MAIN.into()));
        }
        return Ok((spec, files));
    }
    if target.input == "other" {
        return Err(format!("{} {BY_HAND}", target.function));
    }
    let (directory, harness) = match target.language {
        Language::Go => go(project, target)?,
        Language::Rust => rust(project, target)?,
        Language::C => c(project, target)?,
        Language::Javascript => javascript(project, target)?,
        Language::Python | Language::Php | Language::Ruby | Language::Java | Language::Kotlin | Language::Scala | Language::Dotnet => managed(project, target)?,
        Language::Program => return Err("a program needs --program with its command".into()),
    };
    spec.directory = directory;
    files.extend(sample_files(project, &samples(project, &target.function))?);
    files.extend(harness.into_iter().map(|(name, text)| (format!("harness/{name}"), text.into_bytes())));
    Ok((spec, files))
}

/// A target for a program that reads a file.
pub fn program(name: &str, command: &str, build: &str, seeds: &str) -> Spec {
    let command: Vec<String> = command.split_whitespace().map(String::from).collect();
    let mut spec = Spec {
        name: name.into(),
        about: format!("the program {}", command.first().map_or("", String::as_str)),
        seed_directory: seeds.into(),
        run: Program { command, ending: String::new() },
        ..Spec::default()
    };
    spec.build.command = build.into();
    spec
}

const BY_HAND: &str = "needs more than a file to be called, so a model or a person has to write its harness";

/// The parameters of Go, each with its type. Names that share a type get it each.
fn go_parameters(text: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for part in text.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (name, kind) = part.split_once(' ').unwrap_or((part, ""));
        out.push((name.into(), kind.trim().into()));
    }
    let mut kind = String::new();
    for parameter in out.iter_mut().rev() {
        if parameter.1.is_empty() {
            parameter.1 = kind.clone();
        }
        kind = parameter.1.clone();
    }
    out
}

fn is_length(name: &str) -> bool {
    let name = name.to_lowercase();
    name == "n" || ["len", "size", "count"].iter().any(|w| name.contains(w))
}

fn go(project: &Path, target: &Target) -> Result<(String, Vec<(String, String)>), String> {
    let function = &target.function;
    let needs_more = || format!("{function} {BY_HAND}");
    if function.contains('.') {
        return Err(needs_more());
    }
    let module = folder_with(project, &target.file, "go.mod").ok_or("there is no go.mod above the file")?;
    let text = text_of(project, format!("{module}/go.mod").trim_start_matches('/'))?;
    let name = text.lines().find_map(|l| l.trim().strip_prefix("module ")).ok_or("go.mod names no module")?;
    let name = name.split("//").next().unwrap_or(name).trim().trim_matches('"');
    let folder = target.file.rsplit_once('/').map_or("", |(f, _)| f);
    let below = folder.strip_prefix(module.as_str()).unwrap_or(folder).trim_matches('/');
    let package = if below.is_empty() { name.to_string() } else { format!("{name}/{below}") };
    if !package.chars().all(|c| c.is_ascii_alphanumeric() || "-_./~".contains(c)) {
        return Err("the import path is not plain".into());
    }
    let mut given = false;
    let mut arguments = Vec::new();
    for (name, kind) in go_parameters(&target.parameters) {
        arguments.push(match kind.as_str() {
            "[]byte" if !given => { given = true; "data" }
            "io.Reader" | "io.ReaderAt" | "io.ReadSeeker" | "*bytes.Reader" if !given => { given = true; "bytes.NewReader(data)" }
            "io.ReadCloser" if !given => { given = true; "io.NopCloser(bytes.NewReader(data))" }
            "*bufio.Reader" if !given => { given = true; "bufio.NewReader(bytes.NewReader(data))" }
            "string" if !given && target.input == "path" => { given = true; "path" }
            "string" if !given => { given = true; "string(data)" }
            "string" => "\"\"",
            "[]byte" => "nil",
            "int" | "int64" | "uint32" | "uint64" | "int32" if is_length(&name) => "0 + len(data)",
            "int" | "int64" | "uint32" | "uint64" | "int32" | "uint" | "uint8" | "uint16" | "float64" => "0",
            "bool" => "false",
            "context.Context" => "context.Background()",
            _ => return Err(needs_more()),
        }.to_string());
        if arguments.last().is_some_and(|a| a == "0 + len(data)") {
            *arguments.last_mut().unwrap() = format!("{kind}(len(data))");
        }
    }
    let call = format!("target.{function}({})", arguments.join(", "));
    let used = |what: &str| call.contains(&format!("{what}."));
    let imports: Vec<String> = ["bufio", "bytes", "context", "fmt", "io", "os"]
        .iter()
        .filter(|i| matches!(**i, "fmt" | "os") || used(i))
        .map(|i| format!("\t\"{i}\"\n"))
        .collect();
    let code = format!(
        "// Gives each file named on the command line to {function}. `chennai fuzz run` builds it in a copy\n\
         // of the project and runs it in a container. You can change it: print \"record <text>\" for each\n\
         // record and \"ok\" when the reader reports success, to find records that it leaves out.\n\
         package main\n\nimport (\n{}\n\ttarget \"{package}\"\n)\n\n\
         func main() {{\n\tfor _, path := range os.Args[1:] {{\n\t\tdata, err := os.ReadFile(path)\n\t\tif err != nil {{\n\t\t\tos.Exit(3)\n\t\t}}\n\
         \t\tfmt.Fprintln(os.Stderr, \"Running:\", path)\n\t\tread(path, data)\n\t}}\n}}\n\n\
         func read(path string, data []byte) {{\n\t{call}\n}}\n",
        imports.concat()
    );
    Ok((module, vec![("main.go".into(), code)]))
}

/// The path of the module that `file` is, as Rust names it, or why it cannot be named from outside.
fn rust_module(project: &Path, directory: &str, file: &str) -> Result<String, String> {
    let inside = file.strip_prefix(directory).unwrap_or(file).trim_start_matches('/');
    let inside = inside.strip_prefix("src/").ok_or("the file is not in src/ of its crate")?;
    let inside = inside.trim_end_matches(".rs").trim_end_matches("/mod");
    if inside == "lib" {
        return Ok(String::new());
    }
    if inside == "main" || inside.starts_with("bin/") {
        return Err("the function is in a program and not in a library".into());
    }
    let base = format!("{directory}/src").trim_start_matches('/').to_string();
    let (mut path, mut parent) = (String::new(), format!("{base}/lib.rs"));
    for part in inside.split('/') {
        let text = text_of(project, &parent).map_err(|_| "the crate has no library".to_string())?;
        if !text.contains(&format!("pub mod {part}")) {
            return Err(format!("the module {part} is not public"));
        }
        path.push_str(part);
        let single = format!("{base}/{path}.rs");
        parent = if project.join(&single).is_file() { single } else { format!("{base}/{path}/mod.rs") };
        path.push('/');
    }
    Ok(path.replace('/', "::"))
}

fn rust(project: &Path, target: &Target) -> Result<(String, Vec<(String, String)>), String> {
    let function = &target.function;
    let directory = folder_with(project, &target.file, "Cargo.toml").ok_or("there is no Cargo.toml above the file")?;
    let manifest = text_of(project, format!("{directory}/Cargo.toml").trim_start_matches('/'))?;
    let manifest: toml::Table = manifest.parse().map_err(|_| "Cargo.toml cannot be read")?;
    let name = |table: &str| manifest.get(table)?.get("name")?.as_str().map(String::from);
    let package = name("package").ok_or("Cargo.toml names no package")?;
    let library = name("lib").unwrap_or_else(|| package.clone()).replace('-', "_");
    let plain = |t: &str| t.chars().all(|c| c.is_ascii_alphanumeric() || "-_".contains(c));
    if !plain(&package) || !plain(&library) {
        return Err("the name of the crate is not plain".into());
    }
    let module = rust_module(project, &directory, &target.file)?;
    let (mut given, mut arguments) = (false, Vec::new());
    for part in target.parameters.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let kind = part.split_once(':').map(|(_, k)| k.trim()).ok_or_else(|| format!("{function} {BY_HAND}"))?;
        let bare: String = kind.split_whitespace().filter(|w| !w.starts_with('\'') && !w.starts_with("&'")).collect();
        let input = match bare.as_str() {
            "&[u8]" | "[u8]" => "&data",
            "Vec<u8>" => "data.clone()",
            "&mut&[u8]" => "&mut &data[..]",
            "&str" | "str" => "&String::from_utf8_lossy(&data)",
            "String" => "String::from_utf8_lossy(&data).into_owned()",
            "R" | "implRead" | "implBufRead" | "implstd::io::Read" | "implstd::io::BufRead" => "&data[..]",
            "&mutR" | "&mutimplRead" | "&mutdynRead" => "&mut &data[..]",
            "&Path" | "Path" => "std::path::Path::new(&path)",
            "P" | "implAsRef<Path>" => "&path",
            "PathBuf" => "path.clone().into()",
            "usize" | "u64" | "u32" | "u16" | "u8" | "i64" | "i32" => "0",
            "bool" => "false",
            _ => return Err(format!("{function} {BY_HAND}")),
        };
        given |= !matches!(input, "0" | "false");
        arguments.push(input);
    }
    if !given {
        return Err(format!("{function} {BY_HAND}"));
    }
    let from = if directory.is_empty() { "../../src".to_string() } else { format!("../../src/{directory}") };
    let cargo = format!(
        "[package]\nname = \"harness\"\nversion = \"0.0.0\"\nedition = \"2021\"\n\n# The path is the one in the container, \
         where the copy of the project is in /work/src.\n[dependencies.{library}]\npackage = \"{package}\"\npath = \"{from}\"\n\n\
         [[bin]]\nname = \"harness\"\npath = \"main.rs\"\n\n[workspace]\n"
    );
    let code = format!(
        "//! Gives each file named on the command line to `{function}`. `chennai fuzz run` builds it in a\n\
         //! container. You can change it: print \"record <text>\" for each record and \"ok\" when the reader\n\
         //! reports success, to find records that it leaves out.\n\n\
         fn main() {{\n    for path in std::env::args().skip(1) {{\n        let data = std::fs::read(&path).expect(\"the input can be read\");\n\
         \x20       eprintln!(\"Running: {{path}}\");\n        read(&path, data);\n    }}\n}}\n\n\
         #[allow(unused_variables, clippy::ptr_arg)]\nfn read(path: &String, data: Vec<u8>) {{\n    let _ = {library}::{module}{function}({});\n}}\n",
        arguments.join(", ")
    );
    Ok((directory, vec![("Cargo.toml".into(), cargo), ("main.rs".into(), code)]))
}

/// The parameters of a function in JavaScript. A comma inside of a default or a pattern divides nothing.
pub fn javascript_parameters(text: &str) -> Vec<String> {
    let (mut out, mut depth) = (vec![String::new()], 0i32);
    for c in text.chars() {
        match c {
            '(' | '{' | '[' => depth += 1,
            ')' | '}' | ']' => depth -= 1,
            ',' if depth == 0 => {
                out.push(String::new());
                continue;
            }
            _ => {}
        }
        out.last_mut().expect("there is one").push(c);
    }
    out.iter().map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect()
}

fn javascript(project: &Path, target: &Target) -> Result<(String, Vec<(String, String)>), String> {
    let function = &target.function;
    if function.contains('.') {
        return Err(format!("{function} {BY_HAND}"));
    }
    if !super::spec::is_inside(&target.file) {
        return Err("the path of the file is not plain".into());
    }
    let directory = folder_with(project, &target.file, "package.json").ok_or("there is no package.json above the file")?;
    let input = match target.input.as_str() {
        "bytes" => "data",
        "path" => "path",
        "string" => "data.toString()",
        _ => return Err(format!("{function} {BY_HAND}")),
    };
    let mut arguments = vec![input.to_string()];
    for parameter in javascript_parameters(&target.parameters).iter().skip(1) {
        // What has a default, or may be left out, is left to the function.
        if parameter.contains('=') || parameter.starts_with("...") || parameter.split(':').next().is_some_and(|n| n.trim().ends_with('?')) {
            break;
        }
        // A failure that comes only from a missing argument would be no defect.
        arguments.push(javascript_argument(parameter).ok_or_else(|| format!("{function} {BY_HAND}"))?.into());
    }
    let input = arguments.join(", ");
    let code = format!(
        "// Gives an input to {function}. `chennai fuzz run` calls `fuzz` for each, in a container. You can\n\
         // change it: print \"record <text>\" for each record and \"ok\" when the reader reports success, to find\n\
         // records that it leaves out, and call check(ok, \"what is wrong\") for what always has to hold.\n\
         import * as target from \"../../src/{}\";\n\n\
         export async function fuzz(data, path) {{\n  const call = target.{function} ?? target.default?.{function} ?? target.default;\n  \
         await call({input});\n}}\n",
        target.file
    );
    Ok((directory, vec![("harness.mjs".into(), code)]))
}

/// The part of a build in Java, Kotlin or Scala that `file` is in.
pub fn jvm_folder(project: &Path, file: &str) -> String {
    let named = ["pom.xml", "build.gradle", "build.gradle.kts", "build.sbt", "build.xml", "MODULE.bazel"];
    let found = named.iter().filter_map(|n| folder_with(project, file, n)).max_by_key(String::len).unwrap_or_default();
    // A part of sbt has no file of its own, and its sources are in a folder by the usual name.
    match file.split_once("/src/main/") {
        Some((part, _)) if part.len() > found.len() => part.into(),
        _ => found,
    }
}

/// The folder with the project file of .NET above `file`, and the name that all names of it begin with.
fn dotnet_folder(project: &Path, file: &str) -> (String, String) {
    for folder in Path::new(file).ancestors().skip(1) {
        let mut all: Vec<std::path::PathBuf> = std::fs::read_dir(project.join(folder)).into_iter().flatten().flatten().map(|e| e.path()).collect();
        all.retain(|f| f.extension().is_some_and(|e| languages::dotnet::PROJECTS.iter().any(|p| e == *p)));
        all.sort();
        if let Some(found) = all.first() {
            let text = store::read_back(found, 4 << 20).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
            let named = text.split("<RootNamespace>").nth(1).and_then(|t| t.split('<').next()).map(|t| t.trim().to_string());
            let root = named.unwrap_or_else(|| found.file_stem().unwrap_or_default().to_string_lossy().replace([' ', '-'], "_"));
            return (folder.to_string_lossy().replace('\\', "/"), root);
        }
    }
    (String::new(), String::new())
}

/// The harness for a language with a driver of its own.
fn managed(project: &Path, target: &Target) -> Result<(String, Vec<(String, String)>), String> {
    let needs_more = || format!("{} {BY_HAND}", target.function);
    if !super::spec::is_inside(&target.file) {
        return Err("the path of the file is not plain".into());
    }
    let text = text_of(project, &target.file)?;
    let line = |at: usize| text[..at].matches('\n').count() as u32 + 1;
    let (_, methods) = languages::methods(&target.file, &text).ok_or_else(needs_more)?;
    let method = methods.into_iter().find(|m| m.name == target.function && Some(line(m.at)) == target.line).ok_or_else(needs_more)?;
    let driver = languages::driver(target.language).ok_or_else(needs_more)?;
    let (directory, code) = match target.language {
        Language::Python => {
            let directory = ["pyproject.toml", "setup.py", "setup.cfg", "requirements.txt"].iter().find_map(|n| folder_with(project, &target.file, n)).unwrap_or_default();
            let inside = target.file.strip_prefix(&directory).unwrap_or(&target.file).trim_start_matches('/');
            let inside = inside.strip_prefix("src/").unwrap_or(inside);
            (directory, languages::python::template(&method, inside))
        }
        Language::Php => (folder_with(project, &target.file, "composer.json").unwrap_or_default(), languages::php::template(&method, &target.file)),
        Language::Dotnet => {
            let (directory, root) = dotnet_folder(project, &target.file);
            let ending = target.file.rsplit('.').next().unwrap_or_default();
            (directory, languages::dotnet::template(ending, &method, &root))
        }
        language if languages::is_jvm(language) => (jvm_folder(project, &target.file), languages::jvm::template(language, &method)),
        _ => (folder_with(project, &target.file, "Gemfile.lock").unwrap_or_default(), languages::ruby::template(&method, &target.file)),
    };
    Ok((directory, vec![(driver.harness.into(), code.ok_or_else(needs_more)?)]))
}

/// A plain value for a parameter that has to be given, by its type or its name.
fn javascript_argument(parameter: &str) -> Option<&'static str> {
    let (name, kind) = parameter.split_once(':').unwrap_or((parameter, ""));
    let name = name.trim().to_lowercase();
    let ends = |words: &[&str]| words.iter().any(|w| name.ends_with(w));
    let starts = |words: &[&str]| words.iter().any(|w| name.starts_with(w));
    match kind.trim() {
        "string" => return Some("\"a\""),
        "number" => return Some("0"),
        "boolean" => return Some("false"),
        k if k.ends_with("[]") => return Some("[]"),
        _ => {}
    }
    if parameter.starts_with('{') || ends(&["options", "opts", "config", "map", "hashes", "metadata", "props", "properties", "cache", "env", "info", "object"]) {
        Some("{}")
    } else if ends(&["list", "array", "names", "args", "packages", "pkgs", "files", "dirs", "lines"]) {
        Some("[]")
    } else if ends(&["file", "filename", "path"]) {
        Some("path")
    } else if ends(&["dir", "root", "directory", "folder", "cwd"]) {
        Some("\"/tmp\"")
    } else if starts(&["is", "has", "should", "allow", "include", "only", "skip", "use"]) {
        Some("false")
    } else if ends(&["name", "type", "version", "url", "purl", "language", "group", "scope", "prefix", "kind"]) {
        Some("\"a\"")
    } else {
        None
    }
}

static C_RETURNS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z_][\w \t*]*$").expect("the pattern is valid"));

fn c(project: &Path, target: &Target) -> Result<(String, Vec<(String, String)>), String> {
    let function = &target.function;
    let needs_more = || format!("{function} {BY_HAND}");
    let text = text_of(project, &target.file)?;
    let line = target.line.unwrap_or(1) as usize;
    let definition: String = text.lines().skip(line - 1).take(12).collect::<Vec<_>>().join(" ");
    let before = definition.split(function.as_str()).next().unwrap_or_default().trim().to_string();
    let known = |kind: &str| {
        kind.split(|c: char| c.is_whitespace() || c == '*').filter(|w| !w.is_empty()).all(|w| {
            matches!(w, "const" | "unsigned" | "signed" | "char" | "short" | "int" | "long" | "void" | "float" | "double" | "FILE" | "bool"
                | "size_t" | "ssize_t" | "uint8_t" | "uint16_t" | "uint32_t" | "uint64_t" | "int8_t" | "int16_t" | "int32_t" | "int64_t")
        })
    };
    let (mut arguments, mut plain, mut given) = (Vec::new(), C_RETURNS.is_match(&before) && known(&before), false);
    for part in target.parameters.split(',').map(str::trim).filter(|p| !p.is_empty() && *p != "void") {
        let name: String = part.chars().rev().take_while(|c| c.is_alphanumeric() || *c == '_').collect::<String>().chars().rev().collect();
        let kind = part[..part.len() - name.len()].trim();
        plain &= known(kind);
        let pointer = kind.contains('*');
        arguments.push(match kind {
            k if k.contains("FILE") && !given => { given = true; "stream".to_string() }
            k if pointer && !given && target.input == "path" => { given = true; format!("({k})path") }
            k if pointer && !given && target.input == "string" => { given = true; format!("({k})text") }
            k if pointer && !given && known(k) => { given = true; format!("({k})data") }
            _ if pointer => return Err(needs_more()),
            _ if given && is_length(&name) => "size".into(),
            k if known(k) => "0".into(),
            _ => return Err(needs_more()),
        });
    }
    if !given {
        return Err(needs_more());
    }
    let prototype = if plain {
        format!("{before} {function}({});\n", target.parameters)
    } else {
        // Its types are in a header, which has the name of the file as a rule.
        let header = format!("{}.h", target.file.rsplit_once('.').map_or(target.file.as_str(), |(stem, _)| stem));
        if !project.join(&header).is_file() {
            return Err(needs_more());
        }
        format!("#include \"{}\"\n", header.rsplit('/').next().unwrap_or(&header))
    };
    let used = |what: &str| arguments.iter().any(|a| a.ends_with(what));
    let (before_call, after_call) = if used("stream") {
        ("    FILE *stream = fmemopen((void *)data, size ? size : 1, \"rb\");\n    if (!stream) return 0;\n", "    fclose(stream);\n")
    } else if used("path") {
        ("    const char *path = \"/tmp/chennai-input\";\n    FILE *file = fopen(path, \"wb\");\n    if (!file) return 0;\n    fwrite(data, 1, size, file);\n    fclose(file);\n", "")
    } else if used("text") {
        ("    char *text = (char *)malloc(size + 1);\n    memcpy(text, data, size);\n    text[size] = 0;\n", "    free(text);\n")
    } else {
        ("", "")
    };
    let code = format!(
        "/* Gives an input to {function}. `chennai fuzz run` builds it in a container. You can change it. */\n\
         #define _GNU_SOURCE\n#include <stdbool.h>\n#include <stddef.h>\n#include <stdint.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n\n\
         {prototype}\nint LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {{\n{before_call}    {function}({});\n{after_call}    return 0;\n}}\n",
        arguments.join(", ")
    );
    Ok((String::new(), vec![("harness.c".into(), code), ("main.c".into(), C_MAIN.into())]))
}

// ---------------------------------------------------------------------------
// Builds
// ---------------------------------------------------------------------------

/// A `rust-toolchain.toml` can ask for a toolchain that would have to be fetched. The one of the image is used.
const OWN_TOOLCHAIN: &str = "if own=$(cd / && rustup default 2>/dev/null); then export RUSTUP_TOOLCHAIN=\"${own%% *}\"; fi\n";

/// A script that runs one test of the project, where the target is built otherwise.
pub fn test_script(spec: &Spec, command: &str) -> String {
    let directory = format!("/work/src/{}", spec.directory);
    let prepared = match spec.language {
        Language::Go => "if [ -f vendor/modules.txt ]; then mode=vendor; else mode=mod; fi\n\
                         export GOPROXY=file:///work/packages GOSUMDB=off GOFLAGS=\"-mod=$mode -modcacherw\" GOTOOLCHAIN=local\n\
                         export GOCACHE=/work/cache/go GOMODCACHE=/work/cache/mod GOPATH=/work/cache/path GOTMPDIR=/work/cache\n"
            .to_string(),
        Language::Rust => format!(
            "export CARGO_HOME=/work/cache/cargo CARGO_TARGET_DIR=/work/cache/target CARGO_NET_OFFLINE=true\n{OWN_TOOLCHAIN}{UNPACK_CRATES}\n"
        ),
        // The tests of Python import the code and its packages as the harness does.
        Language::Python => "export PYTHONPATH=\"$CHENNAI_PATH\"\n".into(),
        _ => String::new(),
    };
    format!("mkdir -p /work/cache\ncd '{directory}'\n{prepared}cd '{directory}'\n{command}\n")
}

/// A script for `/bin/sh -e` that builds a target below `/work`. `sources` are the files of the
/// project.
pub fn build_script(spec: &Spec, sources: &[String], has_main: impl Fn(&str) -> bool) -> String {
    let directory = format!("/work/src/{}", spec.directory);
    let mut out = String::from("mkdir -p /work/bin /work/cache /work/made/seeds /work/made/cases\n");
    let own = &spec.build.command;
    match spec.language {
        Language::Go => {
            let vendored = sources.contains(&format!("{}/vendor/modules.txt", spec.directory).trim_start_matches('/').to_string());
            let mode = if vendored { "vendor" } else { "mod" };
            out.push_str(&format!(
                "export GOPROXY=file:///work/packages GOSUMDB=off GOFLAGS='-mod={mode} -modcacherw' GOTOOLCHAIN=local\n\
                 export GOCACHE=/work/cache/go GOMODCACHE=/work/cache/mod GOPATH=/work/cache/path GOTMPDIR=/work/cache\n\
                 cd '{directory}'\n"
            ));
            if !spec.existing.is_empty() {
                let name = &spec.existing;
                out.push_str(&format!(
                    "go test -c -o /work/bin/target .\n\
                     go test -c -fuzz='^{name}$' -o /work/bin/native . || echo 'the fuzzer of go cannot build this test'\n\
                     mkdir -p testdata/fuzz\nrm -rf 'testdata/fuzz/{name}'\nln -s /tmp/inputs 'testdata/fuzz/{name}'\n"
                ));
            } else {
                out.push_str("mkdir -p chennaifuzz\ncp -R /work/target/harness chennaifuzz/\n");
                out.push_str("if [ -d /work/target/generator ]; then cp -R /work/target/generator chennaifuzz/; fi\n");
                out.push_str(if own.is_empty() { "go build -o /work/bin/target ./chennaifuzz/harness" } else { own });
                out.push('\n');
                if spec.generate.command.is_empty() {
                    out.push_str(
                        "if [ -d chennaifuzz/generator ]; then go run ./chennaifuzz/generator /work/made/seeds /work/made/cases; fi\n",
                    );
                }
            }
        }
        Language::Rust => {
            out.push_str("export CARGO_HOME=/work/cache/cargo CARGO_TARGET_DIR=/work/cache/target CARGO_NET_OFFLINE=true\n");
            out.push_str(OWN_TOOLCHAIN);
            out.push_str(UNPACK_CRATES);
            let checks = "-Cdebug-assertions -Coverflow-checks -Cdebuginfo=1";
            if spec.existing.is_empty() {
                out.push_str(&format!("export RUSTFLAGS='{checks}'\ncd /work/target/harness\n"));
                out.push_str("if [ ! -f Cargo.lock ] && [ -f /work/packages/Cargo.lock ]; then cp /work/packages/Cargo.lock .; fi\n");
                out.push_str(if own.is_empty() {
                    "cargo build --release --offline\ncp /work/cache/target/release/harness /work/bin/target"
                } else {
                    own
                });
                out.push('\n');
            } else {
                // What `cargo fuzz` passes, apart from the sanitizers, which need a nightly compiler.
                out.push_str(&format!(
                    "host=$(rustc -vV | sed -n 's/^host: //p')\n\
                     export RUSTFLAGS='--cfg fuzzing -Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 \
                     -Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table \
                     -Ccodegen-units=1 {checks}'\ncd '{directory}'\n\
                     cargo build --release --offline --target \"$host\" --bin '{name}'\n\
                     cp \"/work/cache/target/$host/release/{name}\" /work/bin/target\ncp /work/bin/target /work/bin/native\n",
                    name = spec.existing
                ));
            }
            if spec.generate.command.is_empty() {
                out.push_str(
                    "if [ -f /work/target/generator/main.rs ]; then\n  env -u RUSTFLAGS rustc -O -o /work/bin/generator \
                     /work/target/generator/main.rs\n  /work/bin/generator /work/made/seeds /work/made/cases\nfi\n",
                );
            }
        }
        Language::C => {
            if own.is_empty() {
                out.push_str(&c_build(spec, sources, has_main));
            } else {
                out.push_str(&format!("cd '{directory}'\n{own}\n"));
            }
            if spec.generate.command.is_empty() {
                out.push_str(
                    "if [ -f /work/target/generator/main.c ]; then\n  cc -O1 -o /work/bin/generator /work/target/generator/main.c -lm\n  \
                     /work/bin/generator /work/made/seeds /work/made/cases\nfi\n",
                );
            }
        }
        Language::Javascript => {
            out.push_str(&format!("cd '{directory}'\n"));
            if !own.is_empty() {
                out.push_str(&format!("{own}\n"));
            }
            // A harness that cannot be loaded is known now, and not at each input.
            out.push_str(&format!("node {NODE_AT} '{}'\n", javascript_harness(spec)));
            if spec.generate.command.is_empty() {
                out.push_str(
                    "if [ -f /work/target/generator/main.mjs ]; then\n  \
                     node /work/target/generator/main.mjs /work/made/seeds /work/made/cases\nfi\n",
                );
            }
        }
        Language::Python | Language::Php | Language::Ruby | Language::Java | Language::Kotlin | Language::Scala | Language::Dotnet => {
            out.push_str(&format!("cd '{directory}'\n"));
            if !own.is_empty() {
                out.push_str(&format!("{own}\n"));
            }
            if let Some(driver) = languages::driver(spec.language).filter(|_| languages::is_jvm(spec.language)) {
                out.push_str(&languages::jvm::build(spec.language, directory.trim_end_matches('/'), &languages::harness(spec, driver)));
            }
            if spec.language == Language::Dotnet {
                out.push_str(&languages::dotnet::build(directory.trim_end_matches('/'), &spec.file, spec.generate.command.is_empty()));
            }
            // A harness that cannot be loaded is known now, and not at each input.
            let load: Vec<String> = languages::command(spec, 1024).unwrap_or_default().iter().map(|a| format!("'{a}'")).collect();
            out.push_str(&format!("{}\n", load.join(" ")));
            if let Some(driver) = languages::driver(spec.language).filter(|d| spec.generate.command.is_empty() && !d.runs.is_empty()) {
                let generator = format!("/work/target/generator/{}", driver.generator);
                out.push_str(&format!("if [ -f {generator} ]; then\n  {} {generator} /work/made/seeds /work/made/cases\nfi\n", driver.runs));
            }
        }
        Language::Program => out.push_str(&format!("cd '{directory}'\n{own}\n")),
    }
    if !spec.generate.command.is_empty() {
        out.push_str(&format!("export SEEDS=/work/made/seeds CASES=/work/made/cases\n{}\n", spec.generate.command));
    }
    out
}

fn c_build(spec: &Spec, sources: &[String], has_main: impl Fn(&str) -> bool) -> String {
    let plain = |f: &&String| super::spec::is_inside(f) && !f.contains(char::is_whitespace);
    let of = |endings: &[&str]| {
        let wanted = |f: &&String| endings.iter().any(|e| f.ends_with(e));
        sources.iter().filter(plain).filter(wanted).cloned().collect::<Vec<_>>()
    };
    let folder = |f: &String| f.rsplit_once('/').map_or(String::new(), |(folder, _)| folder.to_string());
    let mut includes: Vec<String> = of(&[".h", ".hpp"]).iter().map(folder).collect();
    includes.extend(includes.clone().iter().filter_map(|i| i.rsplit_once('/').map(|(up, _)| up.to_string())));
    includes.push(folder(&spec.file));
    includes.push(String::new());
    includes.sort();
    includes.dedup();
    includes.truncate(200);
    let includes: String = includes.iter().map(|i| format!(" -I/work/src/{i}")).collect();
    // With a fuzz test of the project only that one is linked. Another `main` would be one too many.
    let fuzz_test = |f: &String| f.to_lowercase().contains("fuzz") && *f != spec.file;
    let mut code: Vec<String> = of(&[".c", ".cc", ".cpp", ".cxx"]);
    code.retain(|f| !has_main(f) && !fuzz_test(f) && !f.split('/').any(|p| matches!(p, "test" | "tests" | "examples")) || *f == spec.file);
    code.truncate(600);
    let listed: String = code.iter().map(|f| format!("/work/src/{f}\n")).collect();
    format!(
        "CC=cc CXX=c++ NATIVE=\n\
         if command -v clang > /dev/null; then\n  CC=clang CXX=clang++\n  printf '#include <stdint.h>\\n#include <stddef.h>\\nint \
         LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {{ return 0; }}\\n' > /tmp/try.c\n  \
         if clang -fsanitize=fuzzer /tmp/try.c -o /tmp/try 2> /dev/null; then NATIVE=-fsanitize=fuzzer-no-link; fi\nfi\n\
         FLAGS='-g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined'\n\
         INCLUDES='{includes}'\n\
         mkdir -p /work/objects\ncat > /work/sources <<'CHENNAI-END'\n{listed}CHENNAI-END\n\
         for f in /work/target/harness/*.c /work/target/harness/*.cc /work/target/harness/*.cpp; do if [ -f \"$f\" ]; then echo \"$f\"; fi; done >> /work/sources\n\
         n=0 LINK=$CC OBJECTS=\n\
         while read -r file; do\n  n=$((n+1)) object=/work/objects/$n.o compiler=$CC\n  \
         case $file in *.cc|*.cpp|*.cxx) compiler=$CXX LINK=$CXX;; esac\n  \
         if $compiler $FLAGS $NATIVE $INCLUDES -c \"$file\" -o \"$object\" 2> /tmp/errors; then\n    \
         case $file in /work/target/harness/main.c) MAIN=$object;; *) OBJECTS=\"$OBJECTS $object\";; esac\n  \
         else\n    echo \"$file was left out, because it cannot be compiled by itself:\"\n    head -5 /tmp/errors\n  fi\ndone < /work/sources\n\
         $LINK $FLAGS $NATIVE -o /work/bin/target $OBJECTS $MAIN -lm -lpthread\n\
         if [ -n \"$NATIVE\" ]; then $LINK $FLAGS -fsanitize=fuzzer -o /work/bin/native $OBJECTS -lm -lpthread; fi\n"
    )
}

/// The file that exports `fuzz`, in the container.
pub fn javascript_harness(spec: &Spec) -> String {
    if spec.existing.is_empty() { "/work/target/harness/harness.mjs".into() } else { format!("/work/src/{}", spec.file) }
}

/// Node with the memory that it can take before the container has none left.
pub fn node(memory_mb: u64) -> Vec<String> {
    vec!["node".into(), format!("--max-old-space-size={}", memory_mb * 5 / 8), NODE_AT.into()]
}

/// How the built target is run, as `arg` lines of a plan.
pub fn command(spec: &Spec, memory_mb: u64) -> Vec<String> {
    if !spec.run.is_empty() {
        return spec.run.command.clone();
    }
    if spec.language == Language::Go && !spec.existing.is_empty() {
        let test = format!("-test.run=^{}$", spec.existing);
        return vec!["/work/bin/target".into(), test, "-test.v".into(), "-test.timeout=0".into()];
    }
    if spec.language == Language::Javascript {
        return [node(memory_mb), vec![javascript_harness(spec), "{files}".into()]].concat();
    }
    if let Some(command) = languages::command(spec, memory_mb) {
        return [command, vec!["{files}".into()]].concat();
    }
    vec!["/work/bin/target".into(), "{files}".into()]
}

/// The beginnings of the files that are the toolchain's or the harness's, in a stack.
pub fn not_own(spec: &Spec) -> Vec<String> {
    let mut out: Vec<String> = ["/usr/", "/rustc/", "/work/target/", "/work/cache/go", "(/", "../", "/build/", "/root/", "/lib/", "library/", "node:", "/__w/", "/_/", NODE_AT]
        .map(String::from)
        .to_vec();
    out.extend(languages::driver(spec.language).map(|d| format!("/work/{}", d.file)));
    let directory = spec.directory.trim_matches('/');
    out.push(if directory.is_empty() { "/work/src/chennaifuzz/".into() } else { format!("/work/src/{directory}/chennaifuzz/") });
    out
}

/// What every program under test gets in its environment.
pub fn environment(spec: &Spec, work: &Path) -> Vec<(String, String)> {
    let paths = languages::paths(spec, work).join(":");
    [
        ("RUST_BACKTRACE", "1"),
        ("GOTRACEBACK", "all"),
        // A program that asks for too much gets nothing, as it can on a real system.
        ("ASAN_OPTIONS", "detect_leaks=0:handle_abort=1:quarantine_size_mb=16:allocator_may_return_null=1"),
        ("UBSAN_OPTIONS", "halt_on_error=1:print_stacktrace=1"),
        ("CHENNAI_PATH", paths.as_str()),
        // The same input does the same each time, and the source is not written to.
        ("PYTHONHASHSEED", "0"),
        ("PYTHONDONTWRITEBYTECODE", "1"),
    ]
    .map(|(name, value)| (name.into(), value.into()))
    .to_vec()
}
