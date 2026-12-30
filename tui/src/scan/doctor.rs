//! `chennai doctor`: what a scan of a project needs, and which of it is missing here.
//!
//! Nothing of the project runs. The analyzers are only asked for their version.

use super::files;
use super::parts::{self, Part};
use crate::agent::markdown::{clip, visible};
use crate::engine::Engine;
use crate::shared::programs;
use crate::shared::sandbox;
use crate::{blint, bom, dosai, golem, kosi, rusi};
use regex::Regex;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use crate::shared::run::{Launch, Tool as Program};
use std::sync::LazyLock;

/// The name of an analyzer, what finds it, how it is asked for its version, and what it is for.
type Known = (&'static str, fn() -> Result<PathBuf, String>, &'static str);

const TOOLS: &[Known] = &[
    ("atom", bom::atom_gen::find_atom, "C, Java, JavaScript, PHP, Python, Ruby and Scala"),
    ("golem", golem::runner::find_golem, "Go"),
    ("rusi", rusi::runner::find_rusi, "Rust"),
    ("kosi", kosi::runner::find_kosi, "Kotlin"),
    ("dosai", dosai::runner::find_dosai, "C# and Visual Basic"),
    ("blint", blint::runner::find_blint, "binaries and app packages, not needed for source code"),
    ("cdxgen", bom::generator::find_cdxgen, "the BOM that `chennai analyze` makes, not needed for a scan"),
    ("dep-scan", crate::depscan::find, "vulnerabilities, memory safety and post-quantum cryptography, not needed for a scan"),
];

/// A program that an analyzer starts for one language, why, and where it comes from.
struct Runtime {
    language: &'static str,
    program: &'static str,
    why: &'static str,
    fix: &'static str,
}

const PARSETOOLS: &str = "npm install -g @appthreat/atom-parsetools@^2.0.12";
const RUNTIMES: &[Runtime] = &[
    Runtime { language: "go", program: "go", why: "golem asks it for the packages", fix: "Install Go from https://go.dev/dl/" },
    Runtime { language: "rust", program: "cargo", why: "rusi asks it for the crates", fix: "Install Rust from https://rustup.rs/" },
    Runtime { language: "js", program: "node", why: "the parser runs on it", fix: "Install Node.js from https://nodejs.org/" },
    Runtime { language: "js", program: "astgen", why: "atom reads the code with it", fix: PARSETOOLS },
    Runtime { language: "php", program: "php", why: "the parser runs on it", fix: "Install PHP 8 or later" },
    Runtime { language: "php", program: "phpastgen", why: "atom reads the code with it", fix: PARSETOOLS },
    Runtime { language: "rb", program: "ruby", why: "the parser runs on it", fix: "Install Ruby from https://www.ruby-lang.org/" },
    Runtime { language: "rb", program: "rbastgen", why: "atom reads the code with it", fix: PARSETOOLS },
];

/// The build files without which an analyzer finds nothing, by language.
const MANIFESTS: &[(&str, &str, &str)] = &[
    ("go", "go.mod", "golem only reads the packages of a module. `go mod init NAME` makes the file"),
    ("rust", "Cargo.toml", "rusi only reads the files of a crate. `cargo init` makes the file"),
];

#[derive(Clone, PartialEq, Debug)]
enum State {
    Ready { version: Option<String> },
    /// It is there and does not start.
    Broken(String),
    Missing,
}

struct Tool {
    name: &'static str,
    used_for: &'static str,
    path: Option<PathBuf>,
    state: State,
    fix: String,
}

struct Language {
    name: String,
    analyzer: &'static str,
    files: usize,
    problems: Vec<Problem>,
}

#[derive(PartialEq, Debug)]
struct Problem {
    what: String,
    fix: String,
}

pub struct Report {
    path: PathBuf,
    languages: Vec<Language>,
    tools: Vec<Tool>,
    sandbox: sandbox::Summary,
    /// Where atom keeps what it parsed, outside of the project.
    atom_cache: Option<PathBuf>,
}

pub fn examine(path: &Path, engine: Option<&str>) -> Result<Report, String> {
    let source = path.canonicalize().map_err(|e| format!("{}: {e}", path.display()))?;
    if !source.is_dir() {
        return Err(format!("{} is not a directory", source.display()));
    }
    let reports_dir = crate::shared::places::reports(&source);
    sandbox::about(&source);
    let tools: Vec<Tool> = std::thread::scope(|scope| {
        let engine = scope.spawn(crate::shared::run::scoped(|| engine_state(engine)));
        let others: Vec<_> = TOOLS.iter().map(|known| scope.spawn(crate::shared::run::scoped(move || tool(known)))).collect();
        std::iter::once(engine).chain(others).filter_map(|t| t.join().ok()).collect()
    });
    let counts = files::counts(&source, &reports_dir);
    let mut languages: Vec<Language> = Vec::new();
    for part in parts::parts(&source, &reports_dir).0 {
        // Rust has a part for each workspace.
        if languages.iter().any(|l| l.name == part.name) {
            continue;
        }
        // In a project with too many files it is not known.
        let manifest = |name: &str| files::named(&source, &reports_dir, name).is_none_or(|f| !f.is_empty());
        languages.push(Language {
            name: part.name.to_string(),
            analyzer: analyzer(&part),
            files: counts.get(part.name).copied().unwrap_or(0),
            problems: problems(&part, &tools, &|program| programs::on_path(program).is_some(), &manifest),
        });
    }
    let atom_cache = crate::shared::places::atom_home(&source);
    Ok(Report { path: source, languages, tools, sandbox: sandbox::summary(), atom_cache })
}

fn analyzer(part: &Part) -> &'static str {
    part.analyzer.map_or("atom", |a| a.name)
}

const SANDBOX_FIX: &str = "Give this machine what the full sandbox needs (see Sandbox below), or use `--sandbox auto`";

/// What keeps a language from being analyzed.
fn problems(part: &Part, tools: &[Tool], installed: &dyn Fn(&str) -> bool, manifest: &dyn Fn(&str) -> bool) -> Vec<Problem> {
    let analyzer = analyzer(part);
    // An atom is read with the engine.
    let programs: &[&str] = if analyzer == "atom" { &["atom", "engine"] } else { &[analyzer] };
    let mut found = Vec::new();
    for tool in tools.iter().filter(|t| programs.contains(&t.name)) {
        match &tool.state {
            State::Ready { .. } => {}
            State::Missing => found.push(Problem { what: format!("{} is not installed", tool.name), fix: tool.fix.clone() }),
            State::Broken(why) => {
                // Installing a program again does not help when the sandbox kept it from starting.
                let fix = if why.starts_with("--sandbox require") { SANDBOX_FIX.into() } else { tool.fix.clone() };
                found.push(Problem { what: format!("{} does not start: {why}", tool.name), fix });
            }
        }
    }
    let language = if part.language == "ts" { "js" } else { part.language };
    for runtime in RUNTIMES.iter().filter(|r| r.language == language && !installed(r.program)) {
        let what = format!("{} is not on PATH, and {}", runtime.program, runtime.why);
        found.push(Problem { what, fix: runtime.fix.into() });
    }
    for (_, name, why) in MANIFESTS.iter().filter(|(l, name, _)| *l == language && !manifest(name)) {
        found.push(Problem { what: format!("the project has no {name}"), fix: (*why).into() });
    }
    found
}

fn engine_state(given: Option<&str>) -> Tool {
    let path = Engine::resolve_command(given);
    let state = match &path {
        None => State::Missing,
        Some(command) => match Engine::spawn(command, None, &[]) {
            Ok(_) => State::Ready { version: None },
            Err(e) => State::Broken(short(&e.to_string())),
        },
    };
    let fix = "Install chennai with its engine: npm install -g @appthreat/chennai, or set CHENNAI_ENGINE".into();
    Tool { name: "engine", used_for: "the languages of atom", path, state, fix }
}

fn tool((name, find, used_for): &Known) -> Tool {
    let (path, fix) = match find() {
        Ok(path) => (Some(path), "Install it again, or see what it prints when you start it".to_string()),
        // Every message says how to install the tool after the first sentence.
        Err(e) => (None, e.split_once(". ").map_or(e.clone(), |(_, how)| how.to_string())),
    };
    let state = match &path {
        None => State::Missing,
        // blint has no option for its version.
        Some(_) if *name == "blint" => State::Ready { version: None },
        Some(path) => version(name, path),
    };
    Tool { name, used_for, path, state, fix }
}

/// Start the tool and read its version, away from the project.
fn version(name: &str, path: &Path) -> State {
    let tool = match name {
        "atom" => Program::Atom,
        "cdxgen" => Program::Cdxgen,
        "golem" => Program::Golem,
        "rusi" => Program::Rusi,
        "dosai" => Program::Dosai,
        "blint" => Program::Blint,
        "dep-scan" => Program::Depscan,
        _ => Program::Kosi,
    };
    let mut command = if name == "kosi" { kosi::runner::command(path) } else { Launch::new(tool, path) };
    let asked = if name == "dep-scan" { "version" } else { "--version" };
    let output = command.unchecked().arg(asked).current_dir(std::env::temp_dir()).stdin(std::process::Stdio::null()).output();
    match output {
        Err(e) => State::Broken(short(&e.to_string())),
        Ok(o) if o.status.success() => State::Ready { version: number(&String::from_utf8_lossy(&o.stdout)) },
        Ok(o) => {
            let said = String::from_utf8_lossy(&o.stderr).into_owned();
            let line = said.lines().find(|l| l.to_lowercase().contains("error")).or(said.lines().find(|l| !l.trim().is_empty()));
            State::Broken(short(line.unwrap_or(&o.status.to_string())))
        }
    }
}

fn sandbox_text(summary: &sandbox::Summary) -> String {
    let version = match (&summary.version, summary.contract) {
        (Some(version), Some(contract)) => format!("safer-exec-rt {} (contract {contract})", visible(version)),
        _ => "safer-exec-rt not usable".to_string(),
    };
    let mut out = format!("\nSandbox\n  mode {}, {version}, level {}\n", summary.mode.name(), summary.level);
    if let Some(engine) = &summary.engine {
        out.push_str(&format!("  engine {}\n", visible(&engine.display().to_string())));
    }
    for note in &summary.notes {
        out.push_str(&format!("  - {}\n", visible(note)));
    }
    let mut reasons: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (tool, why) in &summary.without {
        reasons.entry(why).or_default().push(tool);
    }
    for (why, tools) in reasons {
        out.push_str(&format!("  without a sandbox: {} ({})\n", tools.join(", "), visible(why)));
    }
    out
}

fn short(message: &str) -> String {
    visible(&clip(message.trim(), 200))
}

fn number(said: &str) -> Option<String> {
    static NUMBER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b\d+\.\d+\.\d+(-[\w.]+)?").unwrap());
    if let Ok(Value::Object(about)) = serde_json::from_str(said) {
        return about.get("version")?.as_str().map(short);
    }
    NUMBER.find(said).map(|m| m.as_str().to_string())
}

impl Report {
    /// Whether a scan can look at all languages of the project.
    pub fn is_ready(&self) -> bool {
        !self.languages.is_empty() && self.languages.iter().all(|l| l.problems.is_empty())
    }

    pub fn text(&self) -> String {
        let mut out = format!("{}\n\n", visible(&self.path.display().to_string()));
        if self.languages.is_empty() {
            out.push_str("There is no source file here that an analyzer reads.\n");
        }
        for language in &self.languages {
            let state = if language.problems.is_empty() { "ready" } else { "cannot be analyzed" };
            let count = match language.files {
                0 => String::new(),
                n => format!(", {n} file(s)"),
            };
            out.push_str(&format!("{}{count}: {state}, with {}\n", language.name, language.analyzer));
            for problem in &language.problems {
                out.push_str(&format!("  - {}.\n    {}.\n", problem.what.trim_end_matches('.'), problem.fix.trim_end_matches('.')));
            }
        }
        out.push_str("\nTools\n");
        for tool in &self.tools {
            let place = tool.path.as_ref().map(|p| visible(&p.display().to_string())).unwrap_or_default();
            let state = match &tool.state {
                State::Ready { version } => format!("{:<10} {place}", version.as_deref().unwrap_or("found")),
                State::Broken(why) => format!("{:<10} {place}: {why}", "broken"),
                State::Missing => format!("{:<10} for {}", "missing", tool.used_for),
            };
            out.push_str(&format!("  {:<7} {state}\n", tool.name));
        }
        out.push_str(&sandbox_text(&self.sandbox));
        if let Some(cache) = &self.atom_cache {
            out.push_str(&format!("\nThe caches of atom for this project are in {}.\n", visible(&cache.display().to_string())));
        }
        out
    }

    pub fn json(&self) -> Value {
        let languages: Vec<Value> = self.languages.iter().map(|l| {
            let problems: Vec<Value> = l.problems.iter().map(|p| json!({"what": p.what, "fix": p.fix})).collect();
            json!({"name": l.name, "analyzer": l.analyzer, "files": l.files, "ready": problems.is_empty(), "problems": problems})
        }).collect();
        let tools: BTreeMap<&str, Value> = self.tools.iter().map(|t| {
            let (state, version, reason) = match &t.state {
                State::Ready { version } => ("ready", version.as_deref(), None),
                State::Broken(why) => ("broken", None, Some(why)),
                State::Missing => ("missing", None, None),
            };
            (t.name, json!({"state": state, "version": version, "reason": reason, "path": t.path, "used_for": t.used_for}))
        }).collect();
        let without: BTreeMap<&str, &str> = self.sandbox.without.iter().map(|(t, why)| (*t, why.as_str())).collect();
        let sandbox = json!({
            "mode": self.sandbox.mode.name(), "safer_exec": self.sandbox.version, "level": self.sandbox.level,
            "engine": self.sandbox.engine, "contract": self.sandbox.contract,
            "notes": self.sandbox.notes, "without": without,
        });
        json!({"schema": "chennai.doctor.v1", "path": self.path, "ready": self.is_ready(), "languages": languages,
               "tools": tools, "sandbox": sandbox, "atom_cache": self.atom_cache})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::Analyzer;

    fn part(language: &'static str) -> Part {
        let analyzer = Analyzer::for_language(language);
        Part { name: "x", language, analyzer, directory: String::new(), reports_dir: PathBuf::new() }
    }

    fn tools(state: State) -> Vec<Tool> {
        ["engine", "atom", "golem"]
            .map(|name| Tool { name, used_for: "", path: None, state: state.clone(), fix: "how".into() })
            .into()
    }

    #[test]
    fn a_language_needs_its_tools_its_runtime_and_its_build_file() {
        let ready = tools(State::Ready { version: None });
        let what = |language, tools: &[Tool], installed: bool, manifest: bool| -> Vec<String> {
            problems(&part(language), tools, &|_| installed, &|_| manifest).into_iter().map(|p| p.what).collect()
        };
        assert!(what("go", &ready, true, true).is_empty());
        assert!(what("py", &ready, false, false).is_empty());
        let missing = what("go", &tools(State::Missing), false, false);
        assert_eq!(missing[0], "golem is not installed");
        assert!(missing[1].starts_with("go is not on PATH") && missing[2] == "the project has no go.mod", "{missing:?}");
        // TypeScript is read like JavaScript, and an atom needs the engine.
        let broken = what("ts", &tools(State::Broken("why".into())), false, true);
        assert_eq!(broken.len(), 4, "{broken:?}");
        assert_eq!(broken[0], "engine does not start: why");
    }

    #[test]
    fn a_tool_that_the_sandbox_kept_from_starting_is_not_to_be_installed_again() {
        let refused = State::Broken("--sandbox require: atom was not started, because why".into());
        let found = problems(&part("java"), &tools(refused), &|_| true, &|_| true);
        assert!(!found.is_empty() && found.iter().all(|p| p.fix == SANDBOX_FIX));
    }

    #[test]
    fn versions_are_read_from_what_the_tools_print() {
        let cases = [
            ("atom 4.0.15\nchen 4.0.21\n", Some("4.0.15")),
            ("5.2.0+8377c7c75a39\n", Some("5.2.0")),
            (r#"{"compiler":{"version":"2.4.20"},"version":"4.7.1"}"#, Some("4.7.1")),
            ("golem dev\n", None),
        ];
        for (said, expected) in cases {
            assert_eq!(number(said).as_deref(), expected, "{said}");
        }
    }

    #[test]
    fn a_folder_without_code_is_not_ready() {
        let sandbox = sandbox::Summary {
            mode: sandbox::Mode::Auto,
            version: None,
            engine: None,
            contract: None,
            level: "none",
            notes: vec!["safer-exec-rt was not found".into()],
            without: vec![("atom", "why".into()), ("git", "why".into())],
        };
        let report = Report { path: "/p".into(), languages: vec![], tools: vec![], sandbox, atom_cache: None };
        assert!(report.text().contains("mode auto, safer-exec-rt not usable, level none"));
        assert!(report.text().contains("without a sandbox: atom, git (why)"));
        assert_eq!(report.json()["sandbox"]["without"]["atom"], "why");
        assert!(!report.is_ready() && report.text().contains("no source file"));
        assert_eq!(report.json()["ready"], false);
    }
}
