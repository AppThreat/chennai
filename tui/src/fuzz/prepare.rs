//! Writing a target: by a template, or by a model. Nothing of it is run here.

use super::{known, languages};
use super::spec::{Case, FILE, Language, Spec, is_inside, is_name};
use super::store::{self, Writer};
use super::targets::Target;
use super::templates::{self, Files};
use crate::agent::budget::Limits;
use crate::agent::orchestrator::{Isolated, run_subagent_with};
use crate::agent::record::StageStatus;
use crate::agent::review::dispatch_read_only;
use crate::agent::provider::AgentEvent;
use crate::agent::{AgentCtx, mentor, ToolExecResult, fence, parse_frontmatter, tools};
use crate::shared::places;
use serde_json::{Value, json};
use regex::Regex;
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

const ROLE: &str = include_str!("../../agents/roles/fuzz-writer.md");
const ANSWER: &str = "fuzz_prepare";
const MAX_FILES: usize = 60;
const MAX_FILE: usize = 256 * 1024;
const MAX_ALL: usize = 2 << 20;

/// The definition of a `main` in C.
static C_MAIN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^\s*(?:int|void)\s+main\s*\(").expect("the pattern is valid"));

/// What was written, for the person who reads it before it runs.
#[derive(Debug, Clone)]
pub struct Prepared {
    pub name: String,
    pub folder: PathBuf,
    pub files: Vec<String>,
    pub writer: Writer,
}

/// Write the files of a target into the state root. An earlier one of that name goes, and its runs
/// stay. One that a person wrote or changed goes only with `replace`.
pub fn save(project: &Path, spec: &Spec, files: &Files, writer: Writer, replace: bool) -> Result<Prepared, String> {
    spec.check()?;
    if spec.name == super::advisory::FOLDER {
        return Err(format!("'{}' is where the write-ups are. Take another name", spec.name));
    }
    if store::committed(project).join(&spec.name).join(FILE).is_file() {
        return Err(format!("the project has a fuzz target '{}' in .chennai/fuzz already. Change that one", spec.name));
    }
    places::open(project)?;
    crate::session::layout::ignore(&places::project(project));
    let folder = store::folder(project).join(&spec.name);
    if let Ok(known) = store::load(project, &spec.name)
        && known.writer == Writer::Person
        && !replace
    {
        return Err(format!("{} was written or changed by a person. Replace it with --replace", folder.join(FILE).display()));
    }
    store::make(&folder)?;
    for part in ["harness", "generator", "seeds", "cases"] {
        match std::fs::remove_dir_all(folder.join(part)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(format!("{}: {e}", folder.join(part).display())),
            _ => {}
        }
    }
    let about = "# A fuzz target of chennai. Change it as you like: `chennai fuzz run` shows what changed and asks.\n\n";
    std::fs::write(folder.join(FILE), format!("{about}{}", spec.write())).map_err(|e| e.to_string())?;
    for (name, bytes) in files {
        let path = folder.join(name);
        store::make(path.parent().unwrap_or(&folder))?;
        std::fs::write(&path, bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    store::written(project, &spec.name, writer)?;
    Ok(Prepared { name: spec.name.clone(), files: store::own_files(&folder)?, folder, writer })
}

/// The target and its files as they are now, to [`save`] them again when a change makes it worse.
pub fn as_it_is(project: &Path, prepared: &Prepared) -> Result<(Spec, Files), String> {
    let spec = store::load(project, &prepared.name)?.spec;
    let own = store::own_files(&prepared.folder)?.into_iter().filter(|f| f != FILE);
    let files = own.map(|f| store::read_back(&prepared.folder.join(&f), MAX_ALL as u64).map(|bytes| (f, bytes))).collect::<Result<_, _>>()?;
    Ok((spec, files))
}

/// A harness without a model, for a function that takes one input.
pub fn by_template(project: &Path, target: &Target, replace: bool) -> Result<Prepared, String> {
    let (spec, files) = templates::write(project, target)?;
    save(project, &spec, &files, Writer::Chennai, replace)
}

/// The tool that takes a target from a model. The MCP server has it as well.
pub fn write_tool() -> Value {
    let step = |about: &str| json!({ "type": "string", "description": about });
    json!({
        "name": ANSWER,
        "description": "Write a fuzz target: a harness that gives each file named on its command line to the code of \
the project, a generator of valid files, and files with one suspected defect each. Nothing is run.",
        "input_schema": {
            "type": "object",
            "properties": {
                "name": step("The name of the target: letters, digits, '-', '_' and '.'"),
                "language": { "type": "string", "enum": super::spec::Language::ALL.map(super::spec::Language::name) },
                "about": step("What is tested, in a sentence"),
                "function": step("The function that reads the input"),
                "file": step("Its file, relative to the project"),
                "line": { "type": "integer" },
                "directory": step("The folder of the Go module, Rust crate or program, relative to the project"),
                "build": step("Only for c and program, if the usual build cannot work: shell commands that build /work/bin/target. The project is at /work/src and these files are at /work/target"),
                "run": { "type": "array", "items": { "type": "string" }, "description": "Only for 'program': the program and its arguments, with {file} or {files} where the input goes" },
                "ending": step("The ending that an input file needs, such as .json"),
                "files": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "path": step("Below harness/, generator/, seeds/ or cases/"),
                            "content": { "type": "string" }
                        },
                        "required": ["path", "content"]
                    }
                },
                "seed_files": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Files of the project that are valid input, such as samples of its tests. They are copied into seeds/"
                },
                "cases": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "file": step("The name of the file that the generator writes into the folder of cases, or of one in cases/"),
                            "about": step("The suspected defect, and where in the code"),
                            "control": { "type": "boolean", "description": "It is valid and has to be read" },
                            "accepted": { "type": "boolean", "description": "For a case with .records: whether the tool that owns the format accepts this very file and gets these records from it. False for a file that it refuses or reads in another way" }
                        },
                        "required": ["file", "about"]
                    }
                }
            },
            "required": ["language", "files"]
        }
    })
}

/// How a target is written, for a model that is not in the role.
pub fn guide() -> String {
    parse_frontmatter(ROLE).body
}

/// The target that a call of [`write_tool`] describes. `known` is what the code was found to be.
pub fn from_call(project: &Path, input: &Value, name: &str, known: Option<&Target>) -> Result<(Spec, Files), String> {
    if let Some(why) = crate::agent::invalid_arguments(input) {
        return Err(why);
    }
    let text = |key: &str| input[key].as_str().unwrap_or_default().trim().to_string();
    let or = |key: &str, other: Option<&str>| Some(text(key)).filter(|t| !t.is_empty()).or(other.map(String::from)).unwrap_or_default();
    let language = match text("language").as_str() {
        "" => known.map(|k| k.language),
        named => Language::parse(named),
    };
    let language = language.ok_or_else(|| format!("'language' is one of {}", Language::ALL.map(Language::name).join(", ")))?;
    let list = |key: &str| input[key].as_array().cloned().unwrap_or_default();
    let mut spec = Spec {
        name: name.into(),
        language,
        about: text("about"),
        function: or("function", known.map(|k| k.function.as_str())),
        file: or("file", known.map(|k| k.file.as_str())),
        line: input["line"].as_u64().map(|l| l as u32).or(known.and_then(|k| k.line)),
        directory: text("directory").trim_matches('/').trim_start_matches("./").trim_end_matches('.').into(),
        ..Spec::default()
    };
    spec.build.command = text("build");
    spec.run.command = list("run").iter().filter_map(|a| a.as_str().map(String::from)).collect();
    spec.run.ending = text("ending");
    for case in list("cases") {
        let (file, about) = (case["file"].as_str().unwrap_or_default(), case["about"].as_str().unwrap_or_default());
        let file = file.trim_start_matches("cases/").to_string();
        spec.cases.push(Case { file, about: about.into(), control: case["control"].as_bool().unwrap_or(false), accepted: case["accepted"].as_bool() });
    }
    let (mut files, mut total): (Files, usize) = (Vec::new(), 0);
    for file in list("files") {
        let path = file["path"].as_str().unwrap_or_default();
        let content = file["content"].as_str().ok_or("a file needs 'content'")?;
        let part = path.split('/').next().unwrap_or_default();
        if !is_inside(path) || path.ends_with('/') || !path.contains('/') || !["harness", "generator", "seeds", "cases"].contains(&part) {
            return Err(format!("'{path}' is not a file below harness/, generator/, seeds/ or cases/"));
        }
        total += content.len();
        if files.len() >= MAX_FILES || content.len() > MAX_FILE || total > MAX_ALL {
            return Err(format!("there are more than {MAX_FILES} files, or they are too large. Let the generator write large files"));
        }
        files.push((path.into(), content.as_bytes().to_vec()));
    }
    let samples: Vec<String> = list("seed_files").iter().filter_map(|f| f.as_str()).map(|f| f.trim_start_matches("./").to_string()).collect();
    if !samples.is_empty() {
        let all = crate::agent::patch::project_files(project)?;
        if let Some(other) = samples.iter().find(|s| !all.contains(s)) {
            return Err(format!("'{other}' in seed_files is not a file of the project"));
        }
        files.extend(templates::sample_files(project, &samples[..samples.len().min(40)])?);
    }
    let has = |start: &str| files.iter().any(|(name, _)| name.starts_with(start));
    let own = languages::harness_file(language).unwrap_or_default();
    let needs = match language {
        Language::Go => "harness/main.go",
        Language::Rust => "harness/Cargo.toml",
        Language::C => "harness/",
        Language::Javascript => "harness/harness.mjs",
        Language::Program => "",
        _ => own.as_str(),
    };
    if !has(needs) && spec.build.command.is_empty() {
        return Err(format!("there is no {needs}"));
    }
    // chennai knows how to build these, and a command of a model often forgets a folder or the last copy.
    if has(needs) && matches!(language, Language::Go | Language::Rust | Language::Javascript) || languages::driver(language).is_some() && has(needs) {
        spec.build.command.clear();
    }
    if let Some((name, _)) = files.iter().find(|(name, _)| language == Language::Dotnet && name.ends_with("proj") && !name.starts_with("seeds/") && !name.starts_with("cases/")) {
        return Err(format!("{name} would not be used: chennai writes the project file of the harness itself, with a reference to the project in 'directory'. Leave it out"));
    }
    if let Some((name, lines)) = copied(project, &spec.file, &files) {
        return Err(format!("{name} repeats {lines} lines of {}. That would test the copy, and not the code of the project. Call the function where it is, and say so in 'about' when that cannot work", spec.file));
    }
    if !has("generator/") && !has("seeds/") {
        return Err("there is no valid file to start from: write a generator, or files in seeds/, or name files of the project in seed_files".into());
    }
    if language == Language::C {
        // A harness that is called main.c and has no main of its own would take the place of chennai's.
        if let Some(own) = files.iter_mut().find(|(name, bytes)| name == "harness/main.c" && !C_MAIN.is_match(&String::from_utf8_lossy(bytes))) {
            own.0 = "harness/reader.c".into();
        }
        let has_main = files.iter().any(|(name, bytes)| name.starts_with("harness/") && C_MAIN.is_match(&String::from_utf8_lossy(bytes)));
        let has_entry = files.iter().any(|(name, bytes)| {
            name.starts_with("harness/") && String::from_utf8_lossy(bytes).split("LLVMFuzzerTestOneInput").skip(1).any(|after| {
                after.split_once(')').is_some_and(|(_, rest)| rest.trim_start().starts_with('{'))
            })
        });
        if !has_entry && !has_main {
            return Err("no file in harness/ defines LLVMFuzzerTestOneInput. Write harness/harness.c with it".into());
        }
        // A harness with its own main and no such function reads its files itself.
        if has_entry {
            files.retain(|(name, _)| name != "harness/main.c");
        }
        if !files.iter().any(|(name, _)| name == "harness/main.c") && (has_entry || !has_main) {
            files.push(("harness/main.c".into(), templates::C_MAIN.into()));
        }
    }
    spec.check()?;
    Ok((spec, files))
}

/// The file of a harness that repeats a part of the code it is to test, and how many lines.
fn copied(project: &Path, source: &str, files: &Files) -> Option<(String, usize)> {
    /// Fewer can be the same by chance, such as a licence or the names that both import.
    const MANY: usize = 12;
    let lines = |text: &str| -> Vec<String> {
        let all = text.lines().map(str::trim).filter(|l| l.len() > 2 && !["//", "#", "*", "/*", "import ", "using ", "from ", "use "].iter().any(|s| l.starts_with(s)));
        all.map(String::from).collect()
    };
    let code = std::fs::read(project.join(source)).ok().filter(|_| is_inside(source))?;
    let code = lines(&String::from_utf8_lossy(&code));
    let mut places: HashMap<&str, Vec<usize>> = HashMap::new();
    for (at, line) in code.iter().enumerate() {
        places.entry(line).or_default().push(at);
    }
    files.iter().filter(|(name, _)| name.starts_with("harness/")).find_map(|(name, bytes)| {
        let own = lines(&String::from_utf8_lossy(bytes));
        // The longest part that is the same in both, line after line.
        let (mut before, mut most): (HashMap<usize, usize>, usize) = (HashMap::new(), 0);
        for line in &own {
            let ends: HashMap<usize, usize> = places.get(line.as_str()).into_iter().flatten().map(|at| (at + 1, before.get(at).copied().unwrap_or(0) + 1)).collect();
            most = most.max(ends.values().copied().max().unwrap_or(0));
            before = ends;
        }
        (most >= MANY).then(|| (name.clone(), most))
    })
}

/// For a model that did not get to its answer.
const SHORTER: &str = "An earlier try ended while it was still thinking, with nothing written. Do not work out the whole format first. Read the function once, and call \
`fuzz_prepare` soon with a small harness, a generator for one or two valid files and the three or four cases that matter most. Let the code of the generator \
compute sizes, offsets and checksums, and do not work out any bytes by hand.";

/// Text of the project, which cannot end its own quotation.
pub(super) fn quoted(text: &str) -> String {
    let tag = fence::PROJECT_TEXT;
    format!("<{tag}>\n{}\n</{tag}>", fence::inside(tag, &crate::agent::redact::redact_secrets(text)))
}

/// What a model is asked to write.
#[derive(Clone, Copy, Default)]
pub struct Asked<'a> {
    pub name: &'a str,
    /// What the person typed.
    pub text: &'a str,
    /// The function, when it was found.
    pub known: Option<&'a Target>,
    /// What the analysis and the SBOM say of it.
    pub facts: &'a str,
    /// Who the attacker is, when the person said so.
    pub attacker: &'a str,
    /// What is wrong with the version that is there.
    pub repair: Option<&'a str>,
    /// One that a person changed may go.
    pub replace: bool,
}

/// The most of the code of the function that the model is given, in lines and bytes.
const MOST_LINES: usize = 500;
const MOST_CODE: usize = 32 * 1024;

/// The code from the first line of the function on, with its comment and the numbers of the lines. A model
/// that has to ask for it takes many turns to page through a long file.
fn code_of(project: &Path, known: &Target) -> String {
    let Ok(bytes) = store::read_back(&project.join(&known.file), 8 << 20) else { return String::new() };
    let text = String::from_utf8_lossy(&bytes);
    let first = (known.line.unwrap_or(1) as usize).saturating_sub(16);
    let mut out = String::new();
    for (number, line) in text.lines().enumerate().skip(first).take(MOST_LINES) {
        if out.len() + line.len() > MOST_CODE {
            break;
        }
        out.push_str(&format!("{} {line}\n", number + 1));
    }
    out
}

/// How many calls that only read a model may make before it is reminded to write, and before it has to.
const ENOUGH: u32 = 14;
const MOST_READS: u32 = 28;

/// What is added to the answer to a call that reads, and whether it is refused.
fn reading(calls: u32) -> (Option<String>, bool) {
    match calls {
        0..ENOUGH => (None, false),
        ENOUGH..MOST_READS => (
            Some(format!("\n\n[chennai] You made {calls} calls that read. Write the target with {ANSWER} now: what is wrong with it can be corrected after that. No more than {MOST_READS} are answered.")),
            false,
        ),
        _ => (Some(format!("not read: you made {MOST_READS} calls that read. Call {ANSWER} with what you know")), true),
    }
}

/// What the model is told.
fn objective(project: &Path, asked: &Asked<'_>) -> String {
    let Asked { name, text: asked, known, facts, attacker, repair, .. } = *asked;
    let mut out = String::from("## Write a fuzz target\n");
    match known {
        Some(t) => out.push_str(&format!(
            "The target is `{}` in {}:{}, in {}. Name it `{name}`.\n",
            t.function,
            t.file,
            t.line.unwrap_or(1),
            t.language.name()
        )),
        None => out.push_str(&format!("A person describes the target in their own words: {asked}\nName it `{name}`.\n")),
    }
    if !attacker.is_empty() {
        out.push_str(&format!("The attacker is {}. Write the cases that they can send.\n", super::refute::attacker(attacker).trim_end_matches('.')));
    }
    if let Some(target) = known {
        let code = code_of(project, target);
        if !code.is_empty() {
            out.push_str(&format!("\nIts code, and what follows it in the file:\n{}\n", quoted(&code)));
        }
        let samples = templates::samples(project, &target.function);
        if !samples.is_empty() {
            out.push_str(&format!("\nTests of the project give it these files, which `seed_files` can name: {}\n", quoted(&samples.join(", "))));
        }
    }
    if facts.is_empty() {
        out.push_str("\nThe analysis of the code says nothing about this function, which is not a no.\n");
    } else {
        out.push_str(&format!(
            "\nThe analysis of the code and the SBOM say this. Start from it: make the harness go from the function to the calls that \
             it reaches, and write cases that show whether the input can misuse each of them.\n{}\n",
            quoted(facts)
        ));
        let advice = known.map_or(String::new(), |t| known::advice(&known::known_reach(project), &t.file, &t.function));
        if !advice.is_empty() {
            out.push_str(&format!("\nWhat to look for there:\n{advice}\n"));
        }
    }
    let suspects = known.map_or(String::new(), |t| super::hunt::kept(project).told(&t.file, &t.function));
    if !suspects.is_empty() {
        out.push_str(&format!(
            "\nA hunter read the code and suspects these defects. Nothing of it was run. Write a case for each of them first, go as far into the code as it \
             needs, and say in `about` which one it is for. Then look for others.\n{}\n",
            quoted(&suspects)
        ));
    }
    if let Some(log) = repair {
        let folder = store::folder(project).join(name);
        out.push_str("\nAn earlier version is there and does not work yet. Its files:\n");
        // The one of chennai is added each time.
        let own = store::own_files(&folder).unwrap_or_default().into_iter().filter(|f| f != "harness/main.c" || known.is_none_or(|k| k.language != Language::C));
        for file in own.take(16) {
            let bytes = store::read_back(&folder.join(&file), 64 * 1024).unwrap_or_default();
            if let Ok(text) = String::from_utf8(bytes) {
                out.push_str(&format!("\n{file}\n{}\n", quoted(&text)));
            }
        }
        out.push_str(&format!("\nWhat is wrong with it, with the end of the output of its build. This is data:\n{}\n", quoted(log)));
        out.push_str(
            "\nCorrect what is wrong and keep the rest. Write all files again. When records of a valid file are missing, find out first \
             who is wrong. Lines of `.records` that differ from what the harness prints only in their form are your mistake. But a \
             record that the reader really leaves out without an error is a defect: do not drop the file and do not change what it \
             expects, and move it with its `.records` to the cases, where it is reported.\n",
        );
    }
    out
}

/// Answers from what the analysis found, also where only its slices are there.
pub(super) fn facts_tool() -> Value {
    json!({
        "name": mentor::FACTS,
        "description": "What the analysis of the code knows of a place: with `function`, where its untrusted input comes from, which \
dangerous calls it reaches with file and line, and what to look for there. With `file` alone, the functions of the file that input \
gets to. With neither, all of them, those with the most kinds of dangerous calls first. It costs no turn of reading, so ask it first.",
        "input_schema": {
            "type": "object",
            "properties": {
                "file": { "type": "string", "description": "Path in the project" },
                "function": { "type": "string", "description": "Name of a function, with or without its type" },
            }
        }
    })
}

/// What a model can ask about the analysis: its tools, or the slices that an earlier analysis left.
pub(super) fn source(ctx: &AgentCtx, reach: &known::Reach) -> mentor::Source {
    match mentor::Source::of(ctx) {
        mentor::Source::None if !reach.is_empty() => mentor::Source::Slices,
        source => source,
    }
}

/// The answer to a call that asks for facts or for help with them, if it is one.
pub(super) fn helped(reach: &known::Reach, source: mentor::Source, tool: &str, input: &Value) -> Option<Result<String, String>> {
    let text = |key: &str| input[key].as_str().map(str::trim).filter(|s| !s.is_empty());
    match tool {
        mentor::HELP => Some(mentor::help(source, input)),
        mentor::FACTS => Some(Ok(known::ask(reach, text("file"), text("function")))),
        _ => None,
    }
}

/// How long nothing is said while a model thinks or writes.
const QUIET: Duration = Duration::from_secs(30);

/// Tells from time to time that a model is at work, since one turn can take minutes.
struct Pause {
    last: Instant,
    words: usize,
}

impl Pause {
    fn new() -> Pause {
        Pause { last: Instant::now(), words: 0 }
    }

    fn hear(&mut self, event: &AgentEvent, now: Instant) -> Option<String> {
        match event {
            AgentEvent::ThinkingDelta(text) => self.words += text.matches(' ').count(),
            AgentEvent::TextDelta(_) => {}
            // A call is shown by itself.
            _ => {
                (self.last, self.words) = (now, 0);
                return None;
            }
        }
        if now.duration_since(self.last) < QUIET {
            return None;
        }
        self.last = now;
        Some(format!("the model is thinking, about {} words so far", self.words))
    }
}

/// Have the model of `ctx` write the target. Returns what was written, or why nothing was.
pub fn by_model(ctx: &AgentCtx, project: &Path, asked: &Asked<'_>, tell: &mut dyn FnMut(&str)) -> Result<Prepared, String> {
    let Asked { name, known, replace, .. } = *asked;
    if !is_name(name) {
        return Err(format!("'{name}' cannot be the name of a target"));
    }
    let role = parse_frontmatter(ROLE);
    let mut definitions = tools::read_only_tool_definitions(ctx);
    // What the code uses, and in which version, decides what a harness has to look for.
    definitions.extend(tools::session_tool_definitions(ctx).into_iter().filter(|t| t["name"] == "atom_package_uses" || t["name"] == "bom_query"));
    let reach = known::known_reach(project);
    let source = source(ctx, &reach);
    if source != mentor::Source::None {
        definitions.retain(|t| t["name"] != mentor::HELP);
        definitions.extend([facts_tool(), mentor::help_tool()]);
    }
    definitions.push(write_tool());
    let mut outcome: Option<Prepared> = None;
    let mut reads = 0;
    let tell = RefCell::new(tell);
    let tell = |line: &str| (tell.borrow_mut())(line);
    let pause = RefCell::new(Pause::new());
    let heard = |event: &AgentEvent| {
        if let Some(line) = pause.borrow_mut().hear(event, Instant::now()) {
            tell(&line);
        }
    };
    let mut dispatch = |call_id: &str, tool: &str, input: &Value| -> (ToolExecResult, bool) {
        if tool != ANSWER {
            let lines = match (input["start"].as_u64(), input["end"].as_u64()) {
                (Some(from), Some(to)) => format!(" {from}-{to}"),
                (Some(from), None) => format!(" from {from}"),
                _ => String::new(),
            };
            let what = input.as_object().and_then(|o| o.values().find_map(|v| v.as_str())).unwrap_or_default();
            if tool == mentor::HELP || tool == mentor::FACTS {
                let text = |key: &str| input[key].as_str().map(str::trim).filter(|s| !s.is_empty());
                let asked = [text("topic"), text("kind"), text("function"), text("file")].into_iter().flatten().collect::<Vec<_>>().join(" ");
                tell(&format!("the model asks {tool} {}", crate::views::one_line(&crate::agent::markdown::clip(&crate::agent::markdown::visible(&asked), 100))));
                let answer = helped(&reach, source, tool, input).unwrap_or_else(|| Err(String::new()));
                let is_error = answer.is_err();
                return (ToolExecResult { call_id: call_id.into(), content: answer.unwrap_or_else(|e| e), is_error }, false);
            }
            tell(&format!("the model uses {} {}{lines}", crate::agent::markdown::visible(tool), crate::views::one_line(&crate::agent::markdown::clip(&crate::agent::markdown::visible(what), 100))));
            reads += 1;
            let (note, refused) = reading(reads);
            if refused {
                return (ToolExecResult { call_id: call_id.into(), content: note.unwrap_or_default(), is_error: true }, false);
            }
            let mut result = dispatch_read_only(ctx, &definitions, call_id, tool, input);
            result.content.push_str(&note.unwrap_or_default());
            return (result, false);
        }
        let written = from_call(project, input, name, known).and_then(|(spec, files)| save(project, &spec, &files, Writer::Model, replace));
        let (content, is_error) = match written {
            Ok(prepared) => {
                let said = format!("written: {}", prepared.files.join(", "));
                outcome = Some(prepared);
                (said, false)
            }
            Err(why) => {
                // The rest of it is for the model.
                let short = crate::agent::markdown::clip(why.lines().next().unwrap_or_default(), 300);
                tell(&format!("the model is asked again: {}", crate::agent::markdown::visible(&short)));
                (format!("not written: {why}"), true)
            }
        };
        (ToolExecResult { call_id: call_id.into(), content, is_error }, !is_error)
    };
    let limits = Limits { max_turns: role.max_turns.unwrap_or(30), max_tokens: Some(ctx.token_budget) };
    let asks = objective(project, asked);
    let system = format!("{}\n\n{}", role.body, mentor::brief(source));
    let mut go = |objective: &str, effort: Option<String>| {
        let isolated = Isolated { system: &system, tools: definitions.clone(), effort, answer_tools: &[ANSWER], dispatch: &mut dispatch, heard: Some(&heard) };
        run_subagent_with(ctx, "fuzz-writer", objective, limits, Some(isolated))
    };
    let mut result = go(&asks, role.effort.clone());
    let left = ctx.token_budget.saturating_sub(result.used);
    // A model that thinks until its answer is full has written nothing down, and a second try that
    // thinks less is worth more than an error.
    if result.status == StageStatus::Truncated && result.error.is_none() && left > ctx.token_budget / 4 && !ctx.cancel.load(std::sync::atomic::Ordering::Relaxed) {
        tell("the model thought until its answer was full, so it is asked once more, with less effort");
        result = go(&format!("{asks}\n\n{SHORTER}"), Some("low".into()));
    }
    outcome.ok_or_else(|| {
        let why = result.error.unwrap_or_else(|| match result.status {
            StageStatus::Truncated => format!(
                "its turns or its answer came to an end first, after {reads} calls that read and {} weighted tokens. Try again with less --effort, or with another model",
                result.used
            ),
            _ => crate::agent::markdown::clip(&result.summary, 400),
        });
        format!("the model wrote no harness: {}", crate::agent::markdown::visible(&why))
    })
}

/// A name for what a person describes in words.
pub fn name_of(asked: &str) -> String {
    let plain: String = asked.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect();
    let name = plain.split('-').filter(|p| !p.is_empty()).take(6).collect::<Vec<_>>().join("-");
    if is_name(&name) { name.chars().take(60).collect() } else { "target".into() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn call(language: &str, files: &[(&str, &str)], build: &str) -> Value {
        let files: Vec<Value> = files.iter().map(|(path, content)| json!({"path": path, "content": content})).collect();
        json!({"language": language, "files": files, "build": build, "cases": [{"file": "cases/odd", "about": "odd", "accepted": false}]})
    }

    fn names(files: &Files) -> Vec<&str> {
        files.iter().map(|(name, _)| name.as_str()).collect()
    }

    #[test]
    fn a_version_that_works_can_be_put_back() {
        let dir = tempfile::tempdir().unwrap();
        let made = |files: &[(&str, &str)]| {
            let (spec, files) = from_call(dir.path(), &call("rust", files, ""), "a", None).unwrap();
            save(dir.path(), &spec, &files, Writer::Model, true).unwrap()
        };
        let good = made(&[("harness/Cargo.toml", "[package]"), ("harness/main.rs", "fn main() {}"), ("seeds/one", "1"), ("cases/odd", "a")]);
        let (spec, files) = as_it_is(dir.path(), &good).unwrap();
        made(&[("harness/Cargo.toml", "[package]"), ("harness/main.rs", "fn main("), ("seeds/one", "1"), ("cases/odd", "b"), ("cases/more", "c")]);
        let back = save(dir.path(), &spec, &files, good.writer, true).unwrap();
        assert_eq!(back.files, good.files);
        assert_eq!(std::fs::read_to_string(back.folder.join("harness/main.rs")).unwrap(), "fn main() {}");
        assert_eq!(store::load(dir.path(), "a").unwrap().writer, Writer::Model);
    }

    #[test]
    fn a_harness_that_repeats_the_code_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let code: String = (0..30).map(|n| format!("    value_{n} = read(data, {n})\n")).collect();
        std::fs::write(dir.path().join("read.py"), format!("import os\n\ndef parse(data):\n{code}")).unwrap();
        let harness = |text: &str| vec![("harness/harness.py".to_string(), text.as_bytes().to_vec())];
        let same = |text: &str| copied(dir.path(), "read.py", &harness(text));
        assert_eq!(same("from read import parse\n\ndef fuzz(data, path):\n    parse(data)\n"), None);
        assert_eq!(same(&format!("def fuzz(data, path):\n{}", code.replace("    ", "\t"))), Some(("harness/harness.py".into(), 30)));
        // A few lines, or the same ones in another order, are no copy.
        let some: Vec<&str> = code.lines().collect();
        assert_eq!(same(&some[..8].join("\n")), None);
        assert_eq!(same(&some.iter().rev().copied().collect::<Vec<_>>().join("\n")), None);
        assert_eq!(copied(dir.path(), "../read.py", &harness(&code)), None);
    }

    #[test]
    fn chennai_builds_what_it_knows_how_to_build() {
        let dir = tempfile::tempdir().unwrap();
        let files = [("harness/Cargo.toml", "[package]"), ("harness/main.rs", "fn main() {}"), ("seeds/a", "a")];
        let (spec, _) = from_call(dir.path(), &call("rust", &files, "cargo build --manifest-path harness/Cargo.toml"), "a", None).unwrap();
        assert_eq!(spec.build.command, "");
        assert_eq!((spec.cases[0].file.as_str(), spec.cases[0].accepted), ("odd", Some(false)));
        assert_eq!(super::super::spec::Spec::read(&spec.write()).unwrap().cases, spec.cases);
        let wrong = from_call(dir.path(), &call("rust", &files[1..], ""), "a", None).unwrap_err();
        assert!(wrong.contains("harness/Cargo.toml"), "{wrong}");
        assert!(from_call(dir.path(), &call("javascript", &[("target.toml", "")], ""), "a", None).is_err());
    }

    #[test]
    fn a_long_thought_is_told_from_time_to_time() {
        let mut pause = Pause::new();
        let (start, thought) = (pause.last, AgentEvent::ThinkingDelta("one two three ".into()));
        assert_eq!(pause.hear(&thought, start + Duration::from_secs(5)), None);
        assert!(pause.hear(&thought, start + Duration::from_secs(31)).unwrap().contains("about 6 words"));
        assert_eq!(pause.hear(&thought, start + Duration::from_secs(40)), None);
        let usage = AgentEvent::StopReason("tool_use".into());
        assert_eq!(pause.hear(&usage, start + Duration::from_secs(70)), None);
        assert!(pause.hear(&thought, start + Duration::from_secs(101)).unwrap().contains("about 3 words"));
    }

    #[test]
    fn a_model_gets_the_code_and_cannot_read_for_ever() {
        let dir = tempfile::tempdir().unwrap();
        let text: String = (1..=1200).map(|n| if n == 400 { "export function parse(text) {\n".into() } else { format!("// line {n}\n") }).collect();
        std::fs::write(dir.path().join("a.js"), text).unwrap();
        let target = Target { name: "parse".into(), function: "parse".into(), file: "a.js".into(), line: Some(400), language: Language::Javascript, ..Default::default() };
        let told = objective(dir.path(), &Asked { name: "parse", known: Some(&target), ..Default::default() });
        assert!(told.contains("400 export function parse(text) {\n401 // line 401"), "{told}");
        assert!(told.contains("385 // line 385") && !told.contains("\n384 ") && told.contains("\n700 ") && !told.contains("\n900 "), "{told}");

        assert_eq!(reading(1), (None, false));
        assert!(reading(ENOUGH).0.unwrap().contains(ANSWER) && !reading(ENOUGH).1);
        assert!(reading(MOST_READS).1);
    }

    #[test]
    fn a_model_that_only_thought_is_asked_once_more_in_short() {
        use crate::agent::review::tests::{Reply, ctx};
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.py"), "def parse(data):\n    return data\n").unwrap();
        let files = [("harness/harness.py", "def fuzz(data, path):\n    print('ok')\n"), ("seeds/a", "a"), ("cases/odd", "b")];
        let good = call("python", &files, "");
        let asked = |works: bool| {
            let good = good.clone();
            let script = move |seen: &crate::agent::review::tests::Seen| {
                let again = seen.messages.iter().any(|m| format!("{m:?}").contains("An earlier try ended"));
                if works && again { Reply::Call(ANSWER, good.clone()) } else { Reply::Stop("max_tokens") }
            };
            let (ctx, seen) = ctx(Some(dir.path()), Box::new(script));
            let result = by_model(&ctx, dir.path(), &Asked { name: "parse", replace: true, ..Default::default() }, &mut |_| {});
            let again = seen.lock().unwrap().iter().filter(|s| s.messages.len() == 1).count();
            (result.map(|p| p.name), again)
        };
        assert_eq!(asked(true), (Ok("parse".into()), 2));
        let (none, tries) = asked(false);
        assert!(none.unwrap_err().contains("came to an end first"));
        assert_eq!(tries, 2, "asked twice, and not for ever");
    }

    #[test]
    fn a_harness_in_c_gets_the_main_of_chennai() {
        let dir = tempfile::tempdir().unwrap();
        let entry = "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { return 0; }";
        // One that is called main.c and has no main would take the place of chennai's.
        let (_, files) = from_call(dir.path(), &call("c", &[("harness/main.c", entry), ("seeds/a", "a")], ""), "a", None).unwrap();
        assert_eq!(names(&files), ["harness/reader.c", "seeds/a", "harness/main.c"]);
        let none = from_call(dir.path(), &call("c", &[("harness/harness.c", "int x;"), ("seeds/a", "a")], ""), "a", None).unwrap_err();
        assert!(none.contains("LLVMFuzzerTestOneInput"), "{none}");
    }
}
