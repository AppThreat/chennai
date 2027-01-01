//! Writing a target: by a template, or by a model. Nothing of it is run here.

use super::spec::{Case, FILE, Language, Spec, is_inside, is_name};
use super::store::{self, Writer};
use super::targets::Target;
use super::templates::{self, Files};
use crate::agent::budget::Limits;
use crate::agent::orchestrator::{Isolated, run_subagent_with};
use crate::agent::review::dispatch_read_only;
use crate::agent::{AgentCtx, ToolExecResult, fence, parse_frontmatter, tools};
use crate::shared::places;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

const ROLE: &str = include_str!("../../agents/roles/fuzz-writer.md");
const ANSWER: &str = "fuzz_prepare";
const MAX_FILES: usize = 60;
const MAX_FILE: usize = 256 * 1024;
const MAX_ALL: usize = 2 << 20;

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
                "language": { "type": "string", "enum": ["go", "rust", "c", "program"] },
                "about": step("What is tested, in a sentence"),
                "function": step("The function that reads the input"),
                "file": step("Its file, relative to the project"),
                "line": { "type": "integer" },
                "directory": step("The folder of the Go module, Rust crate or program, relative to the project"),
                "build": step("Only if the usual build cannot work: shell commands that build /work/bin/target. The project is at /work/src and these files are at /work/target"),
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
                "cases": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "file": step("The name of the file that the generator writes into the folder of cases, or of one in cases/"),
                            "about": step("The suspected defect, and where in the code"),
                            "control": { "type": "boolean", "description": "It is valid and has to be read" }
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
pub fn from_call(input: &Value, name: &str, known: Option<&Target>) -> Result<(Spec, Files), String> {
    let text = |key: &str| input[key].as_str().unwrap_or_default().trim().to_string();
    let or = |key: &str, other: Option<&str>| Some(text(key)).filter(|t| !t.is_empty()).or(other.map(String::from)).unwrap_or_default();
    let language = Language::parse(&text("language")).ok_or("'language' is go, rust, c or program")?;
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
        spec.cases.push(Case { file, about: about.into(), control: case["control"].as_bool().unwrap_or(false) });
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
    let has = |start: &str| files.iter().any(|(name, _)| name.starts_with(start));
    let needs = match language {
        Language::Go => "harness/main.go",
        Language::Rust => "harness/Cargo.toml",
        Language::C => "harness/",
        Language::Program => "",
    };
    if !has(needs) && spec.build.command.is_empty() {
        return Err(format!("there is no {needs}"));
    }
    if !has("generator/") && !has("seeds/") {
        return Err("there is no valid file to start from: write a generator, or files in seeds/".into());
    }
    let adds_main = language == Language::C && !has("harness/main.c");
    if adds_main {
        files.push(("harness/main.c".into(), templates::C_MAIN.into()));
    }
    spec.check()?;
    Ok((spec, files))
}

/// Text of the project, which cannot end its own quotation.
fn quoted(text: &str) -> String {
    let tag = fence::PROJECT_TEXT;
    format!("<{tag}>\n{}\n</{tag}>", fence::inside(tag, &crate::agent::redact::redact_secrets(text)))
}

/// What the model is asked for.
fn objective(project: &Path, name: &str, asked: &str, known: Option<&Target>, repair: Option<&str>) -> String {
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
    if let Some(log) = repair {
        let folder = store::folder(project).join(name);
        out.push_str("\nAn earlier version is there and was not built. Its files:\n");
        for file in store::own_files(&folder).unwrap_or_default().iter().take(12) {
            let bytes = store::read_back(&folder.join(file), 64 * 1024).unwrap_or_default();
            if let Ok(text) = String::from_utf8(bytes) {
                out.push_str(&format!("\n{file}\n{}\n", quoted(&text)));
            }
        }
        out.push_str(&format!("\nThe end of the output of the build, which is data:\n{}\n", quoted(log)));
    }
    out
}

/// Have the model of `ctx` write the target. Returns what was written, or why nothing was.
pub fn by_model(
    ctx: &AgentCtx,
    project: &Path,
    name: &str,
    asked: &str,
    known: Option<&Target>,
    repair: Option<&str>,
    replace: bool,
) -> Result<Prepared, String> {
    if !is_name(name) {
        return Err(format!("'{name}' cannot be the name of a target"));
    }
    let role = parse_frontmatter(ROLE);
    let mut definitions = tools::read_only_tool_definitions(ctx);
    definitions.push(write_tool());
    let mut outcome: Option<Prepared> = None;
    let mut dispatch = |call_id: &str, tool: &str, input: &Value| -> (ToolExecResult, bool) {
        if tool != ANSWER {
            return (dispatch_read_only(ctx, &definitions, call_id, tool, input), false);
        }
        let written = from_call(input, name, known).and_then(|(spec, files)| save(project, &spec, &files, Writer::Model, replace));
        let (content, is_error) = match written {
            Ok(prepared) => {
                let said = format!("written: {}", prepared.files.join(", "));
                outcome = Some(prepared);
                (said, false)
            }
            Err(why) => (format!("not written: {why}"), true),
        };
        (ToolExecResult { call_id: call_id.into(), content, is_error }, !is_error)
    };
    let limits = Limits { max_turns: role.max_turns.unwrap_or(30), max_tokens: Some(ctx.token_budget) };
    let result = run_subagent_with(
        ctx,
        "fuzz-writer",
        &objective(project, name, asked, known, repair),
        limits,
        Some(Isolated {
            system: &role.body,
            tools: definitions.clone(),
            effort: role.effort.clone(),
            answer_tools: &[ANSWER],
            dispatch: &mut dispatch,
        }),
    );
    outcome.ok_or_else(|| {
        let why = result.error.unwrap_or_else(|| crate::agent::markdown::clip(&result.summary, 400));
        format!("the model wrote no harness: {}", crate::agent::markdown::visible(&why))
    })
}

/// A name for what a person describes in words.
pub fn name_of(asked: &str) -> String {
    let plain: String = asked.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect();
    let name = plain.split('-').filter(|p| !p.is_empty()).take(6).collect::<Vec<_>>().join("-");
    if is_name(&name) { name.chars().take(60).collect() } else { "target".into() }
}
