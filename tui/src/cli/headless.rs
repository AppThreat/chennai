//! `--ask`: one question, answered on stdout without an interface.

use chennai::views::escaped_json;
use chennai::agent::report::SchemaVersion;
use chennai::agent::{self, AgentCtx, DebugLogger};
use chennai::analysis::current;
use chennai::analysis;
use chennai::config::Config;
use chennai::shared::{self, places};
use chennai::startup::{
    existing_bom, load_or_generate_bom, memory_index, non_atom_prompt,
    open_atom_engine, project_of_own_atom, project_root, OpenAtom, Project,
};
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Answer `question` about a project whose analysis is there, or can be made without asking.
pub fn ask(project: Project, question: String, json: Option<SchemaVersion>) -> Result<(), Box<dyn std::error::Error>> {
    if current::atom_copy().is_none() {
        project.bring_up_to_date();
    }
    match &project.language {
        Some(language) => ask_without_atom(&project, language, question, json),
        None => match current::atom_copy().map(Path::to_path_buf).or_else(|| project.atom()) {
            Some(atom) => ask_atom(&project, &atom, question, json),
            None => Err(format!(
                "no .atom file in {} — generate one first with: atom --with-data-deps <source_dir>",
                project.path.display()
            ).into()),
        },
    }
}

fn ask_atom(
    project: &Project,
    atom: &Path,
    question: String,
    json: Option<SchemaVersion>,
) -> Result<(), Box<dyn std::error::Error>> {
    let options = &project.options;
    let config = &options.config;
    let own_project = || project_of_own_atom(atom).map(|p| p.to_string_lossy().into_owned());
    let source_root = options.source.clone().or_else(own_project);
    let OpenAtom { engine, summary, tags } =
        open_atom_engine(atom, source_root.as_deref(), options.engine.as_deref(), config)
            .map_err(|e| e as Box<dyn std::error::Error>)?;
    // Fall back to the atom's parent directory when --source is not provided,
    // so the memory store and other source-root-dependent features work.
    let atom_dir = atom.parent().unwrap_or(Path::new(".")).to_string_lossy().to_string();
    let of_package = || {
        let source = options.source.as_deref().map_or(project.path.as_path(), Path::new);
        analysis::is_package(&project.path).then(|| places::reports_of(&project.path, source))
    };
    let reports_dir = options.reports_dir.clone().or_else(of_package).unwrap_or_else(|| {
        places::reports_of(atom, source_root.as_deref().map_or(atom, Path::new))
    });
    let source_root = source_root.or(Some(atom_dir));

    let provider = provider(config)?;
    let memory_index = memory_index(source_root.as_deref());
    let system_prompt = match &project.custom_system_prompt {
        Some(custom) => format!("{custom}{}", chennai::startup::memory_section(source_root.as_deref())),
        None => AgentCtx::build_system_prompt(
            &summary.language, &summary.version, &summary.rows,
            None, None, None, memory_index.as_deref(), tags.as_deref(),
        ),
    };
    let debug_logger = if config.debug { DebugLogger::new(source_root.as_deref()) } else { None };
    let ctx = AgentCtx {
        engine: Some(Arc::new(Mutex::new(engine))),
        source_root,
        reports_dir: Some(reports_dir.clone()),
        system_prompt,
        debug_logger,
        ..AgentCtx::new(provider, config)
    };
    run(&ctx, config, &question, &reports_dir, json, &project.path)
}

/// For a language that atom does not cover. What is missing is made first.
fn ask_without_atom(
    project: &Project,
    language: &str,
    question: String,
    json: Option<SchemaVersion>,
) -> Result<(), Box<dyn std::error::Error>> {
    let options = &project.options;
    let config = &options.config;
    let source_dir = &project.source_dir;
    let reports_dir = options.reports_dir.clone().unwrap_or_else(|| places::reports_of(&project.path, source_dir));
    let mut bom_store = existing_bom(source_dir, &reports_dir);
    let mut backend = current::existing_report(language, source_dir, &reports_dir);
    if !bom_store.loaded || backend.is_none() {
        bom_store = load_or_generate_bom(source_dir, &reports_dir, language);
        backend = analysis::load_or_run(language, source_dir, &reports_dir)
            .inspect_err(|e| eprintln!("No analyzer report, so findings cannot be proven: {e}"))
            .ok();
    }
    let source_root = options.source.clone().unwrap_or_else(|| project_root(source_dir).to_string_lossy().to_string());
    let system_prompt = non_atom_prompt(
        language, backend.as_ref(), &bom_store, &source_root, project.custom_system_prompt.clone(),
    );

    let provider = provider(config)?;
    let debug_logger = if config.debug { DebugLogger::new(Some(&source_root)) } else { None };
    let ctx = AgentCtx {
        backend,
        source_root: Some(source_root),
        reports_dir: Some(reports_dir.clone()),
        system_prompt,
        debug_logger,
        ..AgentCtx::new(provider, config)
    };
    run(&ctx, config, &question, &reports_dir, json, source_dir)
}

/// The model to ask. Without one there is nothing to do.
fn provider(
    config: &Config,
) -> Result<Arc<dyn agent::provider::LlmProvider + Send + Sync>, Box<dyn std::error::Error>> {
    if !config.enabled {
        eprintln!("AI agent is not enabled. Set ANTHROPIC_API_KEY or OPENAI_API_KEY to enable.");
        shared::run::exit(1);
    }
    Ok(agent::create_provider(config).map_err(|e| format!("provider: {e}"))?)
}

fn run(
    ctx: &AgentCtx,
    config: &Config,
    question: &str,
    reports_dir: &Path,
    json: Option<SchemaVersion>,
    path: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    chennai::debug_eprintln!(config.debug, "Asking: {question}");
    shared::run::stop_softly(&ctx.cancel);
    chennai::startup::say_about_memory(ctx.source_root.as_deref());
    let result = agent::run_headless(ctx, question, Some(reports_dir), json.is_some())?;
    print_headless_result(ctx, config, json, path, &result)
}

/// Print a headless run's answer, or with `--json` the document about it.
fn print_headless_result(
    ctx: &AgentCtx,
    config: &Config,
    json: Option<SchemaVersion>,
    path: &Path,
    answer: &agent::Answer,
) -> Result<(), Box<dyn std::error::Error>> {
    // An answer that was refused or cut off is printed, and the exit status says it is not whole.
    let whole = if answer.status.is_completed() {
        Ok(())
    } else {
        Err(format!("the run is not complete: it was {}", answer.status.words()).into())
    };
    let Some(schema) = json else {
        println!("\n{}", answer.text);
        return whole;
    };
    let mode = if config.orchestrate { "orchestrate" } else { "single" };
    let document = agent::report::render(schema, ctx, mode, Some(&path.to_string_lossy()), None);
    let output = serde_json::to_string_pretty(&document).map_err(|e| format!("serialize JSON: {e}"))?;
    println!("{}", escaped_json(&output));
    whole
}
