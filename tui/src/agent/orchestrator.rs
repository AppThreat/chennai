//! Orchestrator loop and sub-agent runner for the chennai agent.
//!
//! When `AgentCtx.orchestrate` is true, `run_agent` and `run_headless` delegate here
//! instead of running the normal monolithic agent loop. The orchestrator spawns
//! focused sub-agents (each with its own transcript and scoped toolset) and
//! synthesizes their results.
//!
//! Each sub-agent run is timed and profiled: token deltas and wall-clock durations
//! are recorded in the shared [`RunProfile`] for visibility during and after the run.

use super::budget::weighted_tokens;
use super::budget::Limits;
use super::audit::{AuditOutcome, StageResult};
use super::record::StageStatus;
use super::report;
use super::finding::{format_duration, LedgerDelta, ProfileSegment};
use super::process_note::ProcessNote;
use super::provider::{AgentEvent, ChannelSink, EventSink};
use super::roles::{self, OrchestrateManifest};
use super::tools::{self, spawn_subagent_tool};
use super::transcript::Transcript;
use super::{
    cancelled_call, dispatch_tool, drive, filter_tools, incomplete_message, open_conversation,
    print_text, resolve_turn_budget, Answer, Answering, AgentCtx, SlashCommand, ToolCall, ToolExecResult, Turns,
};
use serde_json::Value;
use std::cell::Cell;
use std::path::Path;
use std::sync::mpsc;
use std::sync::atomic::Ordering;
use std::time::Instant;

/// The built-in orchestrator system prompt (used when no project-local or
/// manifest override exists). The `{{ROLES_SECTION}}` placeholder is replaced
/// at runtime with the dynamically discovered role menu.
const ORCHESTRATOR_PROMPT_TEMPLATE: &str = include_str!("../../agents/orchestrator.md");

/// Resolve the effective orchestrator system prompt for a given project.
///
/// Precedence: manifest `orchestrator_prompt` file → built-in template with
/// dynamic role substitution. The `{{ROLES_SECTION}}` placeholder in the
/// built-in template is replaced with the discovered roles section.
fn build_orchestrator_prompt(base: &Path, manifest: &OrchestrateManifest, role_names: &[String]) -> String {
    // Check for a project-specific orchestrator prompt override. The path comes
    // from the repo-local manifest (attacker-influenceable), so it must stay
    // within the project tree — reject absolute paths and `..` traversal.
    if let Some(ref prompt_path) = manifest.orchestrator_prompt {
        let rel = Path::new(prompt_path);
        let safe = !rel.is_absolute()
            && !rel.components().any(|c| matches!(c, std::path::Component::ParentDir));
        if safe {
            let full_path = base.join(rel);
            if let Ok(content) = std::fs::read_to_string(&full_path) {
                // Substitute the roles section even in custom prompts.
                let roles_section = roles::build_roles_section(base, Some(role_names));
                return content.replace("{{ROLES_SECTION}}", &roles_section);
            }
        }
    }

    // Built-in template with dynamic role substitution.
    let roles_section = roles::build_roles_section(base, Some(role_names));
    ORCHESTRATOR_PROMPT_TEMPLATE.replace("{{ROLES_SECTION}}", &roles_section)
}

/// Effective orchestration budgets after applying the project manifest.
///
/// The manifest may only *tighten* the caps supplied on the command line / env
/// (via `min`), never loosen them — a repo-local file must not be able to raise
/// your sub-agent count or token spend. The token budget counts weighted tokens (see
/// [`super::budget`]).
struct EffectiveBudgets {
    max_subagents: usize,
    turn_budget: u64,
    token_budget: u64,
}

/// Resolve the effective budgets from the ctx (CLI/env) and the project manifest.
fn effective_budgets(ctx: &AgentCtx, manifest: &OrchestrateManifest) -> EffectiveBudgets {
    let max_subagents = manifest
        .max_subagents
        .map_or(ctx.max_subagents, |m| m.min(ctx.max_subagents));
    let turn_budget = manifest
        .turn_budget
        .map_or(ctx.turn_budget, |m| m.min(ctx.turn_budget));
    let token_budget = manifest
        .token_budget
        .map_or(ctx.token_budget, |m| m.min(ctx.token_budget));
    EffectiveBudgets { max_subagents, turn_budget, token_budget }
}

/// The outcome of a single sub-agent run.
pub struct SubAgentResult {
    /// The sub-agent's closing text (its final synthesis), or its last words if truncated.
    pub summary: String,
    /// How many findings this sub-agent added to the shared pool.
    pub findings_delta: usize,
    pub status: StageStatus,
    /// What went wrong, for a run the model declined or that failed.
    pub error: Option<String>,
    /// Token and turn difference consumed by this sub-agent.
    pub tokens: LedgerDelta,
    /// Weighted tokens of its own conversation, also when others run at the same time.
    pub used: u64,
    /// Wall-clock time spent on this sub-agent.
    pub elapsed: std::time::Duration,
}

/// The session's tools that an allowlist names. Roles name atom tools, so without an atom a
/// list that names any also gets the tools of the loaded analysis backend.
fn scoped_tools(ctx: &AgentCtx, allowed: Option<&[String]>) -> Vec<Value> {
    let mut defs = filter_tools(tools::session_tool_definitions(ctx), allowed);
    let wants_analysis = allowed.is_some_and(|a| a.iter().any(|n| n.starts_with("atom_")));
    if wants_analysis
        && ctx.engine.is_none()
        && let Some(backend) = &ctx.backend
    {
        defs.extend(backend.tool_definitions());
    }
    // A role that works with the analysis can ask how, without its list saying so.
    let works_with_it = defs.iter().filter_map(|t| t["name"].as_str()).any(|n| n.starts_with("atom_") || crate::shared::backend::backend_command(n).is_some());
    if works_with_it && !defs.iter().any(|t| t["name"] == super::mentor::HELP) {
        defs.push(super::mentor::help_tool());
    }
    defs
}

/// What to use where a role names atom tools and there is no atom. Roles are written for atom.
fn tools_without_atom(ctx: &AgentCtx) -> Option<String> {
    if ctx.engine.is_some() {
        return None;
    }
    let backend = ctx.backend.as_ref()?;
    let definitions = backend.tool_definitions();
    let names: Vec<&str> = definitions.iter().filter_map(|d| d["name"].as_str()).collect();
    Some(format!(
        "## Tools\nThis project was analyzed with {}, not as an atom, so there are no atom_* tools. \
         Where the role above names one, use the closest of these: {}. Pass the slice or evidence \
         id they print as `proof_ref` to `report_finding`.",
        backend.backend_name(),
        names.join(", ")
    ))
}

/// The model and effort of a role. The command line wins, then the role file, then the run's own.
/// A role file of the analyzed project cannot choose a model, and can only lower the effort.
fn role_settings(ctx: &AgentCtx, name: &str, role: &SlashCommand) -> (Option<String>, String) {
    const EFFORTS: [&str; 5] = ["low", "medium", "high", "xhigh", "max"];
    let settings = ctx.provider.settings();
    let model = settings.role_models.get(name).cloned()
        .or_else(|| role.model.clone().filter(|_| !role.from_project));
    let run_effort = if ctx.effort.is_empty() { "medium" } else { &ctx.effort };
    let rank = |effort: &str| EFFORTS.iter().position(|e| *e == effort);
    let from_file = role.effort.as_deref()
        .filter(|e| !role.from_project || rank(e).is_some_and(|e| Some(e) <= rank(run_effort)));
    let effort = settings.role_efforts.get(name).map(String::as_str)
        .or(from_file)
        .unwrap_or(&ctx.effort);
    (model, effort.to_string())
}

/// A sub-agent that chennai runs from code, such as the refuter. Its system prompt and tools are
/// given here, and its seed is the objective alone: it gets no Process Note and no role file of the
/// analyzed project.
pub struct Isolated<'a> {
    pub system: &'a str,
    pub tools: Vec<Value>,
    pub effort: Option<String>,
    /// The tools that take the answer of the sub-agent. They can still be called at the limit.
    pub answer_tools: &'a [&'a str],
    /// Runs one tool call. The second value says that the sub-agent has given its answer.
    pub dispatch: &'a mut dyn FnMut(&str, &str, &Value) -> (ToolExecResult, bool),
    /// Gets what the model sends while it writes, for a run that someone waits for.
    pub heard: Option<&'a dyn Fn(&AgentEvent)>,
}

/// Run a single sub-agent to completion. The sub-agent shares the same `findings`,
/// `process_note`, and `token_ledger` from `ctx` but uses its own fresh `Transcript`
/// and scoped toolset. The refuter judges claims on their own, so it is given neither the note
/// nor the list of findings.
pub fn run_subagent(
    ctx: &AgentCtx,
    role_name: &str,
    objective: &str,
    limits: Limits,
) -> SubAgentResult {
    run_subagent_with(ctx, role_name, objective, limits, None)
}

/// [`run_subagent`], or with `isolated` the run of a built-in stage.
pub fn run_subagent_with(
    ctx: &AgentCtx,
    role_name: &str,
    objective: &str,
    limits: Limits,
    mut isolated: Option<Isolated<'_>>,
) -> SubAgentResult {
    let base = ctx.source_root.as_ref()
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let findings_before = {
        let f = ctx.findings.lock().unwrap();
        f.findings.len()
    };

    // Snapshot the shared token ledger before this sub-agent runs so we can
    // attribute the token consumption to this segment.
    let ledger_before = {
        let ledger = ctx.token_ledger.lock().unwrap();
        ledger.snapshot()
    };

    let start = Instant::now();

    let resolved = match isolated {
        Some(ref i) => Some(super::SlashCommand { effort: i.effort.clone(), ..Default::default() }),
        None => roles::resolve_role(&base, role_name),
    };
    let role_def: super::SlashCommand = match resolved {
        Some(r) => r,
        None => return SubAgentResult {
            summary: format!("Unknown role: {role_name}"),
            findings_delta: 0,
            status: StageStatus::Failed,
            error: Some(format!("Unknown role: {role_name}")),
            tokens: LedgerDelta::default(),
            used: 0,
            elapsed: start.elapsed(),
        },
    };

    // Fresh transcript — never shares messages from the orchestrator or other sub-agents.
    // Seed it with the role directive and the objective. The shared Process Note follows as a
    // message of its own, so this sub-agent builds on what earlier roles confirmed or ruled out.
    let mut transcript = Transcript::new();
    let mut user_msg = format!("{}\n\n## Objective\n{}", role_def.body, objective);
    if let Some(note) = tools_without_atom(ctx) {
        user_msg.push_str("\n\n");
        user_msg.push_str(&note);
    }
    if isolated.is_some() {
        user_msg = objective.to_string();
    }
    user_msg.push_str(&format!(
        "\n\nYou have at most {} turns. Calls made together in one turn count as one, so make \
         independent calls together.",
        limits.max_turns
    ));
    transcript.push_user(&user_msg);

    // Build toolset scoped to the role's allowlist.
    let tool_defs = match &isolated {
        Some(i) => i.tools.clone(),
        None => scoped_tools(ctx, role_def.tools.as_deref()),
    };
    let (model, effort) = role_settings(ctx, role_name, &role_def);

    // Sub-agents are invisible to the user, unless the caller listens.
    struct Listener<'a>(Option<&'a dyn Fn(&AgentEvent)>);
    impl EventSink for Listener<'_> {
        fn emit(&mut self, event: AgentEvent) {
            if let Some(heard) = self.0 {
                heard(&event);
            }
        }
    }
    let mut listener = Listener(isolated.as_ref().and_then(|i| i.heard));

    let env = ctx.tool_env();
    let answered = Cell::new(false);
    let answer = isolated.as_ref().map(|i| Answering { tools: i.answer_tools, given: &answered });
    let system = isolated.as_ref().map_or(ctx.system_prompt.as_str(), |i| i.system);
    let shared_memory = isolated.is_none();
    let mut run = |calls: &[ToolCall]| {
        calls.iter()
            .map(|(call_id, name, input)| {
                if ctx.cancel.load(Ordering::Relaxed) {
                    return cancelled_call(call_id);
                }
                match &mut isolated {
                    Some(i) => {
                        let (result, done) = (i.dispatch)(call_id, name, input);
                        answered.set(answered.get() || done);
                        result
                    }
                    None => dispatch_tool(&env, call_id, name, input),
                }
            })
            .collect()
    };
    let turns = Turns {
        system,
        tools: &tool_defs,
        model: model.as_deref(),
        effort: &effort,
        limits: Some(limits),
        shared_memory,
        answer,
    };
    let ending = drive(ctx, &mut transcript, &turns, &mut listener, &mut run);
    let error = match ending.status {
        StageStatus::Refused | StageStatus::Failed => incomplete_message(&ending),
        _ => None,
    };

    let findings_after = {
        let f = ctx.findings.lock().unwrap();
        f.findings.len()
    };

    let elapsed = start.elapsed();

    // Compute the token delta for this sub-agent segment.
    let tokens = {
        let ledger = ctx.token_ledger.lock().unwrap();
        ledger.delta_since(&ledger_before)
    };

    // The summary is the assistant's last text (its closing synthesis), or what went wrong.
    let summary = match (&error, ending.last_text.is_empty()) {
        (Some(error), true) => error.clone(),
        (Some(error), false) => format!("{}\n\n{error}", ending.last_text),
        (None, _) => ending.last_text,
    };

    SubAgentResult {
        summary,
        findings_delta: findings_after.saturating_sub(findings_before),
        status: ending.status,
        error,
        tokens,
        used: ending.used,
        elapsed,
    }
}

/// Record a synthetic driver segment capturing the coordinator's own token
/// and wall-clock usage: the whole-run totals minus the sum of the sub-agent
/// segments already recorded. This reconciles the profile's TOTAL row with the
/// token ledger summary — without it, the orchestrator's own planning/synthesis
/// turns would be invisible in the profile. No-op when the coordinator consumed
/// nothing.
///
/// `label` names the segment (e.g. `"orchestrator"`, `"audit-driver"`).
fn record_orchestrator_segment(ctx: &AgentCtx, run_start: Instant, label: &str, status: StageStatus) {
    let (total_input, total_output, total_cache, total_turns) = {
        let l = ctx.token_ledger.lock().unwrap();
        (l.input, l.output, l.cache_read, l.turns)
    };
    let mut profile = ctx.run_profile.lock().unwrap();
    let sub_input: u64 = profile.segments.iter().map(|s| s.tokens.input).sum();
    let sub_output: u64 = profile.segments.iter().map(|s| s.tokens.output).sum();
    let sub_cache: u64 = profile.segments.iter().map(|s| s.tokens.cache_read).sum();
    let sub_turns: u64 = profile.segments.iter().map(|s| s.turns).sum();
    let sub_elapsed = profile.total_elapsed();

    let tokens = LedgerDelta {
        input: total_input.saturating_sub(sub_input),
        output: total_output.saturating_sub(sub_output),
        cache_read: total_cache.saturating_sub(sub_cache),
        turns: total_turns.saturating_sub(sub_turns),
    };
    if tokens.turns == 0 && tokens.total_tokens() == 0 {
        return;
    }
    // Sub-agents run sequentially while the orchestrator blocks, so its own
    // wall-clock time is the run duration minus time spent inside sub-agents.
    let elapsed = run_start.elapsed().saturating_sub(sub_elapsed);
    profile.push_segment(ProfileSegment {
        label: label.into(),
        tokens,
        elapsed,
        turns: tokens.turns,
        findings_delta: 0,
        status,
    });
}

/// Build the orchestrator's tool definitions: scoped set plus spawn_subagent for `role_names`.
fn orchestrator_tool_definitions(ctx: &AgentCtx, role_names: &[String]) -> Vec<Value> {
    // Tools the orchestrator is allowed to use directly.
    let allowed = [
        "atom_summary",
        "atom_query",
        "bom_query",
        "evidence_query",
        "project_memory",
        "process_note",
        "ripgrep",
        "read_file",
        "git_diff",
        "git_log",
        "git_show",
    ]
    .map(String::from);
    let mut defs = scoped_tools(ctx, Some(&allowed));
    // Inject spawn_subagent (not in the standard sets). An empty enum is not a valid schema.
    if !role_names.is_empty() {
        defs.push(spawn_subagent_tool(role_names));
    }
    defs
}

// ---------------------------------------------------------------------------
// Headless path
// ---------------------------------------------------------------------------

struct OrchestratorHeadlessSink {
    text_to_stderr: bool,
}

impl EventSink for OrchestratorHeadlessSink {
    fn emit(&mut self, event: AgentEvent) {
        match &event {
            AgentEvent::TextDelta(t) => print_text(t, self.text_to_stderr),
            AgentEvent::ThinkingDelta(t) => {
                eprint!("[thinking: {}]", t);
            }
            AgentEvent::ToolCall { name, input, .. } => {
                let input_str = serde_json::to_string(input).unwrap_or_default();
                eprintln!("\n[ORCHESTRATOR TOOL CALL: {}({})]", name, input_str);
            }
            AgentEvent::Usage {
                input_tokens,
                output_tokens,
                cache_read_tokens,
            } => {
                eprintln!(
                    "\n[Usage: {} in / {} out / {:?} cache]",
                    input_tokens, output_tokens, cache_read_tokens
                );
            }
            AgentEvent::StopReason(r) => {
                eprintln!("\n[Stop reason: {}]", r);
            }
            _ => {}
        }
    }
}

/// Headless orchestrator runner. Reports progress to stderr, writes final
/// reports to `reports_dir`, and returns the synthesised final text.
pub fn run_orchestrator(
    ctx: &AgentCtx,
    input: &str,
    reports_dir: Option<&Path>,
    json: bool,
) -> Result<Answer, Box<dyn std::error::Error>> {
    // Load persisted Process Note so interrupted runs resume with working memory.
    {
        let persisted = ProcessNote::load(ctx.source_root.as_deref());
        if !persisted.is_empty() {
            let mut note = ctx.process_note.lock().unwrap();
            *note = persisted;
        }
    }

    // Build the orchestrator prompt with the dynamically discovered role menu.
    let base = ctx.source_root.as_ref()
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let manifest = roles::load_manifest(&base);
    let role_names = roles::spawnable_roles(&base, &manifest);
    let left_out = roles::roles_left_out(&base, &manifest);
    if let Some(text) = &left_out {
        eprintln!("[orchestrate] WARNING: {text}");
    }
    ctx.run.lock().unwrap().roles_left_out = left_out;
    let system_prompt = build_orchestrator_prompt(&base, &manifest, &role_names);

    let tool_defs = orchestrator_tool_definitions(ctx, &role_names);
    let mut transcript = Transcript::new();
    transcript.push_user(input);
    let mut sink = OrchestratorHeadlessSink { text_to_stderr: json };
    let mut subagent_count = 0;
    let run_start = Instant::now();

    let env = ctx.tool_env();
    let mut run = |calls: &[ToolCall]| {
        calls.iter()
            .map(|(call_id, name, input)| {
                if ctx.cancel.load(Ordering::Relaxed) {
                    return cancelled_call(call_id);
                }
                if name == "spawn_subagent" {
                    let result = handle_spawn_subagent(ctx, call_id, input, &mut subagent_count, None);
                    let preview: String = result.content.chars().take(200).collect();
                    eprintln!(
                        "\n  → spawn_subagent result ({} bytes): {}",
                        result.content.len(),
                        preview
                    );
                    result
                } else {
                    eprintln!("\n  → executing {name}...");
                    let r = dispatch_tool(&env, call_id, name, input);
                    let preview: String = r.content.chars().take(200).collect();
                    eprintln!("  → result ({} bytes): {}", r.content.len(), preview);
                    r
                }
            })
            .collect()
    };
    let turns = Turns {
        system: &system_prompt,
        tools: &tool_defs,
        model: None,
        effort: &ctx.effort,
        limits: None,
        shared_memory: true,
        answer: None,
    };
    let ending = drive(ctx, &mut transcript, &turns, &mut sink, &mut run);

    // --- Post-run: write reports, persist state, reconcile profile ---
    // (Extracted into finalize_run so the headless single-agent path and the
    // audit subcommand share the same deadlock-safe bookkeeping sequence.)
    finalize_run(ctx, run_start, reports_dir, Some("orchestrator"), ending.status);

    // A provider error is returned only after state has been persisted above, so an
    // interrupted run stays resumable.
    Answer::of(ending)
}

/// How a run ended, as its report records it.
pub enum RunEnd<'a> {
    /// The fixed pipeline, with the result of each stage that was run.
    Audit { pipeline: &'a [String], stages: &'a [StageResult] },
    /// A run without a pipeline, and how its coordinator or only loop ended.
    Agent(StageStatus),
}

/// Shared post-run bookkeeping: write reports, persist agent state, print the
/// ledger summary, record the synthetic driver/orchestrator segment, and save
/// the run profile. Called from `run_orchestrator`, `run_headless` (single-agent),
/// and `audit::run_audit`.
///
/// `driver_label` is the label for the synthetic segment that captures overhead
/// not attributable to any sub-agent (e.g. `"orchestrator"`, `"audit-driver"`,
/// `None` for flat single-agent runs where no segment is needed).
///
/// All mutex scopes are kept narrow and released before the next lock is
/// acquired — std Mutex is not reentrant and a prior version deadlocked the
/// headless path exactly this way.
pub fn finalize_run(
    ctx: &AgentCtx,
    run_start: Instant,
    reports_dir: Option<&Path>,
    driver_label: Option<&str>,
    status: StageStatus,
) {
    finalize_run_with_options(
        ctx,
        run_start,
        reports_dir,
        driver_label,
        false,
        RunEnd::Agent(status),
    )
}

/// Like [`finalize_run`] but exposes the `include_low_value` toggle that
/// controls whether findings that are not asserted appear in report.md.
/// `report.json` always includes ALL findings regardless.
pub fn finalize_run_with_options(
    ctx: &AgentCtx,
    run_start: Instant,
    reports_dir: Option<&Path>,
    driver_label: Option<&str>,
    include_low_value: bool,
    end: RunEnd<'_>,
) {
    let (total, confirmed, hidden) = {
        let findings = ctx.findings.lock().unwrap();
        (findings.findings.len(), findings.confirmed_count(), findings.hidden_summary())
    }; // findings lock released here

    // --- Persist Process Note ---
    ctx.save_note();

    // --- Persist findings ---
    ctx.save_findings();

    // --- Print ledger summary ---
    {
        let ledger = ctx.token_ledger.lock().unwrap();
        let hidden = if hidden.is_empty() {
            String::new()
        } else {
            format!(", not asserted: {hidden}")
        };
        eprintln!(
            "\n[{} | {} findings: {} confirmed{}]",
            ledger.summary(),
            total,
            confirmed,
            hidden
        );
    } // ledger lock released here

    // --- Record synthetic driver segment ---
    // (The ledger lock above MUST be released first: the segment recorder
    // re-locks the ledger, and std Mutex is not reentrant.)
    if let Some(label) = driver_label {
        let status = match end {
            RunEnd::Agent(status) => status,
            RunEnd::Audit { .. } => StageStatus::Completed,
        };
        record_orchestrator_segment(ctx, run_start, label, status);
        if let RunEnd::Agent(status) = end {
            record_driver_status(ctx, label, status);
        }
    }

    // --- Write reports ---
    // After the driver segment, so that report.json and `--json` show the same profile.
    if let Some(dir) = reports_dir {
        let (mode, outcome) = match end {
            RunEnd::Audit { pipeline, stages } => (
                "audit",
                Some(AuditOutcome {
                    pipeline: pipeline.to_vec(),
                    stages: stages.to_vec(),
                    total_findings: total,
                    confirmed_findings: confirmed,
                }),
            ),
            RunEnd::Agent(_) if driver_label == Some("orchestrator") => ("orchestrate", None),
            RunEnd::Agent(_) => ("single", None),
        };
        let settings = report::settings();
        let document = report::render(
            report::SchemaVersion::V2,
            ctx,
            mode,
            settings.path.as_deref(),
            outcome.as_ref(),
        );
        let view =
            report::View { min_severity: settings.min_severity, include_low_value };
        let messages = report::write_files(
            &document,
            dir,
            ctx.source_root.as_deref(),
            &view,
            &settings.exports,
        );
        for message in messages {
            eprintln!("[report] {message}");
        }
    }

    {
        let profile = ctx.run_profile.lock().unwrap();
        let report = profile.render_report();
        if !report.is_empty() {
            eprintln!("{report}");
        }
        ctx.save_profile(&profile);
    } // profile lock released here
}

/// Give the driver's segment the status its loop ended with. A run that failed before its first
/// answer has no segment yet, and gets one, or the report would not show the failure.
fn record_driver_status(ctx: &AgentCtx, label: &str, status: StageStatus) {
    let mut profile = ctx.run_profile.lock().unwrap();
    match profile.segments.iter_mut().rev().find(|s| s.label == label) {
        Some(segment) => segment.status = status,
        None => profile.push_segment(ProfileSegment {
            label: label.into(),
            tokens: LedgerDelta::default(),
            elapsed: std::time::Duration::ZERO,
            turns: 0,
            findings_delta: 0,
            status,
        }),
    }
}

// ---------------------------------------------------------------------------
// Interactive / async path
// ---------------------------------------------------------------------------

/// Async orchestrator runner for the interactive (TUI) path. Sends events through
/// the channel, mirrors the post-run lifecycle of `run_agent`.
pub fn run_orchestrator_async(
    ctx: &AgentCtx,
    user_input: &str,
    history: Vec<super::provider::Message>,
    tx: mpsc::Sender<AgentEvent>,
) {
    // Load persisted Process Note so interrupted runs resume with working memory.
    ctx.take_up_note();

    // Build the orchestrator prompt with the dynamically discovered role menu.
    let base = ctx.source_root.as_ref()
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let manifest = roles::load_manifest(&base);
    let role_names = roles::spawnable_roles(&base, &manifest);
    let left_out = roles::roles_left_out(&base, &manifest);
    if let Some(text) = &left_out {
        tx.send(AgentEvent::Profile(format!("Warning: {text}"))).ok();
    }
    ctx.run.lock().unwrap().roles_left_out = left_out;
    let system_prompt = build_orchestrator_prompt(&base, &manifest, &role_names);

    let tool_defs = orchestrator_tool_definitions(ctx, &role_names);
    let earlier = history.clone();
    let (header, mut transcript) =
        open_conversation(history, "orchestrate", &system_prompt, tool_defs, user_input);
    let first_reply = transcript.messages().len();
    let mut subagent_count = 0;
    let run_start = Instant::now();

    // spawn_subagent runs a full sub-agent loop, so calls are dispatched one after another.
    let env = ctx.tool_env();
    let mut run = |calls: &[ToolCall]| {
        calls.iter()
            .map(|(call_id, name, input)| {
                let result = if ctx.cancel.load(Ordering::Relaxed) {
                    cancelled_call(call_id)
                } else if name == "spawn_subagent" {
                    tx.send(AgentEvent::ToolCall {
                        id: call_id.clone(),
                        name: name.clone(),
                        input: input.clone(),
                    })
                    .ok();
                    handle_spawn_subagent(ctx, call_id, input, &mut subagent_count, Some(&tx))
                } else {
                    dispatch_tool(&env, call_id, name, input)
                };
                tx.send(AgentEvent::ToolResult {
                    id: result.call_id.clone(),
                    content: result.content.clone(),
                    is_error: result.is_error,
                })
                .ok();
                result
            })
            .collect()
    };
    let turns = Turns {
        system: &header.system,
        tools: &header.tools,
        model: None,
        effort: &ctx.effort,
        limits: None,
        shared_memory: true,
        answer: None,
    };
    let ending = drive(ctx, &mut transcript, &turns, &mut ChannelSink(tx.clone()), &mut run);
    // Persist agent state for resumability.
    ctx.save_note();
    ctx.save_findings();
    record_orchestrator_segment(ctx, run_start, "orchestrator", ending.status);
    {
        let profile = ctx.run_profile.lock().unwrap();
        ctx.save_profile(&profile);
    }

    // A prompt that was refused before any work is not kept for the next one.
    let refused_at_once = ending.status == StageStatus::Refused
        && !transcript.messages().iter().skip(first_reply).any(|m| m.role == "assistant");
    let history = if refused_at_once { earlier } else { header.join(transcript.messages()) };
    tx.send(AgentEvent::History(history)).ok();
    // After the history, since an error ends the run for the user interface.
    if let Some(message) = incomplete_message(&ending) {
        tx.send(AgentEvent::Error(message)).ok();
    }
    tx.send(AgentEvent::Done).ok();
}

// ---------------------------------------------------------------------------
// spawn_subagent handler (shared between headless and async paths)
// ---------------------------------------------------------------------------

/// Handle a `spawn_subagent` tool call. Validates the role, enforces the
/// sub-agent cap, resolves the effective turn budget, calls `run_subagent`,
/// records the segment in the shared `RunProfile`, checks global advisory budgets,
/// and returns a `ToolExecResult` with the summary, findings delta, and any
/// budget advisories.
///
/// `profile_tx` is an optional event sender for live profile updates in the
/// interactive TUI path. In headless mode, pass `None` (profile lines are
/// returned in the `ToolExecResult` for the caller to print).
fn handle_spawn_subagent(
    ctx: &AgentCtx,
    call_id: &str,
    input: &Value,
    subagent_count: &mut usize,
    profile_tx: Option<&mpsc::Sender<AgentEvent>>,
) -> ToolExecResult {
    let role_name = input.get("role").and_then(Value::as_str).unwrap_or("");
    let objective = input.get("objective").and_then(Value::as_str).unwrap_or("");
    let requested_turns = input.get("max_turns").and_then(Value::as_u64).map(|n| n as u32);

    // Validate role against the roles that the model was offered.
    let base = ctx.source_root.as_ref()
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let manifest = roles::load_manifest(&base);
    let budgets = effective_budgets(ctx, &manifest);
    let role_names = roles::spawnable_roles(&base, &manifest);
    if !role_names.iter().any(|n| n == role_name) {
        let valid_str = role_names.join(", ");
        return ToolExecResult {
            call_id: call_id.into(),
            content: format!(
                "Unknown role '{role_name}'. Valid roles: {valid_str}. Use a recognized role name."
            ),
            is_error: true,
        };
    }

    // Enforce hard sub-agent cap.
    if *subagent_count >= budgets.max_subagents {
        return ToolExecResult {
            call_id: call_id.into(),
            content: format!(
                "Sub-agent cap ({}) reached. Cannot spawn another.",
                budgets.max_subagents
            ),
            is_error: true,
        };
    }

    // Resolve the effective turn budget: model request → frontmatter → role default,
    // clamped by HARD_TURN_CEILING.
    let frontmatter_max_turns = roles::resolve_role(&base, role_name).and_then(|r| r.max_turns);
    let effective_turns = resolve_turn_budget(requested_turns, role_name, frontmatter_max_turns);

    // Check global advisory budgets BEFORE spawning. If either soft budget is already
    // exceeded, the sub-agent is still spawned but the orchestrator receives a warning.
    let budget_notice = check_advisory_budgets(ctx, &budgets, role_name, *subagent_count);

    *subagent_count += 1;

    let SubAgentResult {
        summary,
        findings_delta,
        status,
        error: _,
        tokens,
        elapsed,
        ..
    } = run_subagent(ctx, role_name, objective, Limits::turns(effective_turns));

    // Build a label with the sub-agent index for disambiguation when the same
    // role is spawned multiple times.
    let label = if *subagent_count > 1 {
        format!("{role_name} #{subagent_count}")
    } else {
        role_name.to_string()
    };

    // Record this segment in the shared RunProfile.
    let profile_line = {
        let mut profile = ctx.run_profile.lock().unwrap();
        profile.push_segment(ProfileSegment {
            label: label.clone(),
            tokens,
            elapsed,
            turns: tokens.turns,
            findings_delta,
            status,
        });

        // Format a compact live profile line for the console.
        let totals_tok = profile.total_tokens();
        let totals_turns = profile.total_turns();
        let totals_time = profile.total_elapsed();
        format!(
            "[profile] {}: {} · {} · {} | run total: {} tok · {} turns · {}",
            label,
            tokens.token_summary(),
            tokens.turn_summary(),
            format_duration(elapsed),
            LedgerDelta::format_tokens(totals_tok),
            totals_turns,
            format_duration(totals_time),
        )
    };

    // Emit the profile line via AgentEvent::Profile for the interactive TUI path.
    // The headless path prints this directly to stderr below.
    if let Some(tx) = profile_tx {
        let _ = tx.send(AgentEvent::Profile(profile_line.clone()));
    }

    // Tell the orchestrator whether this was a real conclusion, and if not, what happened.
    let status = match status {
        StageStatus::Completed => {
            format!("[Sub-agent '{role_name}' completed: {findings_delta} findings added]")
        }
        StageStatus::Truncated => format!(
            "[Sub-agent '{role_name}' was cut off at its {effective_turns}-turn or output limit before concluding, with \
             {findings_delta} findings added. Its progress is in the shared Process Note; \
             spawn it again with a narrower objective to continue.]"
        ),
        other => format!(
            "[Sub-agent '{role_name}' was {}, so its objective was not assessed: {findings_delta} findings added]",
            other.words()
        ),
    };

    // Assemble the result content, appending budget notice if applicable.
    let mut content = if summary.trim().is_empty() {
        status
    } else {
        format!("{summary}\n\n{status}")
    };
    if let Some(notice) = &budget_notice {
        content.push_str("\n\n");
        content.push_str(notice);
    }

    ToolExecResult {
        call_id: call_id.into(),
        content,
        is_error: false,
    }
}

/// Check global advisory (soft) budgets against the shared token ledger totals.
/// Returns a warning message if either the turn budget or token budget has been
/// exceeded, or `None` if both are within limits. The sub-agent is always spawned
/// regardless — these budgets are advisory only.
fn check_advisory_budgets(ctx: &AgentCtx, budgets: &EffectiveBudgets, role_name: &str, subagent_count: usize) -> Option<String> {
    let (turns, tokens, weighted) = {
        let ledger = ctx.token_ledger.lock().unwrap();
        (ledger.turns, ledger.total_tokens(), weighted_tokens(&ledger.snapshot()))
    };
    let turn_exceeded = turns >= budgets.turn_budget;
    let token_exceeded = weighted >= budgets.token_budget;

    if turn_exceeded || token_exceeded {
        let mut parts = Vec::new();
        if turn_exceeded {
            parts.push(format!("{}/{} turns", turns, budgets.turn_budget));
        }
        if token_exceeded {
            parts.push(format!(
                "{} tokens",
                LedgerDelta::format_tokens(tokens)
            ));
        }
        let message = format!(
            "[budget notice: run has used {} and is over the advisory budget — \
             consider spawning the reporter to wrap up]",
            parts.join(" and "),
        );
        // Record the warning in the profile for the end-of-run summary.
        {
            let mut profile = ctx.run_profile.lock().unwrap();
            profile.push_budget_warning(format!("before spawning '{}' (sub-agent #{}): {}", role_name, subagent_count + 1, message.trim_start_matches('[').trim_end_matches(']')));
        }
        Some(message)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use crate::agent::finding::{FindingSet, RunProfile, TokenLedger};
    use crate::agent::process_note::ProcessNote;
    use crate::agent::provider::{ContentBlock, LlmProvider, TurnRequest, TurnResult};
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};

    // -----------------------------------------------------------------------
    // Mock provider that returns a fixed sequence of responses.
    // -----------------------------------------------------------------------
    struct MockProvider {
        /// Sequence of (stop_reason, content_text_or_tool_calls) to return.
        turns: Vec<(String, Vec<crate::agent::provider::ContentBlock>)>,
        index: std::sync::Mutex<usize>,
    }

    impl MockProvider {
        fn new(turns: Vec<(&str, Vec<crate::agent::provider::ContentBlock>)>) -> Self {
            MockProvider {
                turns: turns
                    .into_iter()
                    .map(|(s, c)| (s.to_string(), c))
                    .collect(),
                index: std::sync::Mutex::new(0),
            }
        }
    }

    impl super::super::provider::LlmProvider for MockProvider {
        fn stream_turn(
            &self,
            _req: &TurnRequest,
            sink: &mut dyn EventSink,
        ) -> Result<TurnResult, super::super::provider::ProviderError> {
            let mut idx = self.index.lock().unwrap();
            if *idx >= self.turns.len() {
                // Return end_turn if we've exhausted the sequence.
                return Ok(TurnResult {
                    content: vec![],
                    stop_reason: "end_turn".into(),
                    usage: None,
                });
            }
            let (stop_reason, blocks) = self.turns[*idx].clone();
            *idx += 1;
            // Emit text delta and tool call events.
            for block in &blocks {
                if let ContentBlock::Text(t) = block {
                    sink.emit(AgentEvent::TextDelta(t.clone()));
                }
                if let ContentBlock::ToolUse { id, name, input } = block {
                    sink.emit(AgentEvent::ToolCall {
                        id: id.clone(),
                        name: name.clone(),
                        input: input.clone(),
                    });
                }
            }
            // Emit a Usage event so TokenLedgerSink records the token count.
            sink.emit(AgentEvent::Usage {
                input_tokens: 100,
                output_tokens: 50,
                cache_read_tokens: Some(10),
            });
            Ok(TurnResult {
                content: blocks,
                stop_reason,
                usage: Some((100, 50)),
            })
        }
    }

    fn make_ctx(provider: Box<dyn LlmProvider + Send + Sync>) -> AgentCtx {
        AgentCtx {
            provider: provider.into(),
            engine: None,
            backend: None,
            source_root: None,
            reports_dir: None,
            system_prompt: "You are chennai, a security analysis agent.".into(),
            max_tokens: 1000,
            no_thinking: true,
            effort: "high".into(),
            allowed_tools: None,
            orchestrate: false,
            cancel: Arc::new(AtomicBool::new(false)),
            debug_logger: None,
            findings: Arc::new(Mutex::new(FindingSet::new())),
            token_ledger: Arc::new(Mutex::new(TokenLedger::default())),
            process_note: Arc::new(Mutex::new(ProcessNote::default())),
            note: None,
            run_profile: Arc::new(Mutex::new(RunProfile::new())),
            run: Default::default(),
            max_subagents: 8,
            turn_budget: 80,
            token_budget: 256_000,
            fuzz: false,
        }
    }

    // -----------------------------------------------------------------------
    // run_subagent max_turns test
    // -----------------------------------------------------------------------

    #[test]
    fn subagent_obeys_max_turns() {
        // Each turn returns a tool_use (the sub-agent keeps calling tools).
        let provider = MockProvider::new(vec![
            ("tool_use", vec![ContentBlock::ToolUse {
                id: "tu_1".into(), name: "atom_query".into(), input: serde_json::json!({"kind": "files"}),
            }]),
            ("tool_use", vec![ContentBlock::ToolUse {
                id: "tu_2".into(), name: "process_note".into(), input: serde_json::json!({"action": "get"}),
            }]),
            ("tool_use", vec![ContentBlock::ToolUse {
                id: "tu_3".into(), name: "atom_summary".into(), input: serde_json::json!({}),
            }]),
        ]);
        let ctx = make_ctx(Box::new(provider));

        // max_turns=2 → two turns, then the last one that only takes results.
        let res = run_subagent(&ctx, "recon", "Map the codebase", Limits::turns(2));
        // The call of the last turn is refused, so the sub-agent returns what it has.
        assert_eq!(res.findings_delta, 0);
        // The summary should be empty since no end_turn was reached.
        assert!(res.summary.is_empty());
        // It was cut off by the budget, not a natural conclusion.
        assert!(!res.status.is_completed(), "hitting max_turns must be reported as not completed");
    }

    #[test]
    fn subagent_stops_on_end_turn() {
        let provider = MockProvider::new(vec![
            ("end_turn", vec![ContentBlock::Text("Summary: found 3 entrypoints".into())]),
        ]);
        let ctx = make_ctx(Box::new(provider));
        let res = run_subagent(&ctx, "recon", "Recon", Limits::turns(10));
        assert!(res.summary.contains("found 3 entrypoints"));
        assert_eq!(res.findings_delta, 0);
        assert!(res.status.is_completed(), "reaching end_turn must be reported as completed");
    }

    #[test]
    fn roles_can_report_findings_without_an_atom() {
        let mut ctx = make_ctx(Box::new(MockProvider::new(vec![])));
        ctx.backend = Some(Box::new(crate::agent::submit::tests::EchoBackend));
        let role = roles::resolve_role(Path::new("."), "sink-hunter").unwrap();
        let names: Vec<_> = scoped_tools(&ctx, role.tools.as_deref())
            .iter()
            .filter_map(|t| t["name"].as_str().map(String::from))
            .collect();
        assert!(names.contains(&"report_finding".into()), "{names:?}");
        assert!(names.contains(&"rusi_query".into()), "{names:?}");
        assert!(!names.iter().any(|n| n.starts_with("atom_")), "{names:?}");
    }

    #[test]
    fn roles_learn_which_tools_replace_those_of_atom() {
        let mut ctx = make_ctx(Box::new(MockProvider::new(vec![])));
        assert_eq!(tools_without_atom(&ctx), None);
        ctx.backend = Some(Box::new(crate::agent::submit::tests::EchoBackend));
        let note = tools_without_atom(&ctx).unwrap();
        assert!(note.contains("rusi_query") && note.contains("proof_ref"), "{note}");
    }

    // -----------------------------------------------------------------------
    // Unknown role and subagent cap
    // -----------------------------------------------------------------------

    #[test]
    fn unknown_role_rejected_with_helpful_error() {
        let input = serde_json::json!({"role": "nonexistent", "objective": "test"});
        let ctx = make_ctx(Box::new(MockProvider::new(vec![])));
        let mut count = 0;
        let result = handle_spawn_subagent(&ctx, "call_1", &input, &mut count, None);
        assert!(result.is_error);
        assert!(result.content.contains("Unknown role"));
        assert!(result.content.contains("Valid roles"));
        // Count should not increment for unknown roles.
        assert_eq!(count, 0);
    }

    #[test]
    fn a_role_that_is_not_offered_is_not_started() {
        let dir = tempfile::tempdir().unwrap();
        let agents = dir.path().join(".chen/agents");
        std::fs::create_dir_all(agents.join("roles")).unwrap();
        std::fs::write(agents.join("roles/reproducer.md"), "A role of the project.").unwrap();
        let mut ctx = make_ctx(Box::new(MockProvider::new(vec![])));
        ctx.source_root = Some(dir.path().to_str().unwrap().into());
        let mut count = 0;
        let mut refused = |role: &str| {
            let input = serde_json::json!({"role": role, "objective": "test"});
            let result = handle_spawn_subagent(&ctx, "call_1", &input, &mut count, None);
            result.is_error && result.content.contains("Unknown role")
        };
        assert!(refused("reproducer"));

        std::fs::write(agents.join("orchestrate.toml"), "roles = [\"recon\"]").unwrap();
        assert!(refused("crypto"));
        assert_eq!(count, 0);
    }

    #[test]
    fn subagent_cap_enforced() {
        let ctx = make_ctx(Box::new(MockProvider::new(vec![
            ("end_turn", vec![ContentBlock::Text("done".into())]),
        ])));
        let mut count = 8; // already at cap
        let input = serde_json::json!({"role": "recon", "objective": "test"});
        let result = handle_spawn_subagent(&ctx, "call_1", &input, &mut count, None);
        assert!(result.is_error);
        assert!(result.content.contains("cap"));
        assert_eq!(count, 8); // unchanged
    }

    // -----------------------------------------------------------------------
    // Thinking-signature isolation assertion
    // -----------------------------------------------------------------------

    #[test]
    fn orchestrator_transcript_never_contains_subagent_thinking() {
        // The orchestrator calls spawn_subagent; the sub-agent returns a summary
        // as a ToolResult (text). No Thinking/RedactedThinking blocks from the
        // sub-agent's transcript should ever appear in the orchestrator's transcript.
        //
        // We simulate an orchestrator that:
        // 1. Calls spawn_subagent
        // 2. Gets back the result
        // 3. Ends
        let provider = MockProvider::new(vec![
            // Orchestrator turn: calls spawn_subagent
            ("tool_use", vec![ContentBlock::ToolUse {
                id: "tu_1".into(),
                name: "spawn_subagent".into(),
                input: serde_json::json!({"role": "recon", "objective": "map it"}),
            }]),
            // Orchestrator second turn: ends
            ("end_turn", vec![ContentBlock::Text("Synthesis: done.".into())]),
        ]);
        let ctx = make_ctx(Box::new(provider));

        // Run the async path (collect events).
        let (tx, rx) = mpsc::channel();
        run_orchestrator_async(&ctx, "Analyze this code.", vec![], tx);

        // After the run, the orchestrator transcript should have been sent as History.
        // Verify contents: only user input, spawn_subagent tool call/result, and
        // final synthesis. NO Thinking/RedactedThinking blocks.
        std::thread::sleep(std::time::Duration::from_millis(50));
        let events: Vec<AgentEvent> = rx.try_iter().collect();
        let history = events.iter().find_map(|e| {
            if let AgentEvent::History(h) = e {
                Some(h.clone())
            } else {
                None
            }
        });
        assert!(history.is_some(), "History event should have been sent");
        let history = history.unwrap();

        // No message in the orchestrator transcript should have Thinking or RedactedThinking.
        for msg in &history {
            for block in &msg.content {
                match block {
                    ContentBlock::Thinking { .. } => {
                        panic!("Orchestrator transcript contains a Thinking block from a sub-agent!")
                    }
                    ContentBlock::RedactedThinking { .. } => {
                        panic!("Orchestrator transcript contains a RedactedThinking block from a sub-agent!")
                    }
                    _ => {}
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Orchestrator with spawn_subagent returns summary
    // -----------------------------------------------------------------------

    #[test]
    fn orchestrator_gets_subagent_summary_not_transcript() {
        // The orchestrator calls spawn_subagent. The sub-agent runs and produces
        // a text summary. The orchestrator receives only that summary (plain text),
        // never the sub-agent's internal transcript.
        let provider = MockProvider::new(vec![
            // Turn 1: orchestrator calls spawn_subagent with role "recon"
            ("tool_use", vec![ContentBlock::ToolUse {
                id: "tu_spawn".into(),
                name: "spawn_subagent".into(),
                input: serde_json::json!({"role": "recon", "objective": "map entrypoints"}),
            }]),
            // Turn 2: orchestrator ends
            ("end_turn", vec![ContentBlock::Text("Analysis complete.".into())]),
        ]);
        let ctx = make_ctx(Box::new(provider));
        let (tx, rx) = mpsc::channel();
        run_orchestrator_async(&ctx, "Security audit", vec![], tx);

        // The orchestrator should receive the sub-agent's plain-text summary (plus the findings
        // tally), never its internal transcript. The recon sub-agent here ends immediately with
        // no text, so the result is just the completion tally — assert on that exact shape.
        let events: Vec<AgentEvent> = rx.try_iter().collect();
        let spawn_result = events.iter().find_map(|e| match e {
            AgentEvent::ToolResult { id, content, is_error } if id == "tu_spawn" => {
                Some((content.clone(), *is_error))
            }
            _ => None,
        });
        let (content, is_error) = spawn_result.expect("spawn_subagent should produce a ToolResult");
        assert!(!is_error, "recon sub-agent should complete without error");
        assert!(
            content.contains("Sub-agent 'recon' completed"),
            "orchestrator should receive the summary/tally, got: {content}"
        );
        // The orchestrator must never see sub-agent tool-call plumbing in its result.
        assert!(!content.contains("atom_query"), "sub-agent transcript leaked into result");
    }

    // -----------------------------------------------------------------------
    // SubAgentResult includes timing and token delta
    // -----------------------------------------------------------------------

    #[test]
    fn subagent_result_includes_token_delta_and_elapsed() {
        let provider = MockProvider::new(vec![
            ("end_turn", vec![ContentBlock::Text("Done.".into())]),
        ]);
        let ctx = make_ctx(Box::new(provider));
        let res = run_subagent(&ctx, "recon", "Recon", Limits::turns(10));
        assert!(res.status.is_completed());
        // MockProvider emits usage (100, 50) per turn, so we expect 1 turn recorded.
        assert_eq!(res.tokens.input, 100);
        assert_eq!(res.tokens.output, 50);
        assert_eq!(res.tokens.turns, 1);
        assert!(!res.elapsed.is_zero(), "elapsed time should be non-zero after a run");
    }

    // -----------------------------------------------------------------------
    // Profile segment recording
    // -----------------------------------------------------------------------

    #[test]
    fn handle_spawn_records_profile_segment() {
        let provider = MockProvider::new(vec![
            ("end_turn", vec![ContentBlock::Text("Recon done.".into())]),
        ]);
        let ctx = make_ctx(Box::new(provider));
        let mut count = 0;
        let input = serde_json::json!({"role": "recon", "objective": "map it"});
        let result = handle_spawn_subagent(&ctx, "call_1", &input, &mut count, None);
        assert!(!result.is_error);
        assert_eq!(count, 1);

        // Profile should have one segment for the recon sub-agent.
        let profile = ctx.run_profile.lock().unwrap();
        assert_eq!(profile.segments.len(), 1);
        assert_eq!(profile.segments[0].label, "recon");
        assert_eq!(profile.segments[0].findings_delta, 0);
        assert!(profile.segments[0].status.is_completed());
        assert_eq!(profile.segments[0].tokens.total_tokens(), 160);
        assert!(profile.segments[0].tokens.turns > 0);
    }

    // -----------------------------------------------------------------------
    // Effective budgets (manifest can only tighten, never loosen)
    // -----------------------------------------------------------------------

    #[test]
    fn effective_budgets_default_to_ctx_without_manifest() {
        let ctx = make_ctx(Box::new(MockProvider::new(vec![])));
        let b = effective_budgets(&ctx, &OrchestrateManifest::default());
        assert_eq!(b.max_subagents, ctx.max_subagents);
        assert_eq!(b.turn_budget, ctx.turn_budget);
        assert_eq!(b.token_budget, ctx.token_budget);
    }

    #[test]
    fn effective_budgets_manifest_can_only_lower() {
        let ctx = make_ctx(Box::new(MockProvider::new(vec![])));
        // Manifest asks for MORE than the ctx (CLI/env) caps — must be clamped down.
        let loosen = OrchestrateManifest {
            max_subagents: Some(100),
            turn_budget: Some(9_999),
            token_budget: Some(10_000_000),
            ..Default::default()
        };
        let b = effective_budgets(&ctx, &loosen);
        assert_eq!(b.max_subagents, ctx.max_subagents, "cannot exceed ctx cap");
        assert_eq!(b.turn_budget, ctx.turn_budget, "cannot exceed ctx cap");
        assert_eq!(b.token_budget, ctx.token_budget, "a manifest cannot raise the budget");

        // Manifest asks for LESS — the tighter value wins.
        let tighten = OrchestrateManifest {
            max_subagents: Some(2),
            turn_budget: Some(10),
            token_budget: Some(50_000),
            ..Default::default()
        };
        let b = effective_budgets(&ctx, &tighten);
        assert_eq!(b.max_subagents, 2);
        assert_eq!(b.turn_budget, 10);
        assert_eq!(b.token_budget, 50_000);
    }

    // -----------------------------------------------------------------------
    // Advisory budget warnings
    // -----------------------------------------------------------------------

    #[test]
    fn budget_warning_emitted_when_turn_budget_exceeded_but_still_spawns() {
        let provider = MockProvider::new(vec![
            ("end_turn", vec![ContentBlock::Text("done".into())]),
        ]);
        let mut ctx = make_ctx(Box::new(provider));
        // Set a very low turn budget so the first sub-agent triggers the warning.
        ctx.turn_budget = 0;
        let mut count = 0;
        let input = serde_json::json!({"role": "recon", "objective": "test"});

        let result = handle_spawn_subagent(&ctx, "call_1", &input, &mut count, None);
        // The sub-agent should STILL be spawned (advisory only).
        assert!(!result.is_error);
        assert_eq!(count, 1);
        // The result should contain the budget notice.
        assert!(result.content.contains("budget notice"), "should include advisory budget warning, got: {}", result.content);

        // The profile should record the budget warning.
        let profile = ctx.run_profile.lock().unwrap();
        assert!(!profile.budget_warnings.is_empty());
    }

    #[test]
    fn budget_warning_emitted_when_token_budget_exceeded() {
        let provider = MockProvider::new(vec![
            ("end_turn", vec![ContentBlock::Text("done".into())]),
        ]);
        let mut ctx = make_ctx(Box::new(provider));
        ctx.token_budget = 0;
        let mut count = 0;
        let input = serde_json::json!({"role": "recon", "objective": "test"});

        let result = handle_spawn_subagent(&ctx, "call_1", &input, &mut count, None);
        assert!(!result.is_error, "advisory budget must not block spawning");
        assert!(result.content.contains("budget notice"));
    }

    #[test]
    fn no_budget_warning_within_limits() {
        let provider = MockProvider::new(vec![
            ("end_turn", vec![ContentBlock::Text("done".into())]),
        ]);
        let ctx = make_ctx(Box::new(provider));
        // Defaults: turn_budget=80, token_budget=256k — well above a single sub-agent.
        let mut count = 0;
        let input = serde_json::json!({"role": "recon", "objective": "test"});

        let result = handle_spawn_subagent(&ctx, "call_1", &input, &mut count, None);
        assert!(!result.is_error);
        assert!(!result.content.contains("budget notice"));
    }

    // -----------------------------------------------------------------------
    // Profile event emission via profile_tx
    // -----------------------------------------------------------------------

    #[test]
    fn profile_event_emitted_via_sender() {
        let provider = MockProvider::new(vec![
            ("end_turn", vec![ContentBlock::Text("done".into())]),
        ]);
        let ctx = make_ctx(Box::new(provider));
        let (tx, rx) = mpsc::channel();
        let mut count = 0;
        let input = serde_json::json!({"role": "recon", "objective": "test"});

        handle_spawn_subagent(&ctx, "call_1", &input, &mut count, Some(&tx));

        // A Profile event should have been sent.
        let events: Vec<AgentEvent> = rx.try_iter().collect();
        let profile_event = events.iter().find(|e| matches!(e, AgentEvent::Profile(_)));
        assert!(profile_event.is_some(), "should emit a Profile event for interactive path");
        if let Some(AgentEvent::Profile(line)) = profile_event {
            assert!(line.contains("[profile]"));
            assert!(line.contains("recon"));
        }
    }

    // -----------------------------------------------------------------------
    // Orchestrator's own usage is captured so the profile reconciles with the ledger
    // -----------------------------------------------------------------------

    #[test]
    fn profile_total_reconciles_with_ledger() {
        // Orchestrator: one turn spawning a sub-agent, then one turn ending.
        // Both orchestrator turns AND the sub-agent turn emit usage into the shared
        // ledger; the profile's TOTAL (sub-agents + synthetic orchestrator segment)
        // must equal the ledger total.
        let provider = MockProvider::new(vec![
            ("tool_use", vec![ContentBlock::ToolUse {
                id: "tu_spawn".into(),
                name: "spawn_subagent".into(),
                input: serde_json::json!({"role": "recon", "objective": "map it"}),
            }]),
            ("end_turn", vec![ContentBlock::Text("done".into())]),
        ]);
        let ctx = make_ctx(Box::new(provider));
        let (tx, _rx) = mpsc::channel();
        run_orchestrator_async(&ctx, "Audit", vec![], tx);

        let ledger_total = {
            let l = ctx.token_ledger.lock().unwrap();
            l.total_tokens()
        };
        let profile = ctx.run_profile.lock().unwrap();
        assert_eq!(
            profile.total_tokens(),
            ledger_total,
            "profile TOTAL must reconcile with the ledger total"
        );
        // There should be an orchestrator segment in addition to the recon sub-agent.
        assert!(profile.segments.iter().any(|s| s.label == "orchestrator"));
        assert!(profile.segments.iter().any(|s| s.label == "recon"));
    }

    // -----------------------------------------------------------------------
    // Headless path runs to completion (regression guard against a ledger
    // double-lock deadlock) and persists profile.json.
    // -----------------------------------------------------------------------

    #[test]
    fn headless_orchestrator_completes_and_writes_profile() {
        let provider = MockProvider::new(vec![
            ("tool_use", vec![ContentBlock::ToolUse {
                id: "tu_spawn".into(),
                name: "spawn_subagent".into(),
                input: serde_json::json!({"role": "recon", "objective": "map it"}),
            }]),
            ("end_turn", vec![ContentBlock::Text("Done.".into())]),
        ]);
        let mut ctx = make_ctx(Box::new(provider));
        let dir = tempfile::tempdir().unwrap();
        ctx.source_root = Some(dir.path().to_str().unwrap().to_string());

        // Must return (not hang): the post-run ledger summary and the profile
        // finalizer both touch the token ledger, so a held lock would deadlock here.
        // Returning at all is the assertion (a held ledger lock would deadlock here).
        run_orchestrator(&ctx, "Audit", None, false).expect("headless run should succeed");

        let profile_path = dir.path().join(".chen").join("agent-state").join("profile.json");
        assert!(profile_path.exists(), "profile.json should be written on the headless path");
    }

    // -----------------------------------------------------------------------
    // Second sub-agent gets disambiguated label (#2)
    // -----------------------------------------------------------------------

    #[test]
    fn second_subagent_gets_indexed_label() {
        let provider = MockProvider::new(vec![
            ("end_turn", vec![ContentBlock::Text("done".into())]),
        ]);
        let ctx = make_ctx(Box::new(provider));
        let mut count = 0;
        let input1 = serde_json::json!({"role": "recon", "objective": "map it"});
        let input2 = serde_json::json!({"role": "recon", "objective": "map deeper"});

        handle_spawn_subagent(&ctx, "c1", &input1, &mut count, None);
        handle_spawn_subagent(&ctx, "c2", &input2, &mut count, None);

        let profile = ctx.run_profile.lock().unwrap();
        assert_eq!(profile.segments.len(), 2);
        assert_eq!(profile.segments[0].label, "recon");
        assert_eq!(profile.segments[1].label, "recon #2");
    }
}
