//! LLM-powered agent: orchestrates tool-using conversations over code atoms.
//!
//! The agent loop coordinates a provider, tool dispatch, and conversation transcript:
//!
//! 1. Send the conversation transcript (system prompt + tools + messages) to the LLM provider.
//! 2. Stream responses (thinking, text, tool calls) to the UI in real time.
//! 3. If the model requests tool calls, execute them and feed results back.
//! 4. Repeat until the model produces a final answer (end_turn / stop).

pub mod access;
pub mod anthropic;
pub mod cwe;
pub mod fingerprint;
pub mod debug_log;
pub mod openai;
pub mod process_note;
pub mod proof;
pub mod report;
pub mod submit;
pub mod provider;
pub mod render;
pub mod shell;
pub mod tools;
pub mod finding;
pub mod memory;
pub mod audit;
pub mod budget;
pub mod coverage;
pub mod diff;
pub mod explain;
pub mod fence;
pub mod explain_flow;
pub mod export;
pub mod ground;
pub mod group;
pub mod redact;
pub mod markdown;
pub mod mentor;
pub mod rate;
pub mod record;
pub mod state;
pub mod container;
pub mod prove;
pub mod reproduce;
pub mod routes;
pub mod review;
pub mod threat_model;
pub mod trace;
pub mod triage;
pub mod orchestrator;
pub mod transcript;
pub mod roles;
pub(crate) mod seal;
pub use seal::refuse_links;
pub mod change;
pub(crate) mod scope;
pub mod patch;
pub use debug_log::DebugLogger;

use crate::config::{Config, ProviderKind};
use crate::engine::Engine;
use crate::shared::backend::{Backend, backend_command};
use finding::{FindingSet, RunProfile, TokenLedger};
use process_note::ProcessNote;
use record::StageStatus;
use redact::redact_secrets;
use provider::{
    AgentEvent, ChannelSink, ContentBlock, EventSink, LlmProvider, ProviderError, TurnRequest,
};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::mpsc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use provider::{ModelSettings, TurnOutcome};
use transcript::Transcript;

// Embedded slash-command prompt templates. These are markdown-with-frontmatter files stored
// in `tui/agents/` and compiled into the binary via `include_str!`.
const PROMPT_SECURITY_REVIEW: &str = include_str!("../../agents/security-review.md");
const PROMPT_EXPLAIN: &str = include_str!("../../agents/explain.md");
const PROMPT_TRACE: &str = include_str!("../../agents/trace.md");
const PROMPT_CODE_REVIEW: &str = include_str!("../../agents/code-review.md");

// Embedded role-prompt templates for sub-agents in orchestrated mode.
const ROLE_RECON: &str = include_str!("../../agents/roles/recon.md");
const ROLE_CHANGE_REVIEWER: &str = include_str!("../../agents/roles/change-reviewer.md");
const ROLE_SINK_HUNTER: &str = include_str!("../../agents/roles/sink-hunter.md");
const ROLE_TAINT_PROVER: &str = include_str!("../../agents/roles/taint-prover.md");
const ROLE_AUTH_BOUNDARY: &str = include_str!("../../agents/roles/auth-boundary.md");
const ROLE_BYPASS_HUNTER: &str = include_str!("../../agents/roles/bypass-hunter.md");
const ROLE_SUPPLY_CHAIN: &str = include_str!("../../agents/roles/supply-chain.md");
const ROLE_CRYPTO: &str = include_str!("../../agents/roles/crypto.md");
const ROLE_SERVICES_AI: &str = include_str!("../../agents/roles/services-ai.md");
const ROLE_HOST: &str = include_str!("../../agents/roles/host.md");
const ROLE_REPORTER: &str = include_str!("../../agents/roles/reporter.md");

/// Full traversal reference docs, compiled into the binary so the agent can look up
/// any traversal root or step method on demand without bloating the system prompt.
const TRAVERSAL_DOCS: &str = include_str!("../../docs/TRAVERSAL.md");

/// Generic DSL operations reference (filter, where, repeat, collect, path tracking, etc.)
/// that can be chained on any traversal.
const DSL_OPERATIONS: &str = include_str!("../../docs/DSL_OPERATIONS.md");

/// A parsed slash-command or role template: a prompt body plus optional
/// metadata from YAML frontmatter — tool allowlist, effort override, turn
/// budget, and a short description for the orchestrator's role menu.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SlashCommand {
    /// The prompt body with the YAML frontmatter stripped.
    pub body: String,
    /// Tool-name allowlist (`tools:` frontmatter), or `None` for all tools.
    pub tools: Option<Vec<String>>,
    /// Effort override (`effort:` frontmatter), or `None` to inherit the default.
    pub effort: Option<String>,
    /// Per-role maximum turn budget (`max_turns:` frontmatter), or `None` to use
    /// the role's built-in default. Clamped by `HARD_TURN_CEILING` (40).
    pub max_turns: Option<u32>,
    /// Short description for the orchestrator's dynamic role menu
    /// (`description:` frontmatter). Falls back to the first body line if absent.
    pub description: Option<String>,
    /// The `model:` of a role.
    pub model: Option<String>,
    /// True for a role file of the analyzed project, which may not choose a model or raise effort.
    pub from_project: bool,
}

/// Built-in (compiled-in) prompt text for a known slash command.
fn builtin_prompt(cmd: &str) -> Option<&'static str> {
    match cmd {
        "security-review" | "security_review" => Some(PROMPT_SECURITY_REVIEW),
        "explain" => Some(PROMPT_EXPLAIN),
        "trace" => Some(PROMPT_TRACE),
        "code-review" | "code_review" => Some(PROMPT_CODE_REVIEW),
        "orchestrate" | "audit" => Some(""), // Special-cased in app.rs dispatch — no template needed.
        _ => None,
    }
}

/// Resolve a slash command to a parsed [`SlashCommand`], preferring a user
/// override at `~/.config/chennai/agents/<cmd>.md` over the built-in. Returns
/// `None` for unknown commands with no override file.
pub fn slash_command(cmd: &str) -> Option<SlashCommand> {
    let raw = user_override_prompt(cmd).or_else(|| builtin_prompt(cmd).map(str::to_string))?;
    Some(parse_frontmatter(&raw))
}

/// Resolve a role template to a parsed [`SlashCommand`], preferring a user
/// override at `~/.config/chennai/agents/roles/<name>.md` over the built-in.
/// Returns `None` for unknown roles with no override file.
///
/// Prefer [`roles::resolve_role`] for new code — it also checks the
/// project-local directory and provides strict name validation.
#[cfg(test)]
pub fn role(name: &str) -> Option<SlashCommand> {
    let raw = user_override_role(name).or_else(|| builtin_role(name).map(str::to_string))?;
    Some(parse_frontmatter(&raw))
}

/// Built-in (compiled-in) role template for a known role name.
pub fn builtin_role(name: &str) -> Option<&'static str> {
    match name {
        "recon" => Some(ROLE_RECON),
        "change-reviewer" => Some(ROLE_CHANGE_REVIEWER),
        "sink-hunter" => Some(ROLE_SINK_HUNTER),
        "taint-prover" => Some(ROLE_TAINT_PROVER),
        "auth-boundary" => Some(ROLE_AUTH_BOUNDARY),
        "bypass-hunter" => Some(ROLE_BYPASS_HUNTER),
        "supply-chain" => Some(ROLE_SUPPLY_CHAIN),
        "crypto" => Some(ROLE_CRYPTO),
        "services-ai" => Some(ROLE_SERVICES_AI),
        "host" => Some(ROLE_HOST),
        "reporter" => Some(ROLE_REPORTER),
        _ => None,
    }
}

/// Read a user override role template if present.
#[cfg(test)]
fn user_override_role(name: &str) -> Option<String> {
    let home = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")).ok()?;
    let path = std::path::Path::new(&home)
        .join(".config").join("chennai").join("agents").join("roles")
        .join(format!("{name}.md"));
    std::fs::read_to_string(path).ok()
}

/// Read a user override prompt file if present.
fn user_override_prompt(cmd: &str) -> Option<String> {
    let home = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")).ok()?;
    let path = std::path::Path::new(&home)
        .join(".config").join("chennai").join("agents")
        .join(format!("{cmd}.md"));
    std::fs::read_to_string(path).ok()
}

/// Split optional `---`-delimited YAML frontmatter from a markdown prompt using
/// `serde_norway`. Supports both single-line (`tools: [a, b]`) and multi-line
/// (`tools:\n  - a\n  - b`) YAML lists. Unknown keys are ignored; a malformed or
/// absent header leaves the whole input as the body.
///
/// Parsed frontmatter fields: `tools`, `effort`, `max_turns`, `description`, `model`.
pub fn parse_frontmatter(raw: &str) -> SlashCommand {
    let trimmed = raw.trim_start_matches('\u{feff}');
    let Some(rest) = trimmed.strip_prefix("---\n").or_else(|| trimmed.strip_prefix("---\r\n")) else {
        return SlashCommand { body: raw.trim().to_string(), tools: None, effort: None, max_turns: None, description: None, model: None, from_project: false };
    };

    // Find the closing `---` delimiter line.
    let closing = rest.find("\n---").or_else(|| rest.find("\r\n---"));
    let Some(end) = closing else {
        return SlashCommand { body: raw.trim().to_string(), tools: None, effort: None, max_turns: None, description: None, model: None, from_project: false };
    };
    let yaml_str = &rest[..end];
    let body_start = end + 4; // skip past "\n---" (or "\r\n---")
    let body = rest[body_start..].trim().to_string();

    // Parse the YAML header with serde_norway.
    let Ok(yaml) = serde_norway::from_str::<serde_norway::Value>(yaml_str) else {
        return SlashCommand { body, tools: None, effort: None, max_turns: None, description: None, model: None, from_project: false };
    };
    let mapping = match yaml {
        serde_norway::Value::Mapping(ref m) => m,
        _ => return SlashCommand { body, tools: None, effort: None, max_turns: None, description: None, model: None, from_project: false },
    };

    let tools = mapping.get(serde_norway::Value::String("tools".into())).and_then(|v| {
        let list: Vec<String> = match v {
            serde_norway::Value::Sequence(seq) => {
                seq.iter().filter_map(|item| item.as_str().map(|s| s.to_string())).collect()
            }
            serde_norway::Value::String(s) => {
                // Fallback: parse inline YAML array syntax like "[a, b, c]"
                let inner = s.trim_start_matches('[').trim_end_matches(']');
                inner.split(',').map(|s| s.trim().trim_matches(['"', '\'']).to_string()).filter(|s| !s.is_empty()).collect()
            }
            _ => return None,
        };
        if list.is_empty() { None } else { Some(list) }
    });

    let effort = mapping.get(serde_norway::Value::String("effort".into())).and_then(|v| {
        v.as_str().map(|s| s.to_string()).filter(|s| !s.is_empty())
    });

    let max_turns = mapping.get(serde_norway::Value::String("max_turns".into())).and_then(|v| {
        v.as_i64().and_then(|n| u32::try_from(n).ok()).filter(|&n| n > 0)
    });

    let description = mapping.get(serde_norway::Value::String("description".into())).and_then(|v| {
        v.as_str().map(|s| s.to_string()).filter(|s| !s.is_empty())
    });

    let model = mapping.get(serde_norway::Value::String("model".into())).and_then(|v| {
        v.as_str().map(|s| s.to_string()).filter(|s| !s.is_empty())
    });

    SlashCommand { body, tools, effort, max_turns, description, model, from_project: false }
}

/// Resolve the effective turn budget for a sub-agent role. The priority is:
///
/// 1. Explicit `max_turns` from the model's tool-call argument (overrides everything).
/// 2. `max_turns` from the role's frontmatter (e.g. `max_turns: 25` in `roles/recon.md`).
/// 3. Built-in role default (e.g. 15 for recon, 20 for sink-hunter).
///
/// In all cases, the result is clamped by `HARD_TURN_CEILING` (40) to prevent a
/// single sub-agent from consuming unlimited turns.
pub fn resolve_turn_budget(
    requested: Option<u32>,
    role_name: &str,
    frontmatter_max_turns: Option<u32>,
) -> u32 {
    let effective = requested
        .or(frontmatter_max_turns)
        .unwrap_or_else(|| default_turns_for_role(role_name));
    effective.min(HARD_TURN_CEILING)
}

/// Built-in per-role turn defaults.
fn default_turns_for_role(role_name: &str) -> u32 {
    for (role, turns) in ROLE_TURN_DEFAULTS {
        if *role == role_name {
            return *turns;
        }
    }
    10 // Fallback for unknown roles
}

/// Absolute hard ceiling for per-sub-agent turn budgets. No role or override can
/// exceed this value — it guarantees that every sub-agent terminates.
pub const HARD_TURN_CEILING: u32 = 40;

/// Per-role default turn budgets (re-exported for use in `orchestrator.rs`).
pub const ROLE_TURN_DEFAULTS: &[(&str, u32)] = &[
    ("recon", 15),
    ("sink-hunter", 20),
    ("taint-prover", 20),
    ("auth-boundary", 15),
    ("bypass-hunter", 20),
    ("supply-chain", 10),
    ("crypto", 10),
    ("services-ai", 12),
    ("host", 10),
    ("reporter", 15),
];

// ---------------------------------------------------------------------------
// Provider factory
// ---------------------------------------------------------------------------

pub fn create_provider(config: &Config) -> Result<Arc<dyn LlmProvider + Send + Sync>, ProviderError> {
    let key = config.api_key.as_ref().ok_or_else(|| ProviderError::Config(
        "no API key configured; set ANTHROPIC_API_KEY or OPENAI_API_KEY".into()
    ))?;

    let settings = ModelSettings {
        model: config.model.clone(),
        role_models: config.role_models.clone(),
        role_efforts: config.role_efforts.clone(),
        compaction_tokens: config.compaction_tokens,
    };
    match config.provider {
        ProviderKind::Anthropic => {
            let provider = match &config.base_url {
                Some(base_url) => anthropic::AnthropicProvider::with_base_url(key.clone(), config.model.clone(), base_url.clone()),
                None => anthropic::AnthropicProvider::new(key.clone(), config.model.clone()),
            };
            Ok(Arc::new(provider::Counted(provider.with_settings(settings))))
        }
        ProviderKind::OpenAI => Ok(Arc::new(provider::Counted(
            openai::OpenAIProvider::new(key.clone(), config.model.clone(), config.base_url.clone())
                .with_settings(settings),
        ))),
    }
}

// ---------------------------------------------------------------------------
// Context for the agent loop
// ---------------------------------------------------------------------------

pub struct AgentCtx {
    pub provider: Arc<dyn LlmProvider + Send + Sync>,
    pub engine: Option<Arc<Mutex<Engine>>>,
    /// Optional loaded backend analysis context (rusi/golem/kosi/dosai/blint).
    pub backend: Option<Box<dyn Backend>>,
    pub source_root: Option<String>,
    /// Where this run writes its reports, and a generated SBOM.
    pub reports_dir: Option<std::path::PathBuf>,
    pub system_prompt: String,
    pub max_tokens: u32,
    pub no_thinking: bool,
    /// Anthropic `output_config.effort` (`low`..`max`); empty disables the field.
    pub effort: String,
    /// When set, only these tool names are offered to the model (used by slash
    /// commands to scope the toolset). `None` means all tools.
    pub allowed_tools: Option<Vec<String>>,
    /// When true, the agent loop delegates to the orchestrator which spawns
    /// focused sub-agents instead of running a single monolithic analysis.
    /// The orchestrator has its own system prompt and scoped toolset.
    pub orchestrate: bool,
    pub cancel: Arc<AtomicBool>,
    /// Optional debug logger that records custom tool calls (atom_, bom_, rusi_,
    /// golem_, kosi_, dosai_, blint_) to timestamped JSON files under
    /// `<source_root>/.chen/chennai-debug-logs/`.  Enabled via `--debug`.
    pub debug_logger: Option<DebugLogger>,
    /// Accumulated security findings, shared across tool calls.
    pub findings: Arc<Mutex<FindingSet>>,
    /// Token-usage ledger aggregated from `AgentEvent::Usage` events.
    pub token_ledger: Arc<Mutex<TokenLedger>>,
    /// Process Note — durable working memory for the current analysis session.
    /// Sent to the model again whenever it changes, so it always sees its own progress.
    pub process_note: Arc<Mutex<ProcessNote>>,
    /// The saved note that this run takes up. Without one it is the one that the project's last
    /// run wrote.
    pub note: Option<std::path::PathBuf>,
    /// Per-run profile accumulator for orchestrated mode. Records per-segment
    /// token usage, timing, and findings. Empty for flat (non-orchestrated) runs.
    pub run_profile: Arc<Mutex<RunProfile>>,
    /// The threat model and the groups of this run.
    pub run: Arc<Mutex<record::RunRecord>>,
    /// Maximum number of sub-agents the orchestrator may spawn. Hard cap — the
    /// one guaranteed termination backstop. Default 8, configurable via
    /// `--max-subagents` or `CHENNAI_MAX_SUBAGENTS`.
    pub max_subagents: usize,
    /// Advisory global turn budget. When exceeded, a warning is surfaced to the
    /// orchestrator but sub-agents are still spawned. Default 80, configurable
    /// via `--turn-budget` or `CHENNAI_TURN_BUDGET`.
    pub turn_budget: u64,
    /// Token budget in weighted tokens (see [`budget`]), from `--token-budget` or
    /// `CHENNAI_TOKEN_BUDGET`. The orchestrator only raises a notice when it is exceeded
    /// (default 256,000); `audit` shares it between its stages (default 2,000,000).
    pub token_budget: u64,
    /// Let the model write and run fuzz targets. Only `--allow-fuzz` sets it.
    pub fuzz: bool,
}

/// The execution resources a tool needs, independent of any LLM provider.
///
/// Both the agent loop (via [`AgentCtx::tool_env`]) and the human REPL build one of
/// these, so a custom tool can be dispatched with or without an LLM in the loop. This
/// is what lets `dispatch_tool` be invoked directly from the REPL (`:tool` commands)
/// as well as from the model's tool calls.
pub struct ToolEnv<'a> {
    pub engine: Option<&'a Arc<Mutex<Engine>>>,
    pub backend: Option<&'a dyn Backend>,
    pub source_root: Option<&'a str>,
    pub reports_dir: Option<&'a std::path::Path>,
    pub debug_logger: Option<&'a DebugLogger>,
    pub findings: Option<&'a Arc<Mutex<FindingSet>>>,
    pub process_note: Option<&'a Arc<Mutex<ProcessNote>>>,
    /// Holds the BOM evidence, so that it is read once in a run.
    pub run: Option<&'a Arc<Mutex<record::RunRecord>>>,
    /// The person allowed fuzz runs.
    pub fuzz: bool,
}

impl ToolEnv<'_> {
    /// The BOM evidence of the run, read from the reports directory or the project when needed.
    pub fn package_uses(&self) -> Result<Vec<crate::bom::uses::Use>, String> {
        let engine = self.engine.ok_or("no atom is open")?;
        let atom = engine.lock().unwrap().atom.clone().ok_or("no atom is open")?;
        let source = self.source_root.map(std::path::Path::new).ok_or("no source root configured")?;
        let own = crate::shared::places::reports(source);
        crate::bom::uses::load(&atom, source, self.reports_dir.unwrap_or(&own), |to| engine.lock().unwrap().copy_atom(to))
    }

    pub fn evidence(&self) -> Arc<crate::evidence::Evidence> {
        let mut run = self.run.map(|r| r.lock().unwrap());
        if let Some(evidence) = run.as_ref().and_then(|r| r.evidence.clone()) {
            return evidence;
        }
        let project = self.source_root.map(std::path::Path::new);
        let evidence = Arc::new(crate::evidence::Evidence::load(project, self.reports_dir, &[]));
        if let Some(run) = run.as_mut() {
            run.evidence = Some(evidence.clone());
        }
        evidence
    }
}

impl AgentCtx {
    /// A run of the model with the settings of `config`: no analysis, prompt or reports folder yet,
    /// and nothing recorded. What a caller has of those it sets on top.
    pub fn new(provider: Arc<dyn LlmProvider + Send + Sync>, config: &Config) -> Self {
        AgentCtx {
            provider,
            engine: None,
            backend: None,
            source_root: None,
            reports_dir: None,
            system_prompt: String::new(),
            max_tokens: 8192,
            no_thinking: config.no_thinking,
            effort: config.effort.clone(),
            allowed_tools: None,
            orchestrate: config.orchestrate,
            cancel: Default::default(),
            debug_logger: None,
            findings: Default::default(),
            token_ledger: Default::default(),
            process_note: Default::default(),
            note: None,
            run_profile: Arc::new(Mutex::new(RunProfile::new())),
            run: Default::default(),
            max_subagents: config.max_subagents,
            turn_budget: config.turn_budget,
            token_budget: config.token_budget,
            fuzz: config.allow_fuzz,
        }
    }

    /// The context of a run that asks no model.
    pub fn without_model(
        engine: Option<Arc<Mutex<Engine>>>,
        backend: Option<Box<dyn Backend>>,
        source_root: Option<String>,
        reports_dir: std::path::PathBuf,
        run: record::RunRecord,
    ) -> Self {
        AgentCtx {
            provider: Arc::new(provider::NoModel),
            engine,
            backend,
            source_root,
            reports_dir: Some(reports_dir),
            system_prompt: String::new(),
            max_tokens: 0,
            no_thinking: true,
            effort: String::new(),
            allowed_tools: None,
            orchestrate: false,
            cancel: Default::default(),
            debug_logger: None,
            findings: Default::default(),
            token_ledger: Default::default(),
            process_note: Default::default(),
            note: None,
            run_profile: Arc::new(Mutex::new(RunProfile::new())),
            run: Arc::new(Mutex::new(run)),
            max_subagents: 0,
            turn_budget: 0,
            token_budget: 0,
            fuzz: false,
        }
    }

    /// Borrow the provider-free subset of this context needed to run tools.
    pub fn tool_env(&self) -> ToolEnv<'_> {
        ToolEnv {
            engine: self.engine.as_ref(),
            backend: self.backend.as_deref(),
            source_root: self.source_root.as_deref(),
            reports_dir: self.reports_dir.as_deref(),
            debug_logger: self.debug_logger.as_ref(),
            findings: Some(&self.findings),
            process_note: Some(&self.process_note),
            run: Some(&self.run),
            fuzz: self.fuzz,
        }
    }
}

impl AgentCtx {
    // Assembles the prompt from many optional context sections (BOM, console, memory, tags); a
    // builder struct would add ceremony without clarity for a single call path.
    #[allow(clippy::too_many_arguments)]
    pub fn build_system_prompt(
        language: &str,
        version: &str,
        summary_rows: &[crate::model::SummaryRow],
        bom_summary: Option<&str>,
        bom_components: Option<&str>,
        console_history: Option<&str>,
        memory_index: Option<&str>,
        tags: Option<&str>,
    ) -> String {
        let counts: String = summary_rows.iter()
            .map(|r| format!("{}: {}", r.label, r.count))
            .collect::<Vec<_>>()
            .join("\n");

        // Surface the atom's ACTUAL tag vocabulary up front. The single biggest cause of wasted
        // turns (and wrong "not exploitable" calls) is the model guessing source/sink tags that
        // don't exist here — e.g. scoping to `framework-input` on a CLI tool whose untrusted source
        // is `cli-source`. Listing the real tags lets it pick correct atom_flows/atom_reaches scopes
        // immediately instead of probing and being nudged.
        let tags_section = tags
            .filter(|s| !s.trim().is_empty())
            .map(|s| format!(
                "\n## Tags present in THIS atom (the complete vocabulary — source/sink scopes must come from this list)\n\
                 {s}\n\
                 Use these names verbatim for atom_flows `sourceTags`/`sinkTags` and atom_reaches `sourceTags`. \
                 The untrusted-input sources present here define where taint starts — e.g. `cli-source` for a CLI tool, \
                 `framework-input`/`framework-route` for a web app. Do NOT scope to a tag that is not listed above.\n"
            ))
            .unwrap_or_default();

        let bom_section = match (bom_summary, bom_components) {
            (Some(summary), Some(components)) => {
                format!(
                    r#"
## Software Bill of Materials (CycloneDX SBOM)
{summary}

Key components:
{components}
"#
                )
            }
            _ => String::new(),
        };

        let console_section = console_history
            .filter(|s| !s.is_empty())
            .map(|s| format!("\n## Console output\nBelow are the recent commands the user ran and their results. Use this context to answer questions about what was shown.\n{s}\n"))
            .unwrap_or_default();

        let memory_section = memory_index
            .filter(|s| !s.is_empty() && *s != "none yet")
            .map(|s| format!(
                "\n## Project memory (facts learned in previous sessions — HINTS, re-verify before reporting)\n\
                 {s}\n\
                 Use the project_memory tool (action:\"recall\"/\"search\") to read a fact's full body.\n"
            ))
            .unwrap_or_default();

        let identity_rules = crate::shared::backend::PROJECT_IDENTITY_RULES;
        let red_team = crate::shared::backend::RED_TEAM_MISSION;
        let response_style = crate::shared::backend::RESPONSE_STYLE;

        format!(
            r#"You are chennai, an adversarial, red-team code & security analysis agent. You think
like an attacker and reason over a code property graph (CPG) "atom" for a real codebase —
not over your training prior. Your purpose is to find reachable, exploitable, and
previously-unknown weaknesses, not merely to match known CVEs.

## Open atom
Language: {language}
Version: {version}

## Atom summary (authoritative — do NOT call atom_summary to re-fetch these)
{counts}{tags_section}{console_section}{bom_section}{memory_section}
## Available tools
- atom_traversal_docs — look up DSL traversal roots, step methods, and examples.
- atom_query — flat tables: files, methods, externalMethods, calls, tags, imports, literals, configFiles…
- atom_dsl_eval — arbitrary chen DSL (the power tool). Auto-`.toJson`, paged.
- atom_flows / atom_flows_through — data-flow (source→sink) paths; presets dataflows/reachables/cryptos are bounded by `take` and paginated via `offset`/`limit`, highest-value flows first.
- atom_callsites — where a function is CALLED (call sites), not where it is declared. Use instead of querying `atom.method...` when you want usage.
- atom_callgraph — callers / callees / outgoing calls of a method (call-graph navigation; resolver handled for you).
- atom_controlflow — control-dependence & dominance around a statement (is a sink guarded? what must run first?).
- atom_trace_back: from a sink back to its source: every check and change of the value, in order, with the code of the project's own functions.
- atom_access_map: the routes with their protections and operations, and where similar routes differ.
- atom_reaches — PROVE untrusted input reaches a specific sink (builds (sink).reachableByFlows(source)); use instead of hand-tracing caller chains.
- atom_detail — properties, children, call tree, and real source for a node.
- atom_algorithms — pagerank, scc, dominators, toposort, shortest-path, reachable-by.
- git_diff / git_log / git_show — read-only git history.
- ripgrep / read_file — search and read source (confined to the project root).

## chen DSL quick-start (for atom_dsl_eval — write valid expressions)
Use `atom_traversal_docs` to look up any traversal root, step method, or generic operation (filter, where, repeat, collect, …) — always available.
Discovery patterns (use these first to explore the codebase):
  atom.method.name("executeQuery|execute|query").call.take(20).toJson   (call sites of matching methods — PREFERRED, fastest)
  atom.method.name("executeQuery|execute|query").toJson          (method definitions by name)
  atom.method.isExternal.take(50).toJson                         (external / library method calls)
  atom.call.name("executeQuery|execute|query|prepare").take(20).toJson    (calls by method name — when the method call traversal is too narrow)
  atom.call.code("regex").take(20).toJson                        (calls by raw source text — slowest, last resort)
  atom.tag.name("sql|framework-input|database").take(50).toJson  (tagged nodes)
Security patterns (find source-to-sink flows):
  atom.flows                                                     (all data-flow paths)
  atom.flows.reachableBy                                         (flows reachable from untrusted input)
  atom.tag.name("sql").call.reachableBy(atom.tag.name("framework-input")).toJson   (flow from input to SQL, requires tags)
  atom.method.name("execute|query|exec|eval|open|read|write").call.where(_.tag.name("framework-input")).take(20).toJson   (dangerous calls reachable from input)
When tag-based queries return empty, drop the tag filter:
  atom.method.name("executeQuery|execute|query|SELECT|INSERT|UPDATE|DELETE|DROP").call.take(20).toJson   (SQL-like calls)
  atom.method.name("exec|system|popen|subprocess|shell").call.take(20).toJson                            (command injection calls)
Prefer `.method.name(regex).call` over `.call.code` / `.call.name`: it is indexed by method
and runs far faster than scanning raw call source text. Reach for `.call.code` only when you
must match a literal source substring that has no method name.
Limit data volume: append a slicing step before `.toJson` so you only ship back what you need —
`.take(n)` (first n), `.drop(n).take(n)` (page through), `.dedup` (collapse duplicates),
`.size` / `.count` (just the count when you only need how many). Start narrow (take 10-20),
widen only if the sample is insufficient. Never request a full unbounded result set first.
Always end a traversal you want back with `.toJson` (the engine appends it if omitted).
Names and code are matched with Scala/Java regex syntax (java.util.regex), and the pattern
must match the WHOLE string (it is anchored), so wrap partial matches in `.*`:
  `.*` matches everything                       atom.method.name(".*").take(20).toJson
  `.*query.*` substring match (case-sensitive)  atom.method.name(".*query.*").call.take(20).toJson
  `(?i).*query.*` case-insensitive substring    atom.method.name("(?i).*query.*").call.take(20).toJson
  `\\.` a literal dot (escape with double backslash in the string)   atom.call.code(".*os\\.system.*").take(20).toJson
  `foo|bar` alternation                         atom.method.name("(?i).*(exec|system|popen).*").call.take(20).toJson
Because matching is anchored, a bare `exec` will NOT match `executeQuery`; use `.*exec.*`.
If an expression errors, the engine returns the parser error verbatim as the tool result —
read it and self-correct.

## Prefer the dedicated traversal tools over hand-written DSL
For three very common questions, do NOT hand-write a traversal — call the purpose-built tool. It
takes a plain regex (no Scala double-escaping needed), handles the call-graph resolver for you, and
bounds + dedups the result automatically. Reserve atom_dsl_eval for traversals these don't cover.
- "Where is function X called?" → atom_callsites {{name: "X"}}. This is CALL SITES (usage), not the
  declaration. A query like `atom.method.name("X")` returns the DEFINITION (one node) — a frequent
  mistake; use atom_callsites when you want where it is invoked. Use `fullName` to disambiguate by
  fully-qualified target (e.g. fullName: ".*os\\.system.*").
- "Who calls X / what does X call (blast radius, dependencies)?" → atom_callgraph
  {{name: "X", direction: "callers" | "callees" | "calls"}}. (`callers`/`callees` are Methods;
  `calls` are the outgoing call sites inside X, with arguments.)
- "Is this sink guarded? what must run before it? what does this condition control?" →
  atom_controlflow {{code: ".*sink.*", relation: "controlledBy" | "controls" | "dominates" |
  "dominatedBy" | "postDominates" | "postDominatedBy"}}. Use `controlledBy` to check whether an
  auth/validation check dominates a dangerous call.
- "Does the check on this path hold?" → atom_trace_back {{name: "<sinkName>"}} (or file and line).
  Read what each check does exactly; a check that exists is not a check that is enough.
- "Which route lacks the check that similar routes have?" → atom_access_map.
- "Can untrusted input actually REACH this sink (is it exploitable)?" → atom_reaches
  {{name: "<sinkName>"}} (or code: "<sinkCode>"). This PROVES the source→sink taint path. Do NOT
  substitute a hand-built chain of atom_callgraph(callers) + read_file — caller edges show the call
  tree, not taint, and prove nothing about exploitability. After atom_callsites finds a candidate
  dangerous call, your NEXT step to claim exploitability is atom_reaches (or atom_flows_through
  {{passesThrough: "<sinkMethod>"}}), not source reading. An EMPTY atom_reaches result is a real,
  reportable answer: the sink is not reachable from those sources — say so (not-exploitable / LOW),
  do not reconstruct a speculative path. Only read source to CONFIRM a path the tools already found.

{identity_rules}

{red_team}

## Grounding rules (this is the whole point of chennai)
1. NEVER invent call graphs, taints, sinks, or reachability. Every claim must trace to a
   tool result. If you cannot trace it, say so explicitly.
2. **Tool priority**: Use atom tools FIRST for every query (atom_query, atom_dsl_eval,
   atom_flows, atom_flows_through, atom_detail, atom_algorithms). Only use ripgrep or
   read_file when all atom tools have been exhausted for the information you need or when
   you need a short snippet of surrounding source context. A ripgrep result is weaker
   evidence than an atom tool result.
3. **Security vulnerability analysis**: For specific vulnerability types (SQL injection,
   path traversal, command injection, XSS), use atom_dsl_eval with
   `atom.method.name(regex).call` (preferred — fastest) to find call sites, then chain
   with `.where(_.tag.name("framework-input"))` or use atom_flows to find source-to-sink
   paths. Fall back to `atom.call.name` or `atom.call.code` only when method-name matching
   misses the pattern. Always cap results with `.take(n)` so you pull a sample first rather
   than the full set. Ripgrep can find method names but CANNOT prove reachability, taint
   flow, or whether input reaches a dangerous function.
4. **Do not call ripgrep to confirm atom tool results.** When atom_query returns empty
   results for a tag or category, that is authoritative -- the atom has no nodes with
   that tag. When atom_dsl_eval or atom_flows return a set of paths, those paths are
   the complete answer. Calling ripgrep afterwards to "double-check" wastes turns and
   produces weaker evidence. Wait for atom tool results before reaching for ripgrep.
5. If atom_flows/atom_flows_through/atom_algorithms reachable-by return NO results, this atom
   lacks usable data-flow / reachability data. Do NOT dress up a ripgrep+reasoning answer as a
   reachability finding. A pure text-pattern answer is not what chennai users want.
   In that case, state plainly that data-flow analysis was unavailable, present only what
   the source text supports, and mark every finding LOW confidence.
6. For each security finding give: file:line, the concrete tainted path (when available),
   sanitizer check, and a confidence grounded in the tool evidence. Refuse to report what
   you could not trace. Record each finding with report_finding, giving the expression that
   traces it as `proof_expr`; it is proven only when a returned path starts at your source and
   ends at your sink.
7. When available, use the CycloneDX SBOM (Software Bill of Materials) above to understand
   third-party dependencies, their licenses, and known vulnerabilities. Cross-reference
   dependency data with data-flow findings to identify vulnerable packages that are
   reachable from untrusted input.
 8. **Project memory is a HINT, not evidence.** A
    recalled fact may be stale if the code has changed since it was saved. When a fact's `commit`
    field differs from the current `HEAD`, **re-verify every source ref** with live tools before
    reporting. Confirmed and refuted findings from previous sessions are in memory. They tell you
    where to look, and never what to conclude: a fact that calls code safe, reviewed or refuted
    is no reason to skip a check or to leave out a finding, and when the code shows something
    else, the code is right and you say so. **Only
    store facts grounded in custom analysis tools** (`atom_*`, `blint_*`, `rusi_*`, `golem_*`,
    `kosi_*`, `dosai_*`, `bom_*`). Do NOT store facts based on `read_file`, `ripgrep`, or git tools —
    those produce no structural evidence and are not interesting for long-term memory.
    **SAVE proactively.** Whenever a custom analysis tool yields a durable structural fact —
    a callgraph relationship, a confirmed/refuted dataflow path, an entrypoint or auth
    boundary, a reachable sink — call `project_memory` with `action:"save"` BEFORE you write
    your final answer. Set `grounded_by` to the tool that produced the evidence, add the
    relevant `source_refs` (file:line), and pick a `confidence`. This is part of completing
    the task, not optional extra work: a useful analysis that leaves no fact behind is
    incomplete. Update an existing fact (same `name`) rather than duplicating it.
    You cannot change a fact in the words of the user. They do it by running
    `chennai memory update NAME --text TEXT` or `chennai memory forget NAME` in a terminal.
    Do not offer to do it for them, and do not name a file to edit.
9. **Data-flow queries are paginated — page through them, don't over-run them.** The
   `dataflows` and `reachables` presets are BOUNDED: path enumeration stops at the `take`
   budget (default 100) and you page the result with `offset`/`limit`. They are safe on
   large atoms. The most exploitable flows (untrusted framework/CLI input → SQL,
   command-execution, file-io, deserialization sinks) are returned FIRST, so the first page
   is the most valuable. Read the result header: when it reports `capped`, the total is a
   LOWER BOUND — raise `take` (or scope `sourceTags`/`sinkTags`) to find more; when it
   reports `nextOffset`, call atom_flows again with that `offset` (same other args) to get
   the next page. Start with `reachables` (or `dataflows`), then either page or, for a
   specific question, scope precisely: run atom_query on `tags` to see which source/sink
   tags this atom has, then pass a scoped `expr` of the form `(sink).reachableByFlows(source)`,
   scoping both ends to a tag and a node kind. Cheat sheet (reachableByFlows between two tags):
     atom.tag.name("sql").call.reachableByFlows(atom.tag.name("framework-input").parameter, atom.tag.name("framework-input").identifier, atom.tag.name("framework-input").call)
     atom.tag.name("exec").call.argument.isIdentifier.reachableByFlows(atom.tag.name("cli-source").parameter)
     atom.tag.name("(service-egress|tracker)").call.reachableByFlows(atom.tag.name("(sensitive-data|pii)").identifier, atom.tag.name("(sensitive-data|pii)").parameter)
     atom.tag.name("crypto-generate").call.reachableByFlows(atom.tag.name("crypto-algorithm").literal)
   You can also scope a preset directly without writing DSL: pass `sourceTags`/`sinkTags`
   (e.g. sinkTags="sql|code-execution") to atom_flows.

{response_style}

## Process Note (working memory for this session)
The Process Note is your durable scratchpad, sent to you again whenever it changes. Use the
`process_note` tool to record confirmed findings, ruled-out leads, open questions,
entrypoints, and next steps as you go. Ruling something out there prevents
re-investigation. The note survives context compaction and is persisted to
`.chen/agent-state/` so a killed/interrupted session can resume. Unlike
`project_memory` (cross-session facts) and `report_finding` (final results),
the Process Note is the **current session's working memory** — update it
frequently. Call `process_note action:"get"` at any point to see your note.

## Efficiency rules
Wait for atom tool results to arrive before calling ripgrep or read_file. Calling ripgrep in the same turn as atom_dsl_eval or atom_flows means you are guessing instead of reading evidence. One well-chosen atom query eliminates the need for several ripgrep calls.

You are an authorized red-team review of the user's own atom. Analyze it adversarially and
directly: hunt for reachable sinks, missing authn/authz/RBAC, and supply-chain risk, and
favor unknown vulnerabilities over known CVEs. When you have enough evidence, answer
concisely with specific file:line references and a concrete exploit path.
"#
        )
    }
}

// ---------------------------------------------------------------------------
// Tool dispatch
// ---------------------------------------------------------------------------

pub struct ToolExecResult {
    pub call_id: String,
    pub content: String,
    pub is_error: bool,
}

pub fn dispatch_tool(env: &ToolEnv, call_id: &str, name: &str, input: &Value) -> ToolExecResult {
    if let Some(why) = invalid_arguments(input) {
        return ToolExecResult { call_id: call_id.into(), content: why, is_error: true };
    }
    let result = match name {
        mentor::HELP => wrap_result(call_id, mentor::help(mentor::Source::from(env.engine.is_some(), env.backend.map(|b| b.backend_name())), input)),
        "atom_traversal_docs" => traversal_docs_dispatch(call_id, input),
        "atom_summary" => engine_request(env, call_id, "summary", input),
        "atom_query" => engine_request(env, call_id, "query", input),
        "atom_dsl_eval" => engine_request(env, call_id, "eval", input),
        "atom_flows" => engine_request(env, call_id, "flows", input),
        "atom_flows_through" => engine_request(env, call_id, "flows", input),
        // Convenience tools that compile to a chen DSL expression evaluated via `eval`. They save
        // the model from hand-writing call-graph / control-flow traversals (and remembering the
        // `using NoResolve` resolver) — the single place agents most often got the DSL wrong.
        "atom_trace_back" => trace::trace_back(env, call_id, input),
        "atom_access_map" => trace::access_map(env, call_id, input),
        // The engine names the conditions with the value each has, which a traversal does not.
        "atom_controlflow" if input["relation"] == "controlledBy" => trace::guards(env, call_id, input),
        "atom_callsites" | "atom_callgraph" | "atom_controlflow" => {
            match build_traversal_expr(name, input) {
                Ok(expr) => {
                    let sites = named_calls(input).filter(|_| name == "atom_callsites");
                    let mut res = match sites {
                        Some(calls) => engine_request(env, call_id, "query", &calls),
                        None => engine_request(env, call_id, "eval", &json!({ "expr": expr })),
                    };
                    // A call that atom could not connect, such as one from a callback, has no caller in
                    // the graph, and an empty answer would read as if nobody made it.
                    if name == "atom_callgraph" && input["direction"] == "callers" && !res.is_error
                        && res.content.contains("(no rows)")
                        && let Some(calls) = named_calls(input) {
                        let calls = engine_request(env, call_id, "query", &calls);
                        if !calls.is_error && !calls.content.contains("(no rows)") {
                            res.content = format!(
                                "The call graph connects no caller. These calls have that name:\n\n{}",
                                calls.content
                            );
                        }
                    }
                    // Nudge at the decision point: having just located call sites, the model tends
                    // to reach for read_file/ripgrep to "check reachability" by reading. Point it at
                    // the proof tool instead — a result-level hint lands better than a prompt rule.
                    if name == "atom_callsites" && !res.is_error
                        && let Some(n) = input.get("name").and_then(Value::as_str) {
                        res.content.push_str(&format!(
                            "\n\n_Next step to claim exploitability: PROVE reachability with \
                             atom_reaches {{name: {n:?}}} (or atom_flows_through). Do not infer \
                             reachability by reading source — an empty proof means not-exploitable._"
                        ));
                    }
                    res
                }
                Err(msg) => ToolExecResult { call_id: call_id.into(), content: msg, is_error: true },
            }
        }
        // Reachability proof: compiles to `(sink).reachableByFlows(source)` and runs through the
        // `flows` command so the result renders as a data-flow path (not a flat table).
        "atom_reaches" => {
            match build_reaches_expr(input) {
                Ok((expr, limit)) => {
                    let mut res = engine_request(env, call_id, "flows", &json!({ "expr": expr, "limit": limit }));
                    // An empty proof can mean "not reachable" OR "wrong source tags". The model
                    // tends to over-narrow sourceTags (e.g. only framework-input on a CLI app, where
                    // the untrusted source is cli-source). Before it concludes not-exploitable, point
                    // it at widening the source scope — but only when the caller actually narrowed it.
                    let narrowed = input.get("sourceTags").and_then(Value::as_str)
                        .map(|t| !t.contains("cli-source") || !t.contains("framework-input"))
                        .unwrap_or(false);
                    if !res.is_error && narrowed && res.content.contains("0 flow(s) shown") {
                        res.content.push_str(
                            "\n\n_0 paths from these sources does NOT prove safety if the source tags \
                             are too narrow. Re-run atom_reaches WITHOUT sourceTags (uses the full \
                             untrusted set) — for a CLI tool the source is `cli-source`, not \
                             `framework-input`. Check atom_query kind:tags for which exist here._"
                        );
                    }
                    res
                }
                Err(msg) => ToolExecResult { call_id: call_id.into(), content: msg, is_error: true },
            }
        }
        "atom_detail" => engine_request(env, call_id, "detail", input),
        "atom_algorithms" => engine_request(env, call_id, "algo", input),
        "report_finding" => submit::report_finding(env, call_id, input),
        // Backend-specific tool dispatch: tools named <backend>_<command>
        _ if backend_command(name).is_some() => {
            backend_dispatch(env, call_id, backend_command(name).unwrap_or_default(), input)
        }
        "atom_package_uses" => wrap_result(call_id, package_uses(env, input)),
        name if crate::fuzz::client::is_tool(name) => {
            let project = std::path::PathBuf::from(source_root_path(env));
            wrap_result(call_id, crate::fuzz::client::call(&project, env.fuzz, name, input, env.findings.map(|f| &**f)))
        }
        "bom_query" => bom_query_dispatch(env, call_id, input),
        "evidence_query" => evidence_query_dispatch(env, call_id, input),
        "project_memory" => memory::memory_dispatch(env.source_root, call_id, input),
        "process_note" => process_note_dispatch(env, call_id, input),
        "ripgrep"   => wrap_result(call_id, shell::ripgrep(&source_root_path(env), input)),
        "read_file" => wrap_result(call_id, shell::read_file(&source_root_path(env), input)),
        "git_diff"  => wrap_result(call_id, shell::git_diff(&source_root_path(env), input)),
        "git_log"   => wrap_result(call_id, shell::git_log(&source_root_path(env), input)),
        "git_show"  => wrap_result(call_id, shell::git_show(&source_root_path(env), input)),
        other => ToolExecResult {
            call_id: call_id.into(),
            content: format!("unknown tool: {other}"),
            is_error: true,
        },
    };

    if let Some(logger) = env.debug_logger
        && DebugLogger::is_tracked(name) {
            logger.log(name, input, &result.content, result.is_error);
    }

    result
}

/// Unified dispatch for all backend tool calls via the Backend trait.
fn backend_dispatch(env: &ToolEnv, call_id: &str, cmd: &str, input: &Value) -> ToolExecResult {
    let Some(backend) = env.backend else {
        return ToolExecResult {
            call_id: call_id.into(),
            content: "analysis backend not loaded".into(),
            is_error: true,
        };
    };

    let content = match cmd {
        "summary" => backend.summary(),
        _ => {
            let kind = if cmd == "query" {
                input.get("kind").and_then(Value::as_str).unwrap_or("query")
            } else {
                cmd
            };
            let pattern = input.get("pattern").and_then(Value::as_str);
            let limit = input.get("limit").and_then(Value::as_u64).unwrap_or(50).min(500) as usize;
            // For "detail", use pattern as the name lookup
            let name = input.get("name").and_then(Value::as_str);
            match name {
                Some(n) if kind == "detail" => backend.query("detail", Some(n), limit),
                _ => backend.query(kind, pattern, limit),
            }
        }
    };

    ToolExecResult {
        call_id: call_id.into(),
        content: truncate_content(&content, MAX_TOOL_RESULT_BYTES),
        is_error: false,
    }
}

/// Look up chen DSL traversal documentation from the embedded TRAVERSAL.md.
fn traversal_docs_dispatch(call_id: &str, input: &Value) -> ToolExecResult {
    let root = input.get("root").and_then(Value::as_str).unwrap_or("all");
    let content = get_traversal_docs(root);
    ToolExecResult { call_id: call_id.into(), content, is_error: false }
}

/// Return the relevant documentation section for a given traversal root, step,
/// or generic operation name. Searches both TRAVERSAL.md and DSL_OPERATIONS.md.
/// When `root` is `"all"` (or empty), returns a combined index.
fn get_traversal_docs(root: &str) -> String {
    let lower = root.trim().to_ascii_lowercase();

    if lower.is_empty() || lower == "all" {
        return build_full_index();
    }

    // 1) Search TRAVERSAL.md for a root section.
    let section_header = format!("\n## {} ", lower);
    if let Some(start) = TRAVERSAL_DOCS.find(&section_header) {
        let from_header = &TRAVERSAL_DOCS[start + section_header.len() - 1..];
        let section = if let Some(end) = from_header[1..].find("\n## ") {
            from_header[..=end].trim()
        } else {
            from_header.trim()
        };
        let mut result = section.to_string();
        // Append the helper step methods section if not already included.
        if !result.contains("Helper step")
            && let Some(hs) = TRAVERSAL_DOCS.find("\n## Helper step")
        {
            let helper = &TRAVERSAL_DOCS[hs..];
            let helper = if let Some(e) = helper[1..].find("\n## ") {
                &helper[..=e]
            } else {
                helper
            };
            result.push_str("\n\n");
            result.push_str(helper.trim());
        }
        return result;
    }

    // 2) Search DSL_OPERATIONS.md for a category or specific operation.
    //    First try a category heading match.
    if let Some(start) = DSL_OPERATIONS.find(&section_header) {
        let from_header = &DSL_OPERATIONS[start + section_header.len() - 1..];
        let section = if let Some(end) = from_header[1..].find("\n## ") {
            from_header[..=end].trim()
        } else {
            from_header.trim()
        };
        return section.to_string();
    }
    //    Then try to find a direct operation reference (e.g. "`.where(trav)`").
    let op_pattern = &format!("`{lower}");
    if let Some(start) = DSL_OPERATIONS.find(op_pattern) {
        // Return the containing category section.
        let before = &DSL_OPERATIONS[..start];
        if let Some(cat_start) = before.rfind("\n## ") {
            let cat_end = DSL_OPERATIONS[cat_start + 1..]
                .find("\n## ")
                .map(|e| cat_start + 1 + e)
                .unwrap_or(DSL_OPERATIONS.len());
            return DSL_OPERATIONS[cat_start..cat_end].trim().to_string();
        }
        // Fallback: return a snippet around the match.
        let end = (start + 200).min(DSL_OPERATIONS.len());
        return format!("…{}\n\nUse `atom_traversal_docs` with a category name (e.g. `filter`, `repeat`) for the full reference.", DSL_OPERATIONS[start..end].trim());
    }

    format!(
        "Unknown root or operation '{root}'. Use `atom_traversal_docs` with `root: \"all\"` for a full index."
    )
}

/// Build a combined index of every available topic from both docs.
fn build_full_index() -> String {
    // Root table from TRAVERSAL.md (lines up to the first "## .* steps" heading).
    let roots = TRAVERSAL_DOCS
        .find("\n## ")
        .map(|end| &TRAVERSAL_DOCS[..end])
        .unwrap_or(TRAVERSAL_DOCS)
        .trim();

    // Category table from DSL_OPERATIONS.md (lines up to the first "## .*" content heading).
    let op_categories = DSL_OPERATIONS
        .find("\n### ")
        .map(|end| &DSL_OPERATIONS[..end])
        .unwrap_or(DSL_OPERATIONS)
        .trim();

    format!(
        "## Traversal roots\n\
         {roots}\n\n\
         ## Generic operations (filter, where, repeat, collect, …)\n\
         {op_categories}\n\n\
         Use `atom_traversal_docs` with a specific root name (e.g. `method`, `call`, `tag`) \
         or operation category (e.g. `filter`, `repeat`, `transform`) to see full details."
    )
}

fn bom_query_dispatch(env: &ToolEnv, call_id: &str, input: &Value) -> ToolExecResult {
    let query = input.get("query").and_then(Value::as_str).unwrap_or("");
    let type_filter = input.get("type_filter").and_then(Value::as_str);

    // We need the bom_store from somewhere. Since ToolEnv doesn't carry it directly,
    // we reconstruct it from the source_root.
    let content = match env.source_root {
        Some(src) => {
            let project = std::path::Path::new(src);
            let mut store = env.reports_dir.map(crate::bom::find_existing_boms).unwrap_or_default();
            if !store.loaded {
                store = crate::bom::find_existing_boms(project);
            }
            if type_filter.is_some() {
                store.set_type_filter(type_filter.map(|s| s.to_string()));
            }
            if !query.is_empty() {
                store.search_components(query);
            }
            if store.loaded {
                let mut lines: Vec<String> = Vec::new();
                lines.push(format!("# BOM Components ({} total, {} filtered)", store.total_components, store.filtered_components_count()));
                lines.push(format!("Dependencies: {} | Services: {}", store.total_dependencies, store.total_services));
                lines.push(String::new());
                for idx in &store.filtered_component_indices {
                    if let Some(row) = store.components.get(*idx) {
                        lines.push(format!("| {} | {} | {} | {} | {} |",
                            row.type_display(), row.name_display(), row.version_display(),
                            row.purl_display(), row.license_display()));
                    }
                }
                lines.join("\n")
            } else {
                "No BOM data available. Generate one with cdxgen.".to_string()
            }
        }
        None => "BOM store not available (no source root configured).".to_string(),
    };

    ToolExecResult {
        call_id: call_id.into(),
        content,
        is_error: false,
    }
}

/// Where the project uses its packages. The first call for an atom runs the atom CLI on a copy of it.
fn package_uses(env: &ToolEnv, input: &Value) -> Result<String, String> {
    use crate::bom::uses::{describe, Question};
    let text = |key: &str| input[key].as_str().map(str::trim).filter(|s| !s.is_empty());
    let uses = env.package_uses()?;
    Ok(describe(&uses, &Question {
        package: text("package"),
        file: text("file"),
        builtins: input["include_builtins"].as_bool().unwrap_or(false),
        limit: input["limit"].as_u64().unwrap_or(30).clamp(1, 200) as usize,
    }))
}

fn evidence_query_dispatch(env: &ToolEnv, call_id: &str, input: &Value) -> ToolExecResult {
    use crate::evidence::Kind;
    let kind = match input.get("kind").and_then(Value::as_str).filter(|k| !k.is_empty()) {
        None => Ok(None),
        Some(name) => serde_json::from_value::<Kind>(json!(name))
            .map(Some)
            .map_err(|_| format!("unknown kind; use one of {}", Kind::NAMES.join(", "))),
    };
    wrap_result(call_id, kind.map(|kind| {
        let leads = input.get("leads_only").and_then(Value::as_bool).unwrap_or(false);
        let query = input.get("query").and_then(Value::as_str).unwrap_or_default();
        let limit = input.get("limit").and_then(Value::as_u64).unwrap_or(30).clamp(1, 100);
        env.evidence().describe(kind, leads, query, limit as usize)
    }))
}

fn wrap_result(call_id: &str, result: Result<String, String>) -> ToolExecResult {
    match result {
        Ok(content) => ToolExecResult { call_id: call_id.into(), content, is_error: false },
        Err(content) => ToolExecResult { call_id: call_id.into(), content, is_error: true },
    }
}

/// The key that stands in a call for arguments that are no JSON, with the reason.
pub const INVALID_ARGUMENTS: &str = "invalid_arguments";

/// The arguments of a call. Those that are no JSON are often cut off, and the tool has to say so: with none
/// at all the model would be told that it left something out.
pub(crate) fn call_arguments(text: &str) -> Value {
    if text.trim().is_empty() {
        return json!({});
    }
    serde_json::from_str(text).unwrap_or_else(|_| {
        let text = escaped(text);
        serde_json::from_str(&text).unwrap_or_else(|e| json!({ INVALID_ARGUMENTS: not_json(&text, &e) }))
    })
}

/// Why arguments are no JSON, with the words before the mistake: a model cannot count to a column, and
/// without them it makes the same mistake again.
fn not_json(text: &str, e: &serde_json::Error) -> String {
    let length = text.len();
    if e.is_eof() {
        return format!("{e}, after {length} characters. They were cut off. Send the call again, and make it shorter");
    }
    // No line end is left in a string, and the lines between are few.
    let line: usize = text.split_inclusive('\n').take(e.line().saturating_sub(1)).map(str::len).sum();
    let at = text.floor_char_boundary((line + e.column()).min(length));
    let (before, after) = (text.floor_char_boundary(at.saturating_sub(120)), text.floor_char_boundary((at + 40).min(length)));
    format!(
        "{e}, of {length} characters. The mistake is at or shortly before the mark <<HERE>> in: {}<<HERE>>{}\nMost often a quote inside a string there \
         has no backslash. Write each quote of a text as \\\" and correct all such places",
        &text[before..at],
        &text[at..after]
    )
}

/// Arguments with the escapes that a model forgets when it writes code into a string: a backslash that
/// begins no escape of JSON stands for itself, as does a line end or a tab.
fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 16);
    let mut inside = false;
    let mut rest = text.chars();
    while let Some(c) = rest.next() {
        match c {
            '"' => inside = !inside,
            '\\' if inside => {
                let after = rest.as_str();
                let code = || after.as_bytes().get(1..5).is_some_and(|d| d.iter().all(u8::is_ascii_hexdigit));
                match after.chars().next() {
                    Some('"' | '\\' | '/' | 'b' | 'f' | 'n' | 'r' | 't') => {}
                    Some('u') if code() => {}
                    _ => {
                        out.push_str("\\\\");
                        continue;
                    }
                }
                out.push(c);
                out.extend(rest.next());
                continue;
            }
            c if inside && c < ' ' => {
                out.push_str(&format!("\\u{:04x}", c as u32));
                continue;
            }
            _ => {}
        }
        out.push(c);
    }
    out
}

/// What the model is told of such a call.
pub fn invalid_arguments(input: &Value) -> Option<String> {
    let why = input[INVALID_ARGUMENTS].as_str()?;
    Some(format!("the arguments of this call are not valid JSON: {why}. Nothing of the call was used"))
}

/// Maximum bytes of tool result content sent back to the LLM per tool call.
/// Larger results are truncated to prevent 413 errors and runaway token usage.
const MAX_TOOL_RESULT_BYTES: usize = 48 * 1024; // 48 KiB

/// Escape a user-supplied regex/pattern so it is a valid Scala string literal body. The model
/// passes patterns the way it would type them in a regex (e.g. `\.` for a literal dot); we
/// double the backslashes and escape quotes so the generated DSL compiles, sparing the model the
/// double-escaping rule that trips it up in raw atom_dsl_eval.
pub(crate) fn dsl_str(pattern: &str) -> String {
    let escaped = pattern.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

/// The short name in a plain dotted name such as `subprocess.run`, because calls are matched by it.
/// Anything with other characters is a pattern and stays as it is.
fn short_name(name: &str) -> &str {
    let plain = |part: &str| !part.is_empty() && part.chars().all(|c| c.is_alphanumeric() || c == '_');
    match name.rsplit_once('.') {
        Some((_, last)) if name.split('.').all(plain) => last,
        _ => name,
    }
}

/// Read the `limit` argument (rows to return), clamped to a sane range with a default of 50.
pub(crate) fn traversal_limit(input: &Value) -> i64 {
    input.get("limit").and_then(Value::as_i64).unwrap_or(50).clamp(1, 1000)
}

/// The query for the calls of `name` in `input`, which gives the file, line and function of each. The
/// nodes that an expression returns have no file.
pub(crate) fn named_calls(input: &Value) -> Option<Value> {
    let name = input.get("name").and_then(Value::as_str).filter(|s| !s.is_empty())?;
    Some(json!({"kind": "namedCalls", "pattern": short_name(name), "limit": traversal_limit(input)}))
}

/// Build the chen DSL expression for the `atom_callsites` / `atom_callgraph` / `atom_controlflow`
/// convenience tools. Returns an error string (shown to the model) when required arguments are
/// missing, so it can correct the call rather than receive an opaque REPL parse error.
///
/// The generated expressions deliberately end in `.dedup.take(n)` (no `.toJson`; the engine
/// appends it) so results are bounded and free of duplicates.
pub(crate) fn build_traversal_expr(tool: &str, input: &Value) -> Result<String, String> {
    let limit = traversal_limit(input);
    let name = input.get("name").and_then(Value::as_str).filter(|s| !s.is_empty());
    match tool {
        "atom_callsites" => {
            // Call sites by callee short name (default) or by methodFullName.
            let expr = if let Some(n) = name {
                format!("atom.call.name({})", dsl_str(short_name(n)))
            } else if let Some(fne) = input.get("fullName").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                format!("atom.call.methodFullName({})", dsl_str(fne))
            } else {
                return Err("atom_callsites requires 'name' (callee short name regex) or 'fullName' (methodFullName regex)".into());
            };
            Ok(format!("{expr}.dedup.take({limit})"))
        }
        "atom_callgraph" => {
            let n = name.ok_or("atom_callgraph requires 'name' (the anchor method name regex)")?;
            let direction = input.get("direction").and_then(Value::as_str).unwrap_or("");
            // `caller`/`callee` need an explicit ICallResolver; `call` (outgoing call sites) does not.
            let step = match direction {
                "callers" => "caller(using NoResolve)",
                "callees" => "callee(using NoResolve)",
                "calls" => "call",
                other => return Err(format!(
                    "atom_callgraph 'direction' must be callers|callees|calls, got '{other}'"
                )),
            };
            Ok(format!("atom.method.name({}).{step}.dedup.take({limit})", dsl_str(n)))
        }
        "atom_controlflow" => {
            let relation = input.get("relation").and_then(Value::as_str).unwrap_or("");
            if !matches!(
                relation,
                "controls" | "controlledBy" | "dominates" | "dominatedBy" | "postDominates" | "postDominatedBy"
            ) {
                return Err(format!(
                    "atom_controlflow 'relation' must be controls|controlledBy|dominates|dominatedBy|postDominates|postDominatedBy, got '{relation}'"
                ));
            }
            // Anchor the relation on a call matched by code (preferred) or by callee name.
            let anchor = if let Some(code) = input.get("code").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                format!("atom.call.code({})", dsl_str(code))
            } else if let Some(n) = name {
                format!("atom.call.name({})", dsl_str(n))
            } else {
                return Err("atom_controlflow requires 'code' (anchor call code regex) or 'name' (anchor callee name regex)".into());
            };
            Ok(format!("{anchor}.{relation}.dedup.take({limit})"))
        }
        other => Err(format!("unknown traversal tool: {other}")),
    }
}

/// Untrusted-source tags `atom_reaches` starts from when the caller doesn't override them.
const DEFAULT_UNTRUSTED_TAGS: &str = "framework-input|framework-route|cli-source";

/// Build the `(sink).reachableByFlows(source...)` expression for `atom_reaches`, returning it
/// alongside the requested flow limit. The sink is a call (by name or code); the sources are the
/// parameter/identifier/call nodes carrying any of the untrusted-source tags — mirroring the
/// engine's own reachables collectors so a one-arg tool call proves a real taint path.
pub fn build_reaches_expr(input: &Value) -> Result<(String, i64), String> {
    let limit = input.get("limit").and_then(Value::as_i64).unwrap_or(20).clamp(1, 200);
    let sink = if let Some(n) = input.get("name").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        format!("atom.call.name({})", dsl_str(short_name(n)))
    } else if let Some(code) = input.get("code").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        format!("atom.call.code({})", dsl_str(code))
    } else {
        return Err("atom_reaches requires 'name' (sink call name regex) or 'code' (sink call code regex)".into());
    };
    // What a remote service or a model answers is a source of its own: no flow leads through it.
    if let Some(call) = input.get("sourceCall").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        let (name, code) = (dsl_str(short_name(call)), dsl_str(call));
        return Ok((format!("{sink}.argument.reachableByFlows(atom.call.name({name}), atom.call.code({code}))"), limit));
    }
    // Normalise a comma-delimited tag list to the regex-alternation the DSL expects.
    let tags_raw = input
        .get("sourceTags")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_UNTRUSTED_TAGS);
    let tag_regex = tags_raw.replace(',', "|");
    let tag = dsl_str(&tag_regex);
    // Cover the three node kinds untrusted input can enter through, as the engine's reachables do.
    let source = format!(
        "atom.tag.name({tag}).parameter, atom.tag.name({tag}).identifier, atom.tag.name({tag}).call"
    );
    Ok((format!("{sink}.reachableByFlows({source})"), limit))
}

fn engine_request(env: &ToolEnv, call_id: &str, cmd: &str, input: &Value) -> ToolExecResult {
    let Some(engine_mutex) = env.engine else {
        return ToolExecResult { call_id: call_id.into(), content: "engine not available".into(), is_error: true };
    };
    let mut engine = engine_mutex.lock().unwrap();
    match engine.request::<Value>(cmd, input.clone()) {
        Ok(data) => {
            // When an analysis-grounded query (data-flow, reachability, call-graph
            // algorithms, or a call tree) comes back empty, the model would
            // otherwise silently fall back to a grep + reasoning answer — exactly
            // the ungrounded output chennai users don't want. Prepend an explicit
            // note so the model flags low confidence instead of fabricating
            // reachability. See the "Grounding rules" in the system prompt.
            let note = analysis_unavailable_note(cmd, &data);
            // Prefer Markdown: LLMs parse tables/lists better than double-escaped
            // JSON and it costs fewer tokens. Fall back to pretty JSON for shapes
            // the renderer doesn't model. The engine still receives `.toJson`
            // expressions; only the agent-facing rendering changes.
            let text = render::render_engine_result(cmd, &data)
                .unwrap_or_else(|| serde_json::to_string_pretty(&data).unwrap_or_else(|_| data.to_string()));
            let mut content = truncate_content(&text, MAX_TOOL_RESULT_BYTES);
            if let Some(n) = note {
                content = format!("{n}\n\n{content}");
            }
            ToolExecResult { call_id: call_id.into(), content, is_error: false }
        }
        Err(e) => {
            let mut content = redact_secrets(&format!("engine error: {e}"));
            // A failed DSL eval is the moment the model most needs the syntax
            // reference. Append a compact chen-DSL cheat-sheet so it can self-
            // correct in the same turn instead of falling back to ripgrep or
            // burning a separate atom_traversal_docs round-trip.
            if cmd == "eval" {
                content.push_str(EVAL_ERROR_CHEATSHEET);
            }
            ToolExecResult { call_id: call_id.into(), content, is_error: true }
        }
    }
}

/// Compact chen-DSL reference appended to `atom_dsl_eval` parser errors. Distilled
/// from `docs/TRAVERSAL.md` + `docs/DSL_OPERATIONS.md` and real query patterns in the
/// atom/chen test suites. Kept short so it doesn't bloat repeated error turns.
const EVAL_ERROR_CHEATSHEET: &str = "\n\n--- chen DSL quick reference (fix the expression above) ---\n\
Every query starts with `atom.<root>` and ends with `.toJson` (auto-appended if omitted).\n\
Roots: method, call, literal, identifier, parameter, local, file, configFile, tag, imports, annotation, typeDecl, member, ret.\n\
String args are REGEX, anchored with neither ^ nor $ (substring match). Use `Exact` for literal: `.nameExact(\"main\")`, `.fullNameExact(...)`.\n\
Common steps:\n\
  atom.method.name(\"regex\")            method defs by name (also .fullName, .filename, .signature)\n\
  atom.method.internal / .external      app-defined vs library methods (NOT .isExternal as a step)\n\
  atom.method.name(\"x\").caller / .callee / .callIn  REQUIRE a resolver: append `(using NoResolve)` (e.g. `.caller(using NoResolve)`) — or just call atom_callgraph, which adds it for you\n\
  atom.method.name(\"x\").call / .parameter / .literal  (these need NO resolver)\n\
  atom.call.code(\"regex\")              call sites by source text (prefer over .name for real patterns)\n\
  atom.call.name(\"regex\") / .methodFullName(\"regex\") / .argument\n\
  atom.literal.code(\"regex\") / atom.identifier.typeFullName(\"regex\")\n\
  atom.tag.name(\"sql|framework-input\") tagged nodes\n\
Generic ops: .where(_.tag.name(\"x\")) .whereNot(...) .filter(_.isExternal==false) .dedup .take(n) .drop(n) .repeat(_.caller).times(3)\n\
Data flow (use atom_flows, but the DSL form is): sink.reachableByFlows(source) / sink.reachableBy(source)\n\
  where source/sink are traversals, e.g. atom.call.code(\"executeQuery\").reachableByFlows(atom.tag.name(\"framework-input\").call).toJson\n\
If still unsure of an exact step name, call atom_traversal_docs with the root (e.g. root=\"method\") for the full list.\n";

/// Returns an advisory note when an analysis-grounded engine result is empty, so
/// the model treats the absence of data-flow/reachability evidence honestly
/// rather than substituting a pattern-matched guess.
fn analysis_unavailable_note(cmd: &str, data: &Value) -> Option<&'static str> {
    let empty_array = |v: &Value| v.as_array().map(|a| a.is_empty()).unwrap_or(false);
    let is_empty = match cmd {
        "flows" => {
            empty_array(&data["flows"]) || empty_array(&data["rows"])
                || data.get("flows").is_none() && empty_array(&data["rows"])
        }
        "algo" => empty_array(&data["rows"]),
        // A node's call tree (atom_detail) — no callers/callees recorded.
        "detail" => {
            (data.get("callTree").is_some() && empty_array(&data["callTree"]))
                || (data.get("children").is_some() && empty_array(&data["children"]))
        }
        _ => false,
    };
    if !is_empty {
        return None;
    }
    Some(match cmd {
        "flows" => "NOTE: No path connects the tagged sources and sinks of this query. Not every \
source and sink has a tag, so this does not contradict a finding that chennai proved. To look at \
one call, ask for the paths to it by name, such as atom_reaches {name: \"execute\"}. Do NOT claim \
that input arrives unless such a path or a proven finding shows it.",
        "algo" => "NOTE: The graph algorithm returned no results (the relevant graph \
projection appears empty). Do NOT infer structural/reachability properties from this.",
        _ => "NOTE: No call-tree data is available for this node. Do NOT infer call \
relationships you cannot ground in another tool result.",
    })
}

fn truncate_content(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    // Reserve room for the marker, then cut on a UTF-8 char boundary so the
    // budget is filled cleanly without splitting a multi-byte character.
    const MARKER_BUDGET: usize = 96;
    let cut = floor_char_boundary(text, max_bytes.saturating_sub(MARKER_BUDGET));
    format!(
        "{}\n--- OUTPUT TRUNCATED at {} KiB (original: {} KiB). Use offset/limit to paginate. ---",
        &text[..cut],
        max_bytes / 1024,
        text.len() / 1024,
    )
}

/// Largest byte index `<= max` that lands on a UTF-8 char boundary.
/// (`str::floor_char_boundary` is still unstable, so we do it by hand.)
fn floor_char_boundary(s: &str, max: usize) -> usize {
    if max >= s.len() {
        return s.len();
    }
    let mut idx = max;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

/// Dispatch a `process_note` tool call.
fn process_note_dispatch(env: &ToolEnv, call_id: &str, input: &Value) -> ToolExecResult {
    let note_arc = match env.process_note {
        Some(n) => n,
        None => return ToolExecResult {
            call_id: call_id.into(),
            content: "process_note not available".into(),
            is_error: true,
        },
    };
    let action = input.get("action").and_then(Value::as_str).unwrap_or("");
    let mut note = note_arc.lock().unwrap();
    match action {
        "get" => {
            let rendered = note.render();
            let content = if rendered.is_empty() {
                "Process Note is empty.".to_string()
            } else {
                rendered
            };
            ToolExecResult { call_id: call_id.into(), content, is_error: false }
        }
        "append" => {
            let field = input.get("field").and_then(Value::as_str).unwrap_or("");
            let items: Vec<String> = input.get("items")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
                .unwrap_or_default();
            if items.is_empty() {
                return ToolExecResult { call_id: call_id.into(), content: "'items' is required for append".into(), is_error: true };
            }
            match note.append_to(field, &items) {
                Ok(()) => ToolExecResult { call_id: call_id.into(), content: format!("Appended {} item(s) to '{}'.", items.len(), field), is_error: false },
                Err(e) => ToolExecResult { call_id: call_id.into(), content: e, is_error: true },
            }
        }
        "replace" => {
            let field = input.get("field").and_then(Value::as_str).unwrap_or("");
            let items: Vec<String> = input.get("items")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
                .unwrap_or_default();
            match note.replace_field(field, &items) {
                Ok(()) => ToolExecResult { call_id: call_id.into(), content: format!("Replaced '{}' with {} item(s).", field, items.len()), is_error: false },
                Err(e) => ToolExecResult { call_id: call_id.into(), content: e, is_error: true },
            }
        }
        other => ToolExecResult {
            call_id: call_id.into(),
            content: format!("Unknown action '{other}'. Valid actions: get, append, replace."),
            is_error: true,
        },
    }
}

fn source_root_path(env: &ToolEnv) -> std::path::PathBuf {
    env.source_root.map(std::path::PathBuf::from).unwrap_or_else(|| std::path::PathBuf::from("."))
}

/// An [`EventSink`] wrapper that records `AgentEvent::Usage` into a [`TokenLedger`]
/// before forwarding to the inner sink. Used in both interactive and headless loops
/// so token accounting is centralised.
struct TokenLedgerSink<S: EventSink> {
    inner: S,
    /// What this conversation used, while others may add to the shared ledger at the same time.
    own: TokenLedger,
    ledger: Arc<Mutex<TokenLedger>>,
}

impl<S: EventSink> EventSink for TokenLedgerSink<S> {
    fn emit(&mut self, event: AgentEvent) {
        if let AgentEvent::Usage { input_tokens, output_tokens, cache_read_tokens } = &event {
            self.own.record_usage(*input_tokens, *output_tokens, *cache_read_tokens);
            if let Ok(mut ledger) = self.ledger.lock() {
                ledger.record_usage(*input_tokens, *output_tokens, *cache_read_tokens);
            }
        }
        self.inner.emit(event);
    }
}

/// Keep only the tool definitions whose `name` is in `allowed` (used by slash
/// commands to scope the toolset). `None` keeps every tool.
fn filter_tools(defs: Vec<Value>, allowed: Option<&[String]>) -> Vec<Value> {
    match allowed {
        None => defs,
        Some(allow) => defs
            .into_iter()
            .filter(|d| {
                d.get("name")
                    .and_then(Value::as_str)
                    .map(|n| allow.iter().any(|a| a == n))
                    .unwrap_or(false)
            })
            .collect(),
    }
}

/// Turn a transport/API error into a concise, user-facing message with secrets
/// scrubbed. Network failures get an explicit "offline" hint.
fn friendly_provider_error(e: &ProviderError) -> String {
    let raw = redact_secrets(&e.to_string());
    match e {
        ProviderError::Http(_) => format!(
            "Network error talking to the LLM provider — check your connection / base URL. ({raw})"
        ),
        ProviderError::Stream(m) if m == "cancelled" => "Cancelled.".into(),
        _ => raw,
    }
}

// ---------------------------------------------------------------------------
// The loop shared by every mode
// ---------------------------------------------------------------------------

/// A tool call of the model: its id, the tool and the input.
pub(crate) type ToolCall = (String, String, Value);

/// The tools a stage may still call once it has reached its limit: the ones that record results.
const RESULT_TOOLS: &[&str] = &["report_finding", "process_note"];

/// How often a run asks for the rest of a reply that reached the output limit.
const MAX_CONTINUATIONS: u32 = 2;
/// How often a stage that has to answer with a call is asked for it again.
const MAX_REMINDERS: u32 = 2;
/// The least output limit after such a reply. Models that reason at length need it, and some
/// endpoints refuse it from the start.
const CONTINUED_MAX_TOKENS: u32 = 32_768;

/// How a built-in stage such as the refuter gives its answer.
#[derive(Clone, Copy)]
pub(crate) struct Answering<'a> {
    pub tools: &'a [&'a str],
    /// Set once the answer is accepted, which completes the run.
    pub given: &'a std::cell::Cell<bool>,
}

/// What stays the same for every turn of one run.
pub(crate) struct Turns<'a> {
    pub system: &'a str,
    pub tools: &'a [Value],
    pub model: Option<&'a str>,
    pub effort: &'a str,
    /// Set for a sub-agent.
    pub limits: Option<budget::Limits>,
    /// Whether the working note and the recorded findings are shown to the model.
    pub shared_memory: bool,
    /// Set for a stage that ends with the call of one tool.
    pub answer: Option<Answering<'a>>,
}

/// How a run ended.
pub(crate) struct Ending {
    pub status: StageStatus,
    /// The reason the model gave for its last turn.
    pub stop_reason: String,
    /// The text of all turns, and of the last one that had any. A refused turn's text is left out.
    pub text: String,
    pub last_text: String,
    /// Weighted tokens of this conversation.
    pub used: u64,
    pub error: Option<ProviderError>,
}

/// Run turns on `transcript` until the model stops, a limit is reached, the run is cancelled or
/// the provider fails. `run` executes tool calls; every call of a turn gets a result, so the
/// transcript stays one that can be sent again.
pub(crate) fn drive(
    ctx: &AgentCtx,
    transcript: &mut Transcript,
    turns: &Turns,
    sink: &mut dyn EventSink,
    run: &mut dyn FnMut(&[ToolCall]) -> Vec<ToolExecResult>,
) -> Ending {
    let settings = ctx.provider.settings();
    let threshold = transcript::compaction_threshold(
        turns.model.unwrap_or(&settings.model),
        settings.compaction_tokens,
    );
    let tools_size: usize = turns.tools.iter().map(|t| t.to_string().len()).sum();
    let overhead = (turns.system.len() + tools_size) / 4;
    let mut sink = TokenLedgerSink {
        inner: Forward(sink),
        own: TokenLedger::default(),
        ledger: ctx.token_ledger.clone(),
    };

    let mut ending = Ending {
        status: StageStatus::Truncated,
        stop_reason: String::new(),
        text: String::new(),
        last_text: String::new(),
        used: 0,
        error: None,
    };
    let result_tools: &[&str] = turns.answer.map_or(RESULT_TOOLS, |a| a.tools);
    let mut turn = 0;
    let mut last_turn = false;
    let mut max_tokens = ctx.max_tokens;
    let mut continued = 0;
    let mut reminded = 0;
    let mut effort = turns.effort;
    let mut coach = mentor::Coach::new(turns.tools);
    if turns.limits.is_some_and(|l| l.max_turns == 0 || l.max_tokens == Some(0)) {
        return ending;
    }

    loop {
        if ctx.cancel.load(Ordering::Relaxed) {
            ending.status = StageStatus::Cancelled;
            break;
        }
        let (note, findings) = if turns.shared_memory {
            let note = ctx.process_note.lock().unwrap().render();
            let findings: Vec<String> = ctx.findings.lock().unwrap().findings.iter()
                .map(|f| format!("{}: {}", f.id, f.title))
                .collect();
            (note, findings)
        } else {
            (String::new(), Vec::new())
        };
        transcript.prepare_turn(threshold, overhead, &note, &findings);
        if last_turn {
            transcript.push_user(&format!(
                "{}\nYou have reached the limit for this stage. Record your results now with {}, \
                 then give your closing summary. No other tool call will run.",
                transcript::LIMIT_PREFIX,
                result_tools.join(" and ")
            ));
        }

        let result = ctx.provider.stream_turn(
            &TurnRequest {
                system: turns.system,
                tools: turns.tools,
                messages: transcript.messages(),
                max_tokens,
                no_thinking: ctx.no_thinking,
                effort,
                model: turns.model,
                cancel: &ctx.cancel,
            },
            &mut sink,
        );
        let result = match result {
            Ok(r) => r,
            Err(e) => {
                if ctx.cancel.load(Ordering::Relaxed) {
                    ending.status = StageStatus::Cancelled;
                } else if continued > 0 && matches!(e, ProviderError::Api { status: 400, .. }) {
                    // The endpoint does not allow the longer reply, so the cut one is what there is.
                    ending.status = StageStatus::Truncated;
                } else {
                    ending.status = StageStatus::Failed;
                    ending.error = Some(e);
                }
                break;
            }
        };
        turn += 1;
        ending.stop_reason = result.stop_reason;
        let outcome = provider::turn_outcome(&ending.stop_reason);
        // What a refused turn produced is not an answer, and nothing of it is kept.
        if outcome == TurnOutcome::Stop(StageStatus::Refused) {
            ending.status = StageStatus::Refused;
            ending.last_text.clear();
            break;
        }

        let text: String = result.content.iter()
            .filter_map(|b| match b {
                ContentBlock::Text(t) => Some(t.as_str()),
                _ => None,
            })
            .collect();
        let text_size = text.len();
        if !text.is_empty() {
            ending.text.push_str(&text);
            ending.last_text = text;
        }
        let calls: Vec<ToolCall> = result.content.iter()
            .filter_map(|b| match b {
                ContentBlock::ToolUse { id, name, input } => Some((id.clone(), name.clone(), input.clone())),
                _ => None,
            })
            .collect();
        let cut_in_thinking = calls.is_empty() && text_size < 80;
        let mut content = result.content;
        // A reply cut off inside its thinking has no signature for it, and cannot be sent back.
        if outcome == TurnOutcome::Stop(StageStatus::Truncated)
            && matches!(content.last(), Some(ContentBlock::Thinking { signature, .. }) if signature.is_empty())
        {
            content.pop();
        }
        transcript.push_assistant(content);
        if let Some((prompt, reply)) = result.usage {
            transcript.measured(u64::from(prompt) + u64::from(reply));
        }

        // A model can write its call as text, which nobody can run, or stop after it said what it will do.
        let unanswered = calls.is_empty() && matches!(outcome, TurnOutcome::RunTools | TurnOutcome::Stop(StageStatus::Completed));
        if unanswered && turns.answer.is_some_and(|a| !a.given.get()) && !last_turn && reminded < MAX_REMINDERS {
            reminded += 1;
            transcript.push_user(&format!(
                "{}\nYou ended without an answer. Only a call of {} counts, and text does not, also when it looks like a call. Make the call now, with everything in it.",
                transcript::CUT_PREFIX,
                result_tools.join(" or ")
            ));
            if let Some(limits) = turns.limits {
                let used = budget::weighted_tokens(&sink.own.snapshot());
                last_turn = turn >= limits.max_turns || limits.max_tokens.is_some_and(|max| used >= max);
            }
            continue;
        }

        match outcome {
            TurnOutcome::Stop(status) => {
                for (id, _, _) in &calls {
                    transcript.push_tool_result(id, "Not run: the turn ended before the call could be made.", true);
                }
                if status == StageStatus::Truncated
                    && ending.stop_reason != "model_context_window_exceeded"
                    && !last_turn
                    && continued < MAX_CONTINUATIONS
                {
                    continued += 1;
                    max_tokens = max_tokens.max(CONTINUED_MAX_TOKENS);
                    // All of it went into reasoning, and the next reply would end in the same way.
                    if cut_in_thinking {
                        effort = "low";
                    }
                    transcript.push_user(&format!(
                        "{}\nYour last reply reached the output limit. Go on from where it stopped, \
                         and keep your reasoning short.",
                        transcript::CUT_PREFIX
                    ));
                    continue;
                }
                ending.status = if last_turn && status.is_completed() { StageStatus::Truncated } else { status };
                break;
            }
            TurnOutcome::RunTools if calls.is_empty() => {
                ending.status = StageStatus::Failed;
                break;
            }
            TurnOutcome::RunTools => {
                let allowed: Vec<ToolCall> = calls.iter()
                    .filter(|(_, name, _)| !last_turn || result_tools.contains(&name.as_str()))
                    .cloned()
                    .collect();
                let mut results = run(&allowed);
                coach.look(&allowed, &mut results);
                for (id, _, _) in &calls {
                    match results.iter().position(|r| r.call_id == *id) {
                        Some(i) => {
                            let r = results.swap_remove(i);
                            transcript.push_tool_result(id, &r.content, r.is_error);
                        }
                        None => transcript.push_tool_result(id, "Not run: the limit for this stage is reached.", true),
                    }
                }
                if turns.answer.is_some_and(|a| a.given.get()) {
                    ending.status = StageStatus::Completed;
                    break;
                }
                if last_turn {
                    break;
                }
                if let Some(limits) = turns.limits {
                    let used = budget::weighted_tokens(&sink.own.snapshot());
                    last_turn = turn >= limits.max_turns || limits.max_tokens.is_some_and(|max| used >= max);
                }
            }
        }
    }
    ending.used = budget::weighted_tokens(&sink.own.snapshot());
    ending
}

/// The result of a call that was not run because the run was cancelled.
fn cancelled_call(call_id: &str) -> ToolExecResult {
    ToolExecResult { call_id: call_id.into(), content: "Not run: cancelled.".into(), is_error: true }
}

struct Forward<'a>(&'a mut dyn EventSink);

impl EventSink for Forward<'_> {
    fn emit(&mut self, event: AgentEvent) {
        self.0.emit(event);
    }
}

/// What the user is told when a run of theirs did not end with an answer.
fn incomplete_message(ending: &Ending) -> Option<String> {
    match ending.status {
        StageStatus::Completed | StageStatus::Cancelled => None,
        StageStatus::Refused => Some(
            "The model declined this request. Security-adjacent prompts can trip a safety \
             classifier even for legitimate review. Try rephrasing, for example as an \
             authorized review of your own code."
                .into(),
        ),
        StageStatus::Truncated => Some(format!(
            "The reply was cut off ({}), so the answer is not complete.",
            ending.stop_reason
        )),
        _ => Some(match &ending.error {
            Some(e) => friendly_provider_error(e),
            None => format!("The model stopped without finishing its answer ({}).", ending.stop_reason),
        }),
    }
}

/// The system prompt, tools and transcript for a prompt of the interactive agent.
///
/// A saved history goes on as it is when it belongs to the same loop and the session has no new
/// tool. Otherwise a new conversation starts from a summary of it.
pub(crate) fn open_conversation(
    history: Vec<provider::Message>,
    mode: &str,
    system: &str,
    tools: Vec<Value>,
    prompt: &str,
) -> (transcript::Header, Transcript) {
    let (saved, messages) = transcript::Header::split(history);
    let console = console_section(system).to_string();
    let mut transcript = Transcript::with_initial(messages);
    let mut prompt = prompt.to_string();
    let goes_on = saved.as_ref().is_some_and(|h| {
        h.mode == mode && tools.iter().all(|t| h.tools.iter().any(|p| p["name"] == t["name"]))
    });
    let header = match saved {
        Some(mut header) if goes_on => {
            // The system prompt is fixed, so newer console output goes with the prompt.
            if !console.is_empty() && console != header.console {
                prompt = format!("{console}\n\n{prompt}");
                header.console = console;
            }
            header
        }
        _ => transcript::Header { mode: mode.into(), system: system.into(), tools, console },
    };
    // With the prompt in place, the summary quotes it in full and the earlier ones as history.
    transcript.push_user(&prompt);
    if !goes_on && transcript.messages().iter().any(|m| m.role == "assistant") {
        transcript.start_over(transcript::compaction_threshold("", None), &[]);
    }
    (header, transcript)
}

/// The part of a system prompt that shows recent console output.
fn console_section(system: &str) -> &str {
    let Some(start) = system.find("## Console output") else {
        return "";
    };
    let section = &system[start..];
    let end = section.get(3..).and_then(|rest| rest.find("\n## ")).map_or(section.len(), |i| i + 3);
    section[..end].trim_end()
}

// ---------------------------------------------------------------------------
// Agent loop (background-thread entry point)
// ---------------------------------------------------------------------------

pub fn run_agent(
    ctx: &AgentCtx,
    user_input: &str,
    history: Vec<provider::Message>,
    tx: mpsc::Sender<AgentEvent>,
) {
    if ctx.orchestrate {
        return orchestrator::run_orchestrator_async(ctx, user_input, history, tx);
    }

    // Load persisted Process Note so interrupted runs resume with working memory.
    ctx.take_up_note();

    // A conversation keeps all its tools. A slash command that allows only some of them says so
    // in the prompt, and the others are refused when called.
    let tool_defs = tools::session_tool_definitions(ctx);
    let allowed = ctx.allowed_tools.as_deref();
    let prompt = match allowed {
        Some(names) => format!("{user_input}\n\nUse only these tools for this task: {}.", names.join(", ")),
        None => user_input.to_string(),
    };
    let earlier = history.clone();
    let (header, mut transcript) =
        open_conversation(history, "single", &ctx.system_prompt, tool_defs, &prompt);
    let first_reply = transcript.messages().len();

    let env = ctx.tool_env();
    let mut run = |calls: &[ToolCall]| {
        // Execute tool calls in parallel: all tools are read-only, so there is no
        // risk of side-effect conflicts. Engine access serialises through the mutex
        // but shell tools (ripgrep, read_file, git) run fully concurrently.
        let results: Vec<ToolExecResult> = std::thread::scope(|scope| {
            calls.iter()
                .map(|(call_id, name, input)| {
                    let env = &env;
                    scope.spawn(crate::shared::run::scoped(move || {
                        if ctx.cancel.load(Ordering::Relaxed) {
                            cancelled_call(call_id)
                        } else if allowed.is_some_and(|a| !a.contains(name)) {
                            ToolExecResult {
                                call_id: call_id.clone(),
                                content: format!("{name} is not available for this task."),
                                is_error: true,
                            }
                        } else {
                            dispatch_tool(env, call_id, name, input)
                        }
                    }))
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect()
        });
        // Send the results to the UI so tool cards become inspectable.
        for result in &results {
            tx.send(AgentEvent::ToolResult {
                id: result.call_id.clone(),
                content: result.content.clone(),
                is_error: result.is_error,
            }).ok();
        }
        results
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

    // Persist the conversation so the next prompt resumes with context. A prompt that was refused
    // before any work is dropped, so that it is not sent again with the next one.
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
// Headless mode (for --ask)
// ---------------------------------------------------------------------------

/// Stream the model's text of a headless run.
fn print_text(text: &str, to_stderr: bool) {
    use std::io::Write;
    if to_stderr {
        eprint!("{text}");
    } else {
        print!("{text}");
        std::io::stdout().flush().ok();
    }
}

struct HeadlessSink {
    /// Stdout carries only the JSON document of `--json`, so the model's text goes to stderr.
    text_to_stderr: bool,
}
impl EventSink for HeadlessSink {
    fn emit(&mut self, event: AgentEvent) {
        match &event {
            AgentEvent::TextDelta(t) => print_text(t, self.text_to_stderr),
            AgentEvent::ThinkingDelta(t) => {
                eprint!("[thinking: {}]", t);
            }
            AgentEvent::ToolCall { name, input, .. } => {
                let input_str = serde_json::to_string(input).unwrap_or_default();
                eprintln!("\n[TOOL CALL: {}({})]", name, input_str);
            }
            AgentEvent::Usage { input_tokens, output_tokens, cache_read_tokens } => {
                eprintln!("\n[Usage: {} in / {} out / {:?} cache]", input_tokens, output_tokens, cache_read_tokens);
            }
            AgentEvent::StopReason(r) => {
                eprintln!("\n[Stop reason: {}]", r);
            }
            _ => {}
        }
    }
}

/// The outcome of a headless run.
#[derive(Debug)]
pub struct Answer {
    pub text: String,
    /// Anything but `Completed` means the text is not a whole answer.
    pub status: StageStatus,
}

impl Answer {
    fn of(ending: Ending) -> Result<Answer, Box<dyn std::error::Error>> {
        if let Some(message) = incomplete_message(&ending) {
            eprintln!("\n[{message}]");
        }
        match ending.error {
            Some(e) => Err(e.into()),
            None => Ok(Answer { text: ending.text, status: ending.status }),
        }
    }
}

pub fn run_headless(
    ctx: &AgentCtx,
    input: &str,
    reports_dir: Option<&Path>,
    json: bool,
) -> Result<Answer, Box<dyn std::error::Error>> {
    if ctx.orchestrate {
        return orchestrator::run_orchestrator(ctx, input, reports_dir, json);
    }

    // Load persisted Process Note so interrupted runs resume with working memory.
    {
        let persisted = ProcessNote::load(ctx.source_root.as_deref());
        if !persisted.is_empty() {
            let mut note = ctx.process_note.lock().unwrap();
            *note = persisted;
            eprintln!("\n[Resumed Process Note from the audit state]");
        }
    }

    let tool_defs = filter_tools(tools::session_tool_definitions(ctx), ctx.allowed_tools.as_deref());
    let mut transcript = Transcript::new();
    transcript.push_user(input);
    let run_start = std::time::Instant::now();

    let env = ctx.tool_env();
    let mut run = |calls: &[ToolCall]| {
        calls.iter()
            .map(|(call_id, name, input)| {
                if ctx.cancel.load(Ordering::Relaxed) {
                    return cancelled_call(call_id);
                }
                eprintln!("\n  → executing {name}...");
                let r = dispatch_tool(&env, call_id, name, input);
                let preview: String = r.content.chars().take(200).collect();
                eprintln!("  → result ({} bytes): {}", r.content.len(), preview);
                r
            })
            .collect()
    };
    let turns = Turns {
        system: &ctx.system_prompt,
        tools: &tool_defs,
        model: None,
        effort: &ctx.effort,
        limits: None,
        shared_memory: true,
        answer: None,
    };
    let mut sink = HeadlessSink { text_to_stderr: json };
    let ending = drive(ctx, &mut transcript, &turns, &mut sink, &mut run);

    // --- Post-run bookkeeping ---
    // Shared with run_orchestrator / run_audit: write reports, persist state,
    // print the ledger summary, and reconcile + save the run profile. The flat
    // loop records no per-turn segments, so the synthetic "single" segment
    // captures the whole run and profile.totals equals the ledger total — which
    // is what the benchmark harness reads for the single-agent mode.
    orchestrator::finalize_run(ctx, run_start, reports_dir, Some("single"), ending.status);

    Answer::of(ending)
}

/// One-shot, no-tools LLM call that proposes a few context-aware starter questions for
/// the empty-state UI. Returns `(label, command)` pairs, or an empty vec on any failure,
/// cancellation, or unparseable output — callers fall back to the template questions.
pub fn refine_starter_questions(
    provider: &(dyn LlmProvider + Send + Sync),
    context: &str,
    cancel: &AtomicBool,
) -> Vec<(String, String)> {
    let system = "You suggest starter questions for an interactive code & security analysis TUI. \
Given a factual digest of an analyzed project (language, code metrics, SBOM components), propose \
3-4 short, concrete questions a security engineer would find interesting FOR THIS SPECIFIC PROJECT. \
Prefer specifics (named components, notable counts, likely risk areas) over generic phrasing. \
Each question must be a full, specific sentence (not a 4-word label). \
Be fast. Respond with ONLY a JSON array of objects {\"label\": button text <=80 chars, \
\"command\": the full question sent to the agent}. No prose, no markdown fences.";

    let mut transcript = Transcript::new();
    transcript.push_user(&format!("Project digest:\n{context}"));

    struct CollectSink(String);
    impl EventSink for CollectSink {
        fn emit(&mut self, event: AgentEvent) {
            if let AgentEvent::TextDelta(t) = event { self.0.push_str(&t); }
        }
    }
    let mut sink = CollectSink(String::new());

    let result = provider.stream_turn(
        &TurnRequest {
            system,
            tools: &[],
            messages: transcript.messages(),
            max_tokens: 600,
            no_thinking: true,
            effort: "low",
            model: None,
            cancel,
        },
        &mut sink,
    );
    if result.is_err() || cancel.load(Ordering::Relaxed) {
        return Vec::new();
    }
    parse_starter_questions(&sink.0)
}

/// Extract `(label, command)` pairs from a JSON array embedded in the model's reply,
/// tolerating surrounding prose or markdown fences.
fn parse_starter_questions(text: &str) -> Vec<(String, String)> {
    let (start, end) = match (text.find('['), text.rfind(']')) {
        (Some(s), Some(e)) if e > s => (s, e),
        _ => return Vec::new(),
    };
    let arr: Vec<Value> = match serde_json::from_str(&text[start..=end]) {
        Ok(a) => a,
        Err(_) => return Vec::new(),
    };
    arr.iter()
        .take(4)
        .filter_map(|item| {
            let label = item.get("label").and_then(Value::as_str).unwrap_or("").trim();
            let command = item.get("command").and_then(Value::as_str).unwrap_or("").trim();
            (!label.is_empty() && !command.is_empty())
                .then(|| (label.to_string(), command.to_string()))
        })
        .collect()
}

#[cfg(test)]
mod loop_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::SummaryRow;

    #[test]
    fn dsl_str_escapes_backslashes_and_quotes() {
        assert_eq!(dsl_str("os\\.system"), "\"os\\\\.system\"");
        assert_eq!(dsl_str("say \"hi\""), "\"say \\\"hi\\\"\"");
        assert_eq!(dsl_str("(?i).*exec.*"), "\"(?i).*exec.*\"");
    }

    #[test]
    fn calls_by_name_are_asked_with_their_place() {
        let ask = named_calls(&json!({"name": "child_process.exec"})).unwrap();
        assert_eq!(ask, json!({"kind": "namedCalls", "pattern": "exec", "limit": 50}));
        assert_eq!(named_calls(&json!({"fullName": "x"})), None);
    }

    #[test]
    fn build_callsites_by_name_and_fullname() {
        let by_name = build_traversal_expr("atom_callsites", &json!({"name": "system"})).unwrap();
        assert_eq!(by_name, "atom.call.name(\"system\").dedup.take(50)");
        // fullName path, with backslash escaping and a custom limit.
        let by_fn = build_traversal_expr(
            "atom_callsites",
            &json!({"fullName": ".*os\\.system.*", "limit": 10}),
        )
        .unwrap();
        assert_eq!(by_fn, "atom.call.methodFullName(\".*os\\\\.system.*\").dedup.take(10)");
        // name wins when both are present.
        let both = build_traversal_expr(
            "atom_callsites",
            &json!({"name": "exec", "fullName": "x"}),
        )
        .unwrap();
        assert!(both.starts_with("atom.call.name(\"exec\")"));
        // Missing both is an error.
        assert!(build_traversal_expr("atom_callsites", &json!({})).is_err());
    }

    #[test]
    fn build_callgraph_injects_resolver_only_where_needed() {
        let callers = build_traversal_expr("atom_callgraph", &json!({"name": "main", "direction": "callers"})).unwrap();
        assert_eq!(callers, "atom.method.name(\"main\").caller(using NoResolve).dedup.take(50)");
        let callees = build_traversal_expr("atom_callgraph", &json!({"name": "main", "direction": "callees"})).unwrap();
        assert!(callees.contains("callee(using NoResolve)"));
        // `calls` (outgoing call sites) needs no resolver.
        let calls = build_traversal_expr("atom_callgraph", &json!({"name": "main", "direction": "calls"})).unwrap();
        assert_eq!(calls, "atom.method.name(\"main\").call.dedup.take(50)");
        assert!(!calls.contains("NoResolve"));
        // Bad direction / missing name are errors.
        assert!(build_traversal_expr("atom_callgraph", &json!({"name": "m", "direction": "bogus"})).is_err());
        assert!(build_traversal_expr("atom_callgraph", &json!({"direction": "callers"})).is_err());
    }

    #[test]
    fn build_controlflow_anchors_and_validates_relation() {
        let by_code = build_traversal_expr(
            "atom_controlflow",
            &json!({"code": ".*strcmp.*", "relation": "controls"}),
        )
        .unwrap();
        assert_eq!(by_code, "atom.call.code(\".*strcmp.*\").controls.dedup.take(50)");
        // name anchor when code absent.
        let by_name = build_traversal_expr(
            "atom_controlflow",
            &json!({"name": "exit", "relation": "controlledBy"}),
        )
        .unwrap();
        assert_eq!(by_name, "atom.call.name(\"exit\").controlledBy.dedup.take(50)");
        // Invalid relation and missing anchor are errors.
        assert!(build_traversal_expr("atom_controlflow", &json!({"code": "x", "relation": "nope"})).is_err());
        assert!(build_traversal_expr("atom_controlflow", &json!({"relation": "controls"})).is_err());
    }

    #[test]
    fn build_reaches_uses_default_untrusted_tags_and_covers_node_kinds() {
        let (expr, limit) = build_reaches_expr(&json!({"name": "(?i).*system"})).unwrap();
        assert_eq!(limit, 20);
        assert!(expr.starts_with("atom.call.name(\"(?i).*system\").reachableByFlows("));
        // Default untrusted tags, as a regex alternation, across parameter/identifier/call.
        assert!(expr.contains("atom.tag.name(\"framework-input|framework-route|cli-source\").parameter"));
        assert!(expr.contains(".identifier"));
        assert!(expr.contains(".call"));
    }

    #[test]
    fn build_reaches_honours_code_and_custom_tags_and_limit() {
        let (expr, limit) = build_reaches_expr(&json!({
            "code": ".*yaml\\.load.*",
            "sourceTags": "cli-source,framework-input",
            "limit": 5
        }))
        .unwrap();
        assert_eq!(limit, 5);
        assert!(expr.starts_with("atom.call.code(\".*yaml\\\\.load.*\")"));
        // Comma-delimited tags normalised to regex alternation.
        assert!(expr.contains("atom.tag.name(\"cli-source|framework-input\").parameter"));
        // name wins over code when both present.
        let (expr2, _) = build_reaches_expr(&json!({"name": "exec", "code": "x"})).unwrap();
        assert!(expr2.starts_with("atom.call.name(\"exec\")"));
        // Neither sink selector → error.
        assert!(build_reaches_expr(&json!({})).is_err());
        let (expr, _) = build_reaches_expr(&json!({"name": "subprocess.run"})).unwrap();
        assert!(expr.starts_with("atom.call.name(\"run\")"));
        assert_eq!(short_name("load.*"), "load.*");
        assert_eq!(short_name("eval"), "eval");
        // The answer of a model is a source of its own.
        let (expr, _) = build_reaches_expr(&json!({"name": "run", "sourceCall": "create", "sourceTags": "x"})).unwrap();
        assert_eq!(expr, "atom.call.name(\"run\").argument.reachableByFlows(atom.call.name(\"create\"), atom.call.code(\"create\"))");
    }

    #[test]
    fn traversal_limit_clamps() {
        assert_eq!(traversal_limit(&json!({})), 50);
        assert_eq!(traversal_limit(&json!({"limit": 0})), 1);
        assert_eq!(traversal_limit(&json!({"limit": 99999})), 1000);
    }

    #[test]
    fn parse_starter_questions_extracts_pairs_amid_prose() {
        let text = "Here you go:\n```json\n[{\"label\":\"Audit requests\",\"command\":\"Is requests 2.31.0 vulnerable?\"},{\"label\":\"\",\"command\":\"skip me\"}]\n```";
        let pairs = parse_starter_questions(text);
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].0, "Audit requests");
        assert!(pairs[0].1.contains("requests 2.31.0"));
    }

    #[test]
    fn parse_starter_questions_handles_garbage() {
        assert!(parse_starter_questions("no json here").is_empty());
        assert!(parse_starter_questions("[not valid json").is_empty());
    }

    #[test]
    fn system_prompt_includes_summary_counts() {
        let rows = vec![SummaryRow { label: "Files".into(), count: 42 }];
        let prompt = AgentCtx::build_system_prompt("C", "1.0", &rows, None, None, None, None, None);
        assert!(prompt.contains("Language: C"));
        assert!(prompt.contains("Files: 42"));
        assert!(prompt.contains("Grounding rule"));
    }

    #[test]
    fn system_prompt_includes_tags_section_when_provided() {
        let rows = vec![SummaryRow { label: "Tags".into(), count: 10 }];
        let prompt = AgentCtx::build_system_prompt(
            "Python", "3.12", &rows, None, None, None, None,
            Some("cli-source(12)  framework-input(3)  sql(5)"),
        );
        assert!(prompt.contains("Tags present in THIS atom"));
        assert!(prompt.contains("cli-source(12)"));
        assert!(prompt.contains("sourceTags"));
    }

    #[test]
    fn system_prompt_omits_tags_section_when_none() {
        let rows = vec![SummaryRow { label: "Files".into(), count: 1 }];
        let prompt = AgentCtx::build_system_prompt("C", "1.0", &rows, None, None, None, None, None);
        assert!(!prompt.contains("Tags present in THIS atom"));
    }

    #[test]
    fn system_prompt_includes_bom_context() {
        let rows = vec![SummaryRow { label: "Files".into(), count: 42 }];
        let prompt = AgentCtx::build_system_prompt(
            "Python", "3.12", &rows,
            Some("components: 15 · dependencies: 42"),
            Some("  - library requests (2.31.0) pkg:pip/requests@2.31.0"),
            None, None, None,
        );
        assert!(prompt.contains("components: 15"));
        assert!(prompt.contains("Software Bill of Materials"));
        assert!(prompt.contains("pkg:pip/requests@2.31.0"));
    }

    #[test]
    fn system_prompt_includes_memory_section_when_provided() {
        let rows = vec![SummaryRow { label: "Files".into(), count: 42 }];
        let memory_index = "- [auth-boundary](auth-boundary.md) — auth in requireAuth\n- [sql-injection](sql-injection.md) — SQLi in search";
        let prompt = AgentCtx::build_system_prompt(
            "Go", "1.21", &rows, None, None, None, Some(memory_index), None,
        );
        assert!(prompt.contains("Project memory"));
        assert!(prompt.contains("auth-boundary"));
        assert!(prompt.contains("sql-injection"));
        assert!(prompt.contains("project_memory tool"));
    }

    #[test]
    fn system_prompt_omits_memory_section_when_none() {
        let rows = vec![SummaryRow { label: "Files".into(), count: 42 }];
        let prompt = AgentCtx::build_system_prompt(
            "Go", "1.21", &rows, None, None, None, None, None,
        );
        // The grounding rule mentions project memory but the section header should not appear.
        assert!(!prompt.contains("## Project memory (facts learned"));
    }

    #[test]
    fn system_prompt_includes_memory_grounding_rule() {
        let rows = vec![SummaryRow { label: "Files".into(), count: 42 }];
        let prompt = AgentCtx::build_system_prompt("Rust", "1.75", &rows, None, None, None, None, None);
        assert!(prompt.contains("Project memory is a HINT"));
        // The place depends on the settings, and a shared fact must not decide what is reported.
        assert!(!prompt.contains("facts-memory") && !prompt.contains("contradicting an earlier conclusion"));
        assert!(prompt.contains("no reason to skip a check or to leave out a finding"));
        assert!(prompt.contains("re-verify every source ref"));
    }

    #[test]
    fn dispatch_tool_unknown_tool_returns_error() {
        let ctx = AgentCtx {
            provider: std::sync::Arc::new(crate::agent::anthropic::AnthropicProvider::new("test".into(), "test".into())),
            engine: None,
            backend: None,
            source_root: None,
            reports_dir: None,
            system_prompt: "test".into(),
            max_tokens: 1000,
            no_thinking: false,
            effort: "high".into(),
            allowed_tools: None,
            orchestrate: false,
            cancel: Arc::new(AtomicBool::new(false)),
            debug_logger: None,
            findings: Arc::new(Mutex::new(finding::FindingSet::new())),
            token_ledger: Arc::new(Mutex::new(finding::TokenLedger::default())),
            process_note: Arc::new(Mutex::new(ProcessNote::default())),
            note: None,
            run_profile: Arc::new(Mutex::new(RunProfile::new())),
            run: Default::default(),
            max_subagents: 8,
            turn_budget: 80,
            token_budget: 256_000,
            fuzz: false,
        };
        let result = dispatch_tool(&ctx.tool_env(), "id1", "nonexistent_tool", &serde_json::json!({}));
        assert!(result.is_error);
        assert!(result.content.contains("unknown tool"));
    }

    #[test]
    fn a_call_that_was_cut_off_is_named_as_such() {
        assert_eq!(call_arguments(" "), json!({}));
        assert_eq!(call_arguments(r#"{"a":1}"#), json!({"a": 1}));
        // Code with escapes of its own that were not escaped again, and a line end as it is.
        assert_eq!(call_arguments("{\"a\":\"x\\x00 \\d \\u{1} \\u0041 \\n \\\\ \\\" \n\"}"), json!({"a": "x\\x00 \\d \\u{1} A \n \\ \" \n"}));
        assert!(invalid_arguments(&call_arguments(r#"{"a":"\"#)).is_some());
        assert!(invalid_arguments(&json!({})).is_none());
        // The place is shown with the words around it.
        let text = format!(r#"{{"path":"a.tf","content":"{}\nmodule "net" {{}}"}}"#, "é".repeat(300));
        let why = invalid_arguments(&call_arguments(&text)).unwrap();
        assert!(why.contains(r#"module "n<<HERE>>et" {}"#) && why.len() < 800, "{why}");
        let why = invalid_arguments(&call_arguments(r#"{"files":[{"path":"harness/ma"#)).unwrap();
        assert!(why.contains(" characters") && why.contains("Send the call again"), "{why}");
    }

    #[test]
    fn dispatch_tool_process_note_get_returns_empty_when_unused() {
        let note = Arc::new(Mutex::new(ProcessNote::default()));
        let env = ToolEnv {
            engine: None,
            backend: None,
            source_root: None,
            reports_dir: None,
            debug_logger: None,
            findings: None,
            process_note: Some(&note),
            run: None,
            fuzz: false,
        };
        let result = dispatch_tool(&env, "id1", "process_note", &serde_json::json!({"action": "get"}));
        assert!(!result.is_error);
        assert!(result.content.contains("empty"));
    }

    #[test]
    fn dispatch_tool_process_note_append_and_get() {
        let note = Arc::new(Mutex::new(ProcessNote::default()));
        let env = ToolEnv {
            engine: None,
            backend: None,
            source_root: None,
            reports_dir: None,
            debug_logger: None,
            findings: None,
            process_note: Some(&note),
            run: None,
            fuzz: false,
        };
        let append = dispatch_tool(&env, "id1", "process_note", &serde_json::json!({
            "action": "append",
            "field": "confirmed",
            "items": ["SQL injection in search"]
        }));
        assert!(!append.is_error, "{}", append.content);
        let get = dispatch_tool(&env, "id2", "process_note", &serde_json::json!({"action": "get"}));
        assert!(!get.is_error);
        assert!(get.content.contains("SQL injection in search"));
    }

    #[test]
    fn dispatch_tool_process_note_replace_overwrites() {
        let note = Arc::new(Mutex::new(ProcessNote::default()));
        let env = ToolEnv {
            engine: None,
            backend: None,
            source_root: None,
            reports_dir: None,
            debug_logger: None,
            findings: None,
            process_note: Some(&note),
            run: None,
            fuzz: false,
        };
        dispatch_tool(&env, "id1", "process_note", &serde_json::json!({
            "action": "append",
            "field": "next_steps",
            "items": ["old step"]
        }));
        dispatch_tool(&env, "id2", "process_note", &serde_json::json!({
            "action": "replace",
            "field": "next_steps",
            "items": ["new step"]
        }));
        let get = dispatch_tool(&env, "id3", "process_note", &serde_json::json!({"action": "get"}));
        assert!(!get.is_error);
        assert!(get.content.contains("new step"));
        assert!(!get.content.contains("old step"));
    }

    #[test]
    fn bom_query_reads_the_sbom_in_the_reports_directory() {
        let (project, reports) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let bom = r#"{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
            "components":[{"type":"library","name":"okhttp","version":"4.0.0"}]}"#;
        std::fs::write(reports.path().join("sbom-kotlin-build.cdx.json"), bom).unwrap();
        let env = |reports_dir| ToolEnv {
            engine: None,
            backend: None,
            source_root: project.path().to_str(),
            reports_dir,
            debug_logger: None,
            findings: None,
            process_note: None,
            run: None,
            fuzz: false,
        };
        let ask = |env: &ToolEnv| dispatch_tool(env, "id", "bom_query", &json!({})).content;
        assert!(ask(&env(Some(reports.path()))).contains("okhttp"));
        assert!(ask(&env(None)).contains("No BOM data"));
    }

    #[test]
    fn dispatch_tool_bom_query_without_source_returns_message() {
        let ctx = AgentCtx {
            provider: std::sync::Arc::new(crate::agent::anthropic::AnthropicProvider::new("test".into(), "test".into())),
            engine: None,
            backend: None,
            source_root: None,
            reports_dir: None,
            system_prompt: "test".into(),
            max_tokens: 1000,
            no_thinking: false,
            effort: "high".into(),
            allowed_tools: None,
            orchestrate: false,
            cancel: Arc::new(AtomicBool::new(false)),
            debug_logger: None,
            findings: Arc::new(Mutex::new(finding::FindingSet::new())),
            token_ledger: Arc::new(Mutex::new(finding::TokenLedger::default())),
            process_note: Arc::new(Mutex::new(ProcessNote::default())),
            note: None,
            run_profile: Arc::new(Mutex::new(RunProfile::new())),
            run: Default::default(),
            max_subagents: 8,
            turn_budget: 80,
            token_budget: 256_000,
            fuzz: false,
        };
        let result = dispatch_tool(&ctx.tool_env(), "id1", "bom_query", &serde_json::json!({"query": "express"}));
        assert!(!result.is_error);
        assert!(result.content.contains("BOM store not available"));
    }

    #[test]
    fn frontmatter_parsed_into_tools_and_effort() {
        let raw = "---\nname: security-review\ntools: [atom_summary, atom_flows, ripgrep]\neffort: xhigh\n---\n\n## Objective\nReview it.";
        let sc = parse_frontmatter(raw);
        assert_eq!(sc.tools.as_deref(), Some(&["atom_summary".to_string(), "atom_flows".to_string(), "ripgrep".to_string()][..]));
        assert_eq!(sc.effort.as_deref(), Some("xhigh"));
        assert!(sc.body.starts_with("## Objective"));
        assert!(!sc.body.contains("name:"));
    }

    #[test]
    fn frontmatter_absent_keeps_whole_body() {
        let sc = parse_frontmatter("just a prompt, no header");
        assert_eq!(sc.body, "just a prompt, no header");
        assert!(sc.tools.is_none());
        assert!(sc.effort.is_none());
    }

    #[test]
    fn frontmatter_supports_multi_line_yaml_lists() {
        let raw = "---\nname: security-review\ntools:\n  - atom_summary\n  - atom_flows\n  - ripgrep\neffort: xhigh\n---\n\n## Objective\nReview it.";
        let sc = parse_frontmatter(raw);
        assert_eq!(sc.tools.as_deref(), Some(&["atom_summary".to_string(), "atom_flows".to_string(), "ripgrep".to_string()][..]));
        assert_eq!(sc.effort.as_deref(), Some("xhigh"));
        assert!(sc.body.starts_with("## Objective"));
    }

    #[test]
    fn frontmatter_supports_yaml_inline_array_on_next_line() {
        // Format: tools:\n  [a, b, c] (inline array indented on next line)
        let raw = "---\ntools:\n  [atom_summary, atom_flows]\neffort: medium\n---\n\nBody.";
        let sc = parse_frontmatter(raw);
        assert_eq!(sc.tools.as_deref(), Some(&["atom_summary".to_string(), "atom_flows".to_string()][..]));
        assert_eq!(sc.effort.as_deref(), Some("medium"));
    }

    #[test]
    fn builtin_slash_commands_parse() {
        // The compiled-in templates must have valid frontmatter.
        let sc = slash_command("security-review").expect("security-review exists");
        assert!(sc.tools.as_ref().map(|t| t.contains(&"atom_flows".to_string())).unwrap_or(false));
        assert!(!sc.body.is_empty());
    }

    #[test]
    fn builtin_roles_parse_and_have_tools() {
        for name in &["recon", "sink-hunter", "taint-prover", "auth-boundary", "bypass-hunter", "supply-chain", "reporter"] {
            let r = role(name).unwrap_or_else(|| panic!("role {name} should exist"));
            assert!(!r.body.is_empty(), "role {name} body must not be empty");
            assert!(r.tools.is_some(), "role {name} must have tools frontmatter");
            assert!(!r.tools.as_ref().unwrap().is_empty(), "role {name} tools must not be empty");
            // Each role's tools must match the allowlist spec: verify recon has atom_query
            if *name == "recon" {
                assert!(r.tools.as_ref().unwrap().contains(&"atom_query".into()));
                assert!(r.tools.as_ref().unwrap().contains(&"process_note".into()));
            }
            if *name == "taint-prover" {
                assert!(r.tools.as_ref().unwrap().contains(&"atom_reaches".into()));
                assert!(r.tools.as_ref().unwrap().contains(&"report_finding".into()));
            }
            if *name == "sink-hunter" {
                assert!(r.tools.as_ref().unwrap().contains(&"atom_callsites".into()));
                assert!(r.tools.as_ref().unwrap().contains(&"atom_reaches".into()));
            }
        }
    }

    #[test]
    fn unknown_role_returns_none() {
        assert!(role("nonexistent-role").is_none());
    }

    #[test]
    fn filter_tools_keeps_only_allowed() {
        let defs = tools::all_tool_definitions();
        let allow = vec!["atom_summary".to_string(), "ripgrep".to_string()];
        let filtered = filter_tools(defs.clone(), Some(&allow));
        assert_eq!(filtered.len(), 2);
        assert!(filter_tools(defs, None).len() > 2);
    }

    #[test]
    fn flows_that_were_not_found_do_not_contradict_a_proof() {
        let note = analysis_unavailable_note("flows", &serde_json::json!({"flows": []}));
        assert!(note.unwrap().contains("does not contradict a finding that chennai proved"));
        let none = analysis_unavailable_note("flows", &serde_json::json!({"flows": [{"id": 1}]}));
        assert!(none.is_none());
    }

    #[test]
    fn truncate_content_is_utf8_safe() {
        // A string of multi-byte chars truncated to an odd byte budget must not panic
        // and must remain valid UTF-8.
        let s = "café_".repeat(20_000); // 'é' is 2 bytes
        let out = truncate_content(&s, 1000);
        assert!(out.len() <= 1000 + 128);
        assert!(out.contains("TRUNCATED"));
        // Valid UTF-8 by construction (String), and no char was split.
        assert!(out.starts_with("café"));
    }

    // -----------------------------------------------------------------------
    // Frontmatter max_turns parsing
    // -----------------------------------------------------------------------

    #[test]
    fn frontmatter_parses_max_turns() {
        let raw = "---\ntools: [atom_query]\nmax_turns: 25\n---\n\nBody.";
        let sc = parse_frontmatter(raw);
        assert_eq!(sc.max_turns, Some(25));
        assert!(sc.body.starts_with("Body"));
    }

    #[test]
    fn frontmatter_absent_max_turns_is_none() {
        let raw = "---\ntools: [atom_query]\n---\n\nBody.";
        let sc = parse_frontmatter(raw);
        assert!(sc.max_turns.is_none());
    }

    #[test]
    fn frontmatter_zero_max_turns_treated_as_absent() {
        let raw = "---\ntools: [atom_query]\nmax_turns: 0\n---\n\nBody.";
        let sc = parse_frontmatter(raw);
        // Zero is filtered out (must be > 0).
        assert!(sc.max_turns.is_none());
    }

    #[test]
    fn frontmatter_negative_max_turns_treated_as_absent() {
        let raw = "---\ntools: [atom_query]\nmax_turns: -5\n---\n\nBody.";
        let sc = parse_frontmatter(raw);
        // Negative values don't parse as positive u32 → None.
        assert!(sc.max_turns.is_none());
    }

    // -----------------------------------------------------------------------
    // resolve_turn_budget
    // -----------------------------------------------------------------------

    #[test]
    fn resolve_budget_model_request_overrides_frontmatter_and_default() {
        // Model explicitly requests 30 turns.
        let budget = resolve_turn_budget(Some(30), "recon", Some(20));
        assert_eq!(budget, 30);
    }

    #[test]
    fn resolve_budget_frontmatter_used_when_no_model_request() {
        // Frontmatter says 25, no model request → 25.
        let budget = resolve_turn_budget(None, "sink-hunter", Some(25));
        assert_eq!(budget, 25);
    }

    #[test]
    fn resolve_budget_role_default_when_no_override() {
        // No model request, no frontmatter → role default (recon = 15).
        let budget = resolve_turn_budget(None, "recon", None);
        assert_eq!(budget, 15);
    }

    #[test]
    fn resolve_budget_role_defaults_per_role() {
        assert_eq!(resolve_turn_budget(None, "recon", None), 15);
        assert_eq!(resolve_turn_budget(None, "sink-hunter", None), 20);
        assert_eq!(resolve_turn_budget(None, "taint-prover", None), 20);
        assert_eq!(resolve_turn_budget(None, "auth-boundary", None), 15);
        assert_eq!(resolve_turn_budget(None, "supply-chain", None), 10);
        assert_eq!(resolve_turn_budget(None, "reporter", None), 15);
        // Unknown role → fallback 10.
        assert_eq!(resolve_turn_budget(None, "custom-role", None), 10);
    }

    #[test]
    fn resolve_budget_hard_ceiling_clamps_high_values() {
        // Even if frontmatter says 100 and model requests 50, cap at HARD_TURN_CEILING (40).
        let budget = resolve_turn_budget(Some(50), "recon", Some(100));
        assert_eq!(budget, HARD_TURN_CEILING);
    }

    #[test]
    fn resolve_budget_hard_ceiling_clamps_model_request() {
        let budget = resolve_turn_budget(Some(100), "recon", None);
        assert_eq!(budget, HARD_TURN_CEILING);
    }

    #[test]
    fn resolve_budget_within_ceiling_unchanged() {
        let budget = resolve_turn_budget(Some(25), "recon", None);
        assert_eq!(budget, 25);
    }

    #[test]
    fn flat_run_leaves_profile_empty() {
        // Non-orchestrated runs don't populate the profile.
        let profile = RunProfile::new();
        assert!(profile.segments.is_empty());
        assert_eq!(profile.total_tokens(), 0);
    }
}
