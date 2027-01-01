//! Agent configuration loaded from `~/.config/chennai/config.toml`, environment variables, and CLI
//! overrides. Follows the convention: CLI > env > config file > defaults.

pub mod file;
pub mod model;

use serde::Deserialize;
use crate::agent::budget::{AUDIT_TOKEN_BUDGET, DEFAULT_TOKEN_BUDGET};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Provider kind.
/// Parse the value of `--role-model`.
pub fn role_model(value: &str) -> Result<(String, String), String> {
    match value.split_once('=') {
        Some((role, setting)) if crate::agent::roles::is_valid_role_name(role) && !setting.is_empty() => {
            Ok((role.into(), setting.into()))
        }
        _ => Err("expected role=value, for example reporter=claude-sonnet-5-6".into()),
    }
}

/// Parse the value of `--role-effort`.
pub fn role_effort(value: &str) -> Result<(String, String), String> {
    let (role, effort) = role_model(value)?;
    if !["low", "medium", "high", "xhigh", "max"].contains(&effort.as_str()) {
        return Err("effort is one of low, medium, high, xhigh, max".into());
    }
    Ok((role, effort))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderKind {
    Anthropic,
    OpenAI,
}

impl std::str::FromStr for ProviderKind {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "anthropic" => Ok(ProviderKind::Anthropic),
            "openai" | "openai-compatible" => Ok(ProviderKind::OpenAI),
            other => Err(format!(
                "unknown provider '{other}'; expected 'anthropic' or 'openai'"
            )),
        }
    }
}

impl ProviderKind {
    /// The environment variables that the key is read from, the one that wins first.
    pub fn key_variables(&self) -> &'static [&'static str] {
        match self {
            ProviderKind::Anthropic => &["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"],
            ProviderKind::OpenAI => &["OPENAI_API_KEY"],
        }
    }
}

impl std::fmt::Display for ProviderKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProviderKind::Anthropic => write!(f, "anthropic"),
            ProviderKind::OpenAI => write!(f, "openai"),
        }
    }
}

/// The on-disk config shape (TOML).
#[derive(Debug, Clone, Default, Deserialize)]
struct FileConfig {
    provider: Option<String>,
    model: Option<String>,
    base_url: Option<String>,
    effort: Option<String>,
    compaction_tokens: Option<usize>,
    conversations: Option<bool>,
    /// Where chennai keeps what it makes for projects.
    work_dir: Option<PathBuf>,
    /// The terminal that chennai opens. Any value is taken here, so that a wrong one does not
    /// lose the rest of the file; [`crate::terminals::resolve`] reports it.
    terminal: Option<toml::Value>,
}

/// The `[limits]` table of the config file: how much an interface with several sessions does at
/// once. Each value has a default that suits one machine of one person.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Engines that are open at once.
    pub engines: usize,
    /// The most that the engines may hold together, as a part of the memory in percent.
    pub engine_memory_percent: u64,
    /// Heavy analyzers and atom builds at once.
    pub analyzers: usize,
    /// Calls of the model at once.
    pub model_calls: usize,
    /// Workflows that run at once. The others wait in a queue.
    pub workflows: usize,
    /// Conversations with the agent that are answered at once, over all open projects. The
    /// others wait their turn.
    pub conversations: usize,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct LimitsFile {
    #[serde(default)]
    limits: LimitsTable,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct LimitsTable {
    engines: Option<usize>,
    engine_memory_percent: Option<u64>,
    analyzers: Option<usize>,
    model_calls: Option<usize>,
    workflows: Option<usize>,
    conversations_at_once: Option<usize>,
}

impl Limits {
    /// From the config file of the user.
    pub fn load() -> Self {
        let written = std::fs::read_to_string(Config::config_path()).unwrap_or_default();
        Self::read(&written, crate::machine::memory())
    }

    /// From the text of a config file.
    pub fn from_text(text: &str) -> Self {
        Self::read(text, crate::machine::memory())
    }

    /// From the text of a config file, on a machine with `memory` bytes where that is known.
    fn read(text: &str, memory: Option<u64>) -> Self {
        let file = toml::from_str::<LimitsFile>(text).unwrap_or_default().limits;
        let large = memory.is_some_and(|bytes| bytes >= 32 * (1 << 30));
        Limits {
            engines: file.engines.unwrap_or(4).max(1),
            engine_memory_percent: file.engine_memory_percent.unwrap_or(25).clamp(1, 100),
            analyzers: file.analyzers.unwrap_or(if large { 2 } else { 1 }).max(1),
            model_calls: file.model_calls.unwrap_or(crate::shared::slots::MODEL_CALLS_AT_ONCE).max(1),
            workflows: file.workflows.unwrap_or(2).max(1),
            conversations: file.conversations_at_once.unwrap_or(crate::app::CONVERSATIONS_AT_ONCE).max(1),
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Where facts are kept for the test that runs in this thread.
    pub(crate) static STORE_OF_TEST: std::cell::Cell<MemoryStore> = const { std::cell::Cell::new(MemoryStore::Files) };
}

/// Where the facts about a project are kept.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MemoryStore {
    /// Files in `.chen` of the project.
    #[default]
    Files,
    /// Notes in the git repository of the project, which can be shared.
    GitNotes,
}

impl MemoryStore {
    pub const ALL: [MemoryStore; 2] = [MemoryStore::Files, MemoryStore::GitNotes];

    /// The word for it in the settings.
    pub fn word(self) -> &'static str {
        match self {
            MemoryStore::Files => "files",
            MemoryStore::GitNotes => "git-notes",
        }
    }

    pub fn read(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|store| store.word() == word.trim())
    }
}

/// Resolved agent configuration.
#[derive(Debug, Clone)]
pub struct Config {
    pub provider: ProviderKind,
    pub model: String,
    pub base_url: Option<String>,
    pub api_key: Option<String>,
    pub enabled: bool,
    /// Anthropic `output_config.effort` (`low` | `medium` | `high` | `xhigh` | `max`).
    /// Defaults to `medium`; ignored by providers that don't support it.
    pub effort: String,
    /// Conversation size in estimated tokens past which a new one starts from a summary. Set by
    /// `compaction_tokens` in the config file; unset, it follows the model's context window.
    pub compaction_tokens: Option<usize>,
    /// Models and effort per role, from `--role-model` and `--role-effort`.
    pub role_models: BTreeMap<String, String>,
    pub role_efforts: BTreeMap<String, String>,
    /// When true, omit the `thinking` block from request bodies (for providers that don't support
    /// Anthropic's adaptive thinking parameter, e.g. DeepSeek's Anthropic-compatible endpoint).
    pub no_thinking: bool,
    /// When true, tool calls (atom_*, bom_*, rusi_*, golem_*, kosi_*, dosai_*, blint_*)
    /// are logged to timestamped JSON files under `.chen/chennai-debug-logs/`.
    pub debug: bool,
    /// When true, the agent uses the orchestrator loop which delegates analysis
    /// to focused sub-agents with isolated contexts.
    pub orchestrate: bool,
    /// Maximum number of sub-agents the orchestrator may spawn in a single run.
    /// Hard cap — the one guaranteed termination backstop. Default 8.
    pub max_subagents: usize,
    /// Advisory global turn budget. When exceeded, a warning is surfaced but
    /// sub-agents are still spawned. Default 80.
    pub turn_budget: u64,
    /// Advisory global token budget. When exceeded, a warning is surfaced but
    /// sub-agents are still spawned. Default 256,000. Hard ceiling — no
    /// configuration source can raise it above this value.
    pub token_budget: u64,
    /// The budget the user chose with `--token-budget` or `CHENNAI_TOKEN_BUDGET`, if any.
    pub requested_token_budget: Option<u64>,
    /// Whether an interface keeps its conversations below `.chen`; `conversations = false` in the
    /// config file or `--no-conversations` turns it off.
    pub conversations: bool,
    /// The agent may write fuzz targets and run them. `--allow-fuzz` alone sets it: no file and no
    /// variable does, since the project or an agent could bring one.
    pub allow_fuzz: bool,
}

impl Config {
    /// Load from the default config path, then apply env-var and CLI overrides.
    #[cfg(test)]
    pub fn load(cli_provider: Option<&str>, cli_model: Option<&str>, cli_api_key: Option<&str>) -> Self {
        Self::load_with_base_url(cli_provider, cli_model, cli_api_key, None, false, None, false, None, None, None)
    }

    /// The token budget of an `audit` run.
    pub fn audit_token_budget(&self) -> u64 {
        self.requested_token_budget.unwrap_or(AUDIT_TOKEN_BUDGET)
    }

    // One CLI parameter per user-facing flag; precedence resolution keeps them
    // separate rather than bundling into a struct that would just be unpacked here.
    #[allow(clippy::too_many_arguments)]
    pub fn load_with_base_url(cli_provider: Option<&str>, cli_model: Option<&str>, cli_api_key: Option<&str>, cli_base_url: Option<&str>, cli_no_thinking: bool, cli_effort: Option<&str>, cli_orchestrate: bool, cli_max_subagents: Option<usize>, cli_turn_budget: Option<u64>, cli_token_budget: Option<u64>) -> Self {
        let file_cfg = Self::load_file();

        // Precedence for the provider: explicit choice (CLI flag or CHENNAI_PROVIDER) >
        // inferred from Anthropic env vars > config file > default. An Anthropic auth
        // token or base URL in the environment (as set by Claude Code and Anthropic
        // gateways) implies the anthropic provider unless the user chose one explicitly.
        let anthropic_env_present =
            env_var("ANTHROPIC_AUTH_TOKEN").is_some() || env_var("ANTHROPIC_BASE_URL").is_some();
        let provider = cli_provider
            .map(|s| s.to_string())
            .or_else(|| env_var("CHENNAI_PROVIDER"))
            .or_else(|| anthropic_env_present.then(|| "anthropic".to_string()))
            .or(file_cfg.provider)
            .unwrap_or_else(|| "anthropic".to_string());
        let provider: ProviderKind = provider.parse().unwrap_or(ProviderKind::Anthropic);

        let model = cli_model
            .map(|s| s.to_string())
            .or_else(|| env_var("CHENNAI_MODEL"))
            .or(file_cfg.model)
            .or_else(|| gateway_model(&provider, cli_base_url.is_some()))
            .unwrap_or_else(default_model);

        let base_url = cli_base_url
            .map(|s| s.to_string())
            .or_else(|| env_var("CHENNAI_BASE_URL"))
            .or_else(|| {
                // Honor Claude Code's `ANTHROPIC_BASE_URL` when targeting Anthropic.
                if provider == ProviderKind::Anthropic {
                    env_var("ANTHROPIC_BASE_URL")
                } else {
                    None
                }
            })
            .or(file_cfg.base_url);

        let api_key = cli_api_key
            .map(|s| s.to_string())
            .or_else(|| Self::key_from_env(&provider));

        let enabled = api_key.is_some();

        let effort = cli_effort
            .map(|s| s.to_string())
            .or(file_cfg.effort)
            .unwrap_or_else(|| "medium".to_string());

        let max_subagents = cli_max_subagents
            .or_else(|| env_var("CHENNAI_MAX_SUBAGENTS").and_then(|s| s.parse::<usize>().ok()))
            .unwrap_or(8);

        let turn_budget = cli_turn_budget
            .or_else(|| env_var("CHENNAI_TURN_BUDGET").and_then(|s| s.parse::<u64>().ok()))
            .unwrap_or(80);

        let requested_token_budget = cli_token_budget
            .or_else(|| env_var("CHENNAI_TOKEN_BUDGET").and_then(|s| s.parse::<u64>().ok()));
        let token_budget = requested_token_budget.unwrap_or(DEFAULT_TOKEN_BUDGET);

        // Orchestrated mode is enabled by the `--orchestrate` CLI flag or the
        // user-controlled `CHENNAI_ORCHESTRATE` env var. A project manifest can
        // never turn it on — only the shape of a run, not its initiation.
        let orchestrate = cli_orchestrate
            || env_var("CHENNAI_ORCHESTRATE")
                .map(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
                .unwrap_or(false);

        let compaction_tokens = file_cfg.compaction_tokens;
        let (role_models, role_efforts) = Default::default();

        let conversations = file_cfg.conversations.unwrap_or(true);

        Config { allow_fuzz: false, conversations, provider, model, base_url, api_key, enabled, no_thinking: cli_no_thinking, effort, compaction_tokens, role_models, role_efforts, debug: false, orchestrate, max_subagents, turn_budget, token_budget, requested_token_budget }
    }

    /// The value of `terminal` in the text of a config file.
    pub(crate) fn terminal_in(text: &str) -> Option<toml::Value> {
        toml::from_str::<FileConfig>(text).ok()?.terminal
    }

    /// `theme` of the config file of the user: a word, or why it is none.
    pub fn theme() -> Option<Result<String, String>> {
        // By itself, so that a wrong value of another key does not take it away.
        let table = std::fs::read_to_string(Self::config_path()).ok()?.parse::<toml::Table>().ok()?;
        table.get("theme").map(|value| match value.as_str().map(str::trim) {
            Some(word) if !word.is_empty() => Ok(word.to_string()),
            _ => Err(format!("theme in {} is not the name of a theme", Self::config_path().display())),
        })
    }

    /// `rescan` of the config file of the user: whether saving a file analyzes the code again,
    /// or why it is neither.
    pub fn rescan_on_save() -> Result<bool, String> {
        Self::rescan_in(&std::fs::read_to_string(Self::config_path()).unwrap_or_default())
    }

    pub(crate) fn rescan_in(text: &str) -> Result<bool, String> {
        let table = text.parse::<toml::Table>().unwrap_or_default();
        match table.get("rescan").map(|value| value.as_str()) {
            None | Some(Some("ask")) => Ok(false),
            Some(Some("on-save")) => Ok(true),
            Some(_) => Err("rescan in config.toml is ask or on-save; ask counts".into()),
        }
    }

    /// Where facts are kept: `CHENNAI_MEMORY_STORE`, or `memory_store` of the config file of the user,
    /// and what is wrong with the one that counts. No file of a project is asked.
    pub fn memory_store() -> (MemoryStore, Option<String>) {
        // The settings of whoever runs the tests are not theirs.
        #[cfg(test)]
        return (STORE_OF_TEST.get(), None);
        #[cfg(not(test))]
        {
            let file = std::fs::read_to_string(Self::config_path()).unwrap_or_default();
            Self::memory_store_in(env_var("CHENNAI_MEMORY_STORE").as_deref(), &file)
        }
    }

    pub(crate) fn memory_store_in(variable: Option<&str>, text: &str) -> (MemoryStore, Option<String>) {
        // By itself, so that a wrong value takes no other key away.
        let table = text.parse::<toml::Table>().unwrap_or_default();
        let (from, word) = match (variable, table.get("memory_store")) {
            (Some(word), _) => ("CHENNAI_MEMORY_STORE", Some(word)),
            (None, Some(value)) => ("memory_store in config.toml", value.as_str()),
            (None, None) => return Default::default(),
        };
        match word.and_then(MemoryStore::read) {
            Some(store) => (store, None),
            None => (MemoryStore::Files, Some(format!("{from} is files or git-notes; files counts"))),
        }
    }

    /// Why chennai would not read `text` as its config file, and so would go by none of it.
    pub fn problem(text: &str) -> Option<String> {
        let why = toml::from_str::<FileConfig>(text).err().or_else(|| toml::from_str::<LimitsFile>(text).err())?;
        Some(why.to_string().trim().to_string())
    }

    /// Read the config file at `~/.config/chennai/config.toml`.
    fn load_file() -> FileConfig {
        let path = Self::config_path();
        std::fs::read_to_string(&path)
            .ok()
            .and_then(|content| toml::from_str::<FileConfig>(&content).ok())
            .unwrap_or_default()
    }

    /// `work_dir` of the config file of the user, which may start with `~/`.
    pub fn work_dir() -> Result<Option<PathBuf>, String> {
        let Some(dir) = Self::load_file().work_dir else { return Ok(None) };
        let dir = match (dir.strip_prefix("~"), std::env::home_dir()) {
            (Ok(below), Some(home)) => home.join(below),
            _ => dir,
        };
        if !dir.is_absolute() {
            return Err(format!("work_dir in {} is not an absolute path", Self::config_path().display()));
        }
        Ok(Some(dir))
    }

    /// Path to the per-user config file.
    pub(crate) fn config_path() -> PathBuf {
        Self::config_dir().join("config.toml")
    }

    /// chennai's own folder of the user's settings, which is never inside a project.
    pub fn config_dir() -> PathBuf {
        let home = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .unwrap_or_else(|_| ".".into());
        PathBuf::from(home).join(".config").join("chennai")
    }

    /// Read the provider-specific API key from the expected environment variables.
    /// For Anthropic, `ANTHROPIC_API_KEY` takes precedence over `ANTHROPIC_AUTH_TOKEN`
    /// (the latter is the variable Claude Code and Anthropic-compatible gateways set).
    fn key_from_env(provider: &ProviderKind) -> Option<String> {
        provider.key_variables().iter().find_map(|v| env_var(v))
    }
}

/// Read an environment variable, treating an empty value as unset.
fn env_var(name: &str) -> Option<String> {
    crate::shared::environment::var(name).filter(|s| !s.is_empty())
}

/// The model of a gateway that Claude Code was set up for, which is named beside its address. It counts
/// only when that address is used.
fn gateway_model(provider: &ProviderKind, other_address: bool) -> Option<String> {
    let used = *provider == ProviderKind::Anthropic
        && !other_address
        && env_var("CHENNAI_BASE_URL").is_none()
        && env_var("ANTHROPIC_BASE_URL").is_some();
    used.then(|| env_var("ANTHROPIC_DEFAULT_OPUS_MODEL")).flatten()
}

fn default_model() -> String {
    // Use the bare alias, never a date-suffixed snapshot (those are deprecated and 404 after
    // retirement).
    "claude-opus-5-6".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    static ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn provider_kind_parsing() {
        assert_eq!("anthropic".parse::<ProviderKind>().unwrap(), ProviderKind::Anthropic);
        assert_eq!("Anthropic".parse::<ProviderKind>().unwrap(), ProviderKind::Anthropic);
        assert_eq!("openai".parse::<ProviderKind>().unwrap(), ProviderKind::OpenAI);
        assert_eq!("openai-compatible".parse::<ProviderKind>().unwrap(), ProviderKind::OpenAI);
        assert!("unknown".parse::<ProviderKind>().is_err());
    }

    #[test]
    fn default_model_is_opus_5_6() {
        // §1.6: never a deprecated date-suffixed snapshot.
        assert_eq!(default_model(), "claude-opus-5-6");
    }

    #[test]
    fn a_wrong_store_for_facts_is_reported_and_takes_no_other_key_away() {
        let read = |variable, text| Config::memory_store_in(variable, text);
        let notes = "memory_store = \"git-notes\"\nmodel = \"m\"\n";
        assert_eq!(read(None, ""), (MemoryStore::Files, None));
        assert_eq!(read(None, notes), (MemoryStore::GitNotes, None));
        assert_eq!(read(Some("files"), notes), (MemoryStore::Files, None));
        assert_eq!(read(Some("git-notes"), ""), (MemoryStore::GitNotes, None));
        for (variable, text, from) in [
            (Some("notes"), notes, "CHENNAI_MEMORY_STORE"),
            (None, "memory_store = \"notes\"\nmodel = \"m\"\n", "config.toml"),
            (None, "memory_store = 3\nmodel = \"m\"\n", "config.toml"),
        ] {
            let (store, problem) = read(variable, text);
            assert!(store == MemoryStore::Files && problem.unwrap().contains(from), "{text}");
            assert_eq!(Config::problem(text), None);
            assert_eq!(toml::from_str::<FileConfig>(text).unwrap().model.as_deref(), Some("m"));
        }
    }

    #[test]
    fn default_effort_is_medium() {
        let _guard = ENV_MUTEX.lock().unwrap();
        let cfg = Config::load(None, None, None);
        assert_eq!(cfg.effort, "medium");
    }

    #[test]
    fn cli_effort_overrides_default() {
        let _guard = ENV_MUTEX.lock().unwrap();
        let cfg = Config::load_with_base_url(None, None, None, None, false, Some("xhigh"), false, None, None, None);
        assert_eq!(cfg.effort, "xhigh");
    }

    #[test]
    fn load_with_cli_overrides() {
        let _guard = ENV_MUTEX.lock().unwrap();
        // Without env var, config loading gracefully produces disabled config.
        let prev_anthropic = std::env::var("ANTHROPIC_API_KEY").ok();
        let prev_openai = std::env::var("OPENAI_API_KEY").ok();
        unsafe {
            std::env::remove_var("ANTHROPIC_API_KEY");
            std::env::remove_var("OPENAI_API_KEY");
        }
        let cfg = Config::load(Some("openai"), Some("gpt-4o"), None);
        assert_eq!(cfg.provider, ProviderKind::OpenAI);
        assert_eq!(cfg.model, "gpt-4o");
        assert!(!cfg.enabled);
        // Restore env vars.
        unsafe {
            if let Some(k) = prev_anthropic { std::env::set_var("ANTHROPIC_API_KEY", k); }
            if let Some(k) = prev_openai { std::env::set_var("OPENAI_API_KEY", k); }
        }
    }

    #[test]
    fn env_vars_set_provider_model_base_url_and_cli_overrides_env() {
        let _guard = ENV_MUTEX.lock().unwrap();
        let prev = [
            ("CHENNAI_PROVIDER", std::env::var("CHENNAI_PROVIDER").ok()),
            ("CHENNAI_MODEL", std::env::var("CHENNAI_MODEL").ok()),
            ("CHENNAI_BASE_URL", std::env::var("CHENNAI_BASE_URL").ok()),
        ];
        unsafe {
            std::env::set_var("CHENNAI_PROVIDER", "openai");
            std::env::set_var("CHENNAI_MODEL", "gpt-4o");
            std::env::set_var("CHENNAI_BASE_URL", "https://example.test/v1");
        }

        // Env vars apply when no CLI flags are given.
        let cfg = Config::load_with_base_url(None, None, None, None, false, None, false, None, None, None);
        assert_eq!(cfg.provider, ProviderKind::OpenAI);
        assert_eq!(cfg.model, "gpt-4o");
        assert_eq!(cfg.base_url.as_deref(), Some("https://example.test/v1"));

        // CLI flags take precedence over env vars.
        let cfg = Config::load_with_base_url(
            Some("anthropic"), Some("claude-x"), None, Some("https://cli.test"), false, None, false, None, None, None,
        );
        assert_eq!(cfg.provider, ProviderKind::Anthropic);
        assert_eq!(cfg.model, "claude-x");
        assert_eq!(cfg.base_url.as_deref(), Some("https://cli.test"));

        unsafe {
            for (k, v) in prev {
                match v {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }
        }
    }

    #[test]
    fn key_from_env_checks_correct_var() {
        let _guard = ENV_MUTEX.lock().unwrap();
        let prev = std::env::var("ANTHROPIC_API_KEY").ok();
        unsafe { std::env::remove_var("ANTHROPIC_API_KEY"); }

        assert!(Config::key_from_env(&ProviderKind::Anthropic).is_none());
        // Set and test
        unsafe { std::env::set_var("ANTHROPIC_API_KEY", "sk-test-xxx"); }
        let key = Config::key_from_env(&ProviderKind::Anthropic);
        assert_eq!(key.as_deref(), Some("sk-test-xxx"));

        unsafe {
            match prev {
                Some(val) => std::env::set_var("ANTHROPIC_API_KEY", val),
                None => std::env::remove_var("ANTHROPIC_API_KEY"),
            }
        }
    }

    #[test]
    fn key_from_env_falls_back_to_auth_token() {
        let _guard = ENV_MUTEX.lock().unwrap();
        let prev_key = std::env::var("ANTHROPIC_API_KEY").ok();
        let prev_tok = std::env::var("ANTHROPIC_AUTH_TOKEN").ok();
        unsafe {
            std::env::remove_var("ANTHROPIC_API_KEY");
            std::env::set_var("ANTHROPIC_AUTH_TOKEN", "tok-xyz");
        }
        // With no ANTHROPIC_API_KEY, the auth-token variable is used.
        assert_eq!(Config::key_from_env(&ProviderKind::Anthropic).as_deref(), Some("tok-xyz"));
        // ANTHROPIC_API_KEY, when present, wins over ANTHROPIC_AUTH_TOKEN.
        unsafe { std::env::set_var("ANTHROPIC_API_KEY", "sk-primary"); }
        assert_eq!(Config::key_from_env(&ProviderKind::Anthropic).as_deref(), Some("sk-primary"));
        unsafe {
            match prev_key { Some(v) => std::env::set_var("ANTHROPIC_API_KEY", v), None => std::env::remove_var("ANTHROPIC_API_KEY") }
            match prev_tok { Some(v) => std::env::set_var("ANTHROPIC_AUTH_TOKEN", v), None => std::env::remove_var("ANTHROPIC_AUTH_TOKEN") }
        }
    }

    #[test]
    fn anthropic_base_url_env_used_for_anthropic_provider() {
        let _guard = ENV_MUTEX.lock().unwrap();
        let prev_chennai = std::env::var("CHENNAI_BASE_URL").ok();
        let prev_anthropic = std::env::var("ANTHROPIC_BASE_URL").ok();
        unsafe {
            std::env::remove_var("CHENNAI_BASE_URL");
            std::env::set_var("ANTHROPIC_BASE_URL", "https://gateway.test/anthropic");
        }
        // Anthropic provider honors ANTHROPIC_BASE_URL when CHENNAI_BASE_URL is unset.
        let cfg = Config::load_with_base_url(Some("anthropic"), None, None, None, false, None, false, None, None, None);
        assert_eq!(cfg.base_url.as_deref(), Some("https://gateway.test/anthropic"));
        // The model that is named beside that address counts with it only.
        let prev_model = std::env::var("ANTHROPIC_DEFAULT_OPUS_MODEL").ok();
        unsafe { std::env::set_var("ANTHROPIC_DEFAULT_OPUS_MODEL", "glm-5.3[1m]"); }
        assert_eq!(gateway_model(&ProviderKind::Anthropic, false).as_deref(), Some("glm-5.3[1m]"));
        assert_eq!(gateway_model(&ProviderKind::Anthropic, true), None);
        assert_eq!(gateway_model(&ProviderKind::OpenAI, false), None);
        unsafe {
            std::env::set_var("CHENNAI_BASE_URL", "https://primary.test/v1");
            assert_eq!(gateway_model(&ProviderKind::Anthropic, false), None);
            match prev_model { Some(v) => std::env::set_var("ANTHROPIC_DEFAULT_OPUS_MODEL", v), None => std::env::remove_var("ANTHROPIC_DEFAULT_OPUS_MODEL") }
        }
        // CHENNAI_BASE_URL takes precedence when both are set.
        unsafe { std::env::set_var("CHENNAI_BASE_URL", "https://primary.test/v1"); }
        let cfg = Config::load_with_base_url(Some("anthropic"), None, None, None, false, None, false, None, None, None);
        assert_eq!(cfg.base_url.as_deref(), Some("https://primary.test/v1"));
        unsafe {
            match prev_chennai { Some(v) => std::env::set_var("CHENNAI_BASE_URL", v), None => std::env::remove_var("CHENNAI_BASE_URL") }
            match prev_anthropic { Some(v) => std::env::set_var("ANTHROPIC_BASE_URL", v), None => std::env::remove_var("ANTHROPIC_BASE_URL") }
        }
    }

    #[test]
    fn anthropic_env_infers_provider() {
        let _guard = ENV_MUTEX.lock().unwrap();
        let prev_prov = std::env::var("CHENNAI_PROVIDER").ok();
        let prev_tok = std::env::var("ANTHROPIC_AUTH_TOKEN").ok();
        unsafe {
            std::env::remove_var("CHENNAI_PROVIDER");
            std::env::set_var("ANTHROPIC_AUTH_TOKEN", "tok-infer");
        }
        // No explicit provider, but an Anthropic auth token is set → anthropic.
        let cfg = Config::load_with_base_url(None, None, None, None, false, None, false, None, None, None);
        assert_eq!(cfg.provider, ProviderKind::Anthropic);
        // An explicit CLI provider still wins over the inference.
        let cfg = Config::load_with_base_url(Some("openai"), None, None, None, false, None, false, None, None, None);
        assert_eq!(cfg.provider, ProviderKind::OpenAI);
        unsafe {
            match prev_prov { Some(v) => std::env::set_var("CHENNAI_PROVIDER", v), None => std::env::remove_var("CHENNAI_PROVIDER") }
            match prev_tok { Some(v) => std::env::set_var("ANTHROPIC_AUTH_TOKEN", v), None => std::env::remove_var("ANTHROPIC_AUTH_TOKEN") }
        }
    }

    #[test]
    fn budget_defaults_match_expected() {
        let _guard = ENV_MUTEX.lock().unwrap();
        let cfg = Config::load_with_base_url(None, None, None, None, false, None, false, None, None, None);
        assert_eq!(cfg.max_subagents, 8);
        assert_eq!(cfg.turn_budget, 80);
        assert_eq!(cfg.token_budget, 256_000);
    }

    #[test]
    fn cli_max_subagents_overrides_default() {
        let _guard = ENV_MUTEX.lock().unwrap();
        let cfg = Config::load_with_base_url(None, None, None, None, false, None, false, Some(12), None, None);
        assert_eq!(cfg.max_subagents, 12);
    }

    #[test]
    fn cli_turn_budget_overrides_default() {
        let _guard = ENV_MUTEX.lock().unwrap();
        let cfg = Config::load_with_base_url(None, None, None, None, false, None, false, None, Some(200), None);
        assert_eq!(cfg.turn_budget, 200);
    }

    #[test]
    fn cli_token_budget_overrides_default() {
        let _guard = ENV_MUTEX.lock().unwrap();
        let cfg = Config::load_with_base_url(None, None, None, None, false, None, false, None, None, Some(200_000));
        assert_eq!(cfg.token_budget, 200_000);
    }

    #[test]
    fn a_budget_the_user_chose_is_not_clamped() {
        let _guard = ENV_MUTEX.lock().unwrap();
        let cfg = Config::load_with_base_url(None, None, None, None, false, None, false, None, None, Some(3_000_000));
        assert_eq!(cfg.token_budget, 3_000_000);
        assert_eq!(cfg.audit_token_budget(), 3_000_000);

        let prev = std::env::var("CHENNAI_TOKEN_BUDGET").ok();
        unsafe { std::env::set_var("CHENNAI_TOKEN_BUDGET", "5000000"); }
        let from_env = Config::load_with_base_url(None, None, None, None, false, None, false, None, None, None);
        unsafe { std::env::remove_var("CHENNAI_TOKEN_BUDGET"); }
        let unset = Config::load_with_base_url(None, None, None, None, false, None, false, None, None, None);
        if let Some(value) = prev {
            unsafe { std::env::set_var("CHENNAI_TOKEN_BUDGET", value); }
        }
        assert_eq!(from_env.audit_token_budget(), 5_000_000);
        assert_eq!(unset.token_budget, DEFAULT_TOKEN_BUDGET);
        assert_eq!(unset.audit_token_budget(), AUDIT_TOKEN_BUDGET);
    }

    #[test]
    fn env_var_max_subagents_overrides_default() {
        let _guard = ENV_MUTEX.lock().unwrap();
        let prev = std::env::var("CHENNAI_MAX_SUBAGENTS").ok();
        unsafe { std::env::set_var("CHENNAI_MAX_SUBAGENTS", "16"); }
        let cfg = Config::load_with_base_url(None, None, None, None, false, None, false, None, None, None);
        assert_eq!(cfg.max_subagents, 16);
        unsafe {
            match prev { Some(val) => std::env::set_var("CHENNAI_MAX_SUBAGENTS", val), None => std::env::remove_var("CHENNAI_MAX_SUBAGENTS") }
        }
    }

    #[test]
    fn env_var_turn_budget_overrides_default() {
        let _guard = ENV_MUTEX.lock().unwrap();
        let prev = std::env::var("CHENNAI_TURN_BUDGET").ok();
        unsafe { std::env::set_var("CHENNAI_TURN_BUDGET", "200"); }
        let cfg = Config::load_with_base_url(None, None, None, None, false, None, false, None, None, None);
        assert_eq!(cfg.turn_budget, 200);
        unsafe {
            match prev { Some(val) => std::env::set_var("CHENNAI_TURN_BUDGET", val), None => std::env::remove_var("CHENNAI_TURN_BUDGET") }
        }
    }

    #[test]
    fn cli_budget_overrides_env_var() {
        let _guard = ENV_MUTEX.lock().unwrap();
        let prev = std::env::var("CHENNAI_TOKEN_BUDGET").ok();
        unsafe { std::env::set_var("CHENNAI_TOKEN_BUDGET", "5_000_000"); }
        // The command line wins over the environment.
        let cfg = Config::load_with_base_url(None, None, None, None, false, None, false, None, None, Some(200_000));
        assert_eq!(cfg.token_budget, 200_000);
        unsafe {
            match prev { Some(val) => std::env::set_var("CHENNAI_TOKEN_BUDGET", val), None => std::env::remove_var("CHENNAI_TOKEN_BUDGET") }
        }
    }

    #[test]
    fn env_var_enables_orchestrate() {
        let _guard = ENV_MUTEX.lock().unwrap();
        let prev = std::env::var("CHENNAI_ORCHESTRATE").ok();

        unsafe { std::env::set_var("CHENNAI_ORCHESTRATE", "true"); }
        let cfg = Config::load_with_base_url(None, None, None, None, false, None, false, None, None, None);
        assert!(cfg.orchestrate, "CHENNAI_ORCHESTRATE=true should enable orchestration");

        unsafe { std::env::set_var("CHENNAI_ORCHESTRATE", "0"); }
        let cfg = Config::load_with_base_url(None, None, None, None, false, None, false, None, None, None);
        assert!(!cfg.orchestrate, "CHENNAI_ORCHESTRATE=0 should not enable orchestration");

        // CLI flag wins regardless of env.
        unsafe { std::env::set_var("CHENNAI_ORCHESTRATE", "0"); }
        let cfg = Config::load_with_base_url(None, None, None, None, false, None, true, None, None, None);
        assert!(cfg.orchestrate, "--orchestrate should enable even when env is off");

        unsafe {
            match prev { Some(val) => std::env::set_var("CHENNAI_ORCHESTRATE", val), None => std::env::remove_var("CHENNAI_ORCHESTRATE") }
        }
    }
}

#[cfg(test)]
mod limit_tests {
    use super::Limits;

    #[test]
    fn the_limits_follow_the_file_and_else_the_machine() {
        let small = Limits::read("", Some(16 << 30));
        assert_eq!((small.engines, small.analyzers, small.model_calls, small.workflows), (4, 1, 4, 2));
        assert_eq!(Limits::read("", Some(64 << 30)).analyzers, 2);
        let asked = Limits::read("model = \"x\"\n[limits]\nengines = 1\nworkflows = 0\n", None);
        assert_eq!((asked.engines, asked.workflows, asked.engine_memory_percent), (1, 1, 25));
    }
}
