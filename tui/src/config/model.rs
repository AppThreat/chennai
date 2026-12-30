//! The provider, the model and the effort of the agent, and where its key comes from, as the interfaces
//! show them. The key itself is never part of what is said.

use super::{Config, ProviderKind};
use crate::app::App;
use crate::model::{Cell, ResultTable};
use crate::shared::environment;
use crate::views::one_line;
use toml_edit::{DocumentMut, Item};

/// What the command line of a run says, which wins over the file.
#[derive(Debug, Clone, Default)]
pub struct Given {
    pub provider: Option<String>,
    pub model: Option<String>,
    pub effort: Option<String>,
    /// Whether a key was passed.
    pub key: bool,
}

/// What the text of a config file says about the model, and what else decides.
#[derive(Debug, Clone)]
pub struct Chosen {
    /// The provider that is used, which may not be the one of the file.
    pub provider: ProviderKind,
    /// The model of the file, empty without one.
    pub model: String,
    pub effort: String,
    /// What wins over the file, for the provider, the model and the effort.
    pub wins: [Option<&'static str>; 3],
    /// Where the key of the provider comes from, or that there is none.
    pub key: String,
    pub key_is_there: bool,
}

fn is_set(name: &str) -> bool {
    environment::var(name).is_some_and(|value| !value.is_empty())
}

/// Where the key of `provider` comes from, or that there is none.
pub fn key_words(provider: &ProviderKind, passed: bool) -> String {
    let variables = provider.key_variables();
    match variables.iter().find(|v| is_set(v)) {
        _ if passed => "The key was passed with --api-key.".to_string(),
        Some(name) => format!("The key comes from the variable {name}, which is set."),
        None => format!("No key: the variable {} is not set.", variables.join(" or ")),
    }
}

/// What is to be done when there is no key. chennai has no place where one is typed or kept.
pub fn key_help(provider: &ProviderKind) -> String {
    format!(
        "Set the variable {} to your key in the shell that starts chennai, and start chennai again. chennai never asks for \
         a key and does not keep it.",
        provider.key_variables()[0]
    )
}

/// Read what `text`, a config file, says about the model, in the order in which chennai asks: the
/// command line, the environment, the file.
pub fn chosen(text: &str, given: &Given) -> Chosen {
    let doc = text.parse::<DocumentMut>().unwrap_or_default();
    let word = |key: &str| doc.get(key).and_then(Item::as_str).map(str::to_string);
    let anthropic = ["ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL"].into_iter().find(|v| is_set(v));
    let (provider, provider_wins) = if let Some(given) = &given.provider {
        (Some(given.clone()), Some("--provider"))
    } else if let Some(set) = environment::var("CHENNAI_PROVIDER").filter(|v| !v.is_empty()) {
        (Some(set), Some("CHENNAI_PROVIDER"))
    } else if let Some(name) = anthropic {
        (Some("anthropic".to_string()), Some(name))
    } else {
        (word("provider"), None)
    };
    let provider: ProviderKind = provider.and_then(|p| p.parse().ok()).unwrap_or(ProviderKind::Anthropic);
    let model_wins = match &given.model {
        Some(_) => Some("--model"),
        None => is_set("CHENNAI_MODEL").then_some("CHENNAI_MODEL"),
    };
    Chosen {
        key: key_words(&provider, given.key),
        key_is_there: given.key || provider.key_variables().iter().any(|v| is_set(v)),
        provider,
        model: word("model").unwrap_or_default(),
        effort: word("effort").unwrap_or_else(|| "medium".to_string()),
        wins: [provider_wins, model_wins, given.effort.is_some().then_some("--effort")],
    }
}

/// What a session was started with.
#[derive(Debug, Clone)]
pub struct InUse {
    provider: ProviderKind,
    model: String,
    effort: String,
    key: String,
}

impl InUse {
    pub(crate) fn of(config: &Config) -> InUse {
        let passed = config.api_key.is_some() && config.api_key != Config::key_from_env(&config.provider);
        InUse {
            provider: config.provider.clone(),
            model: config.model.clone(),
            effort: config.effort.clone(),
            key: key_words(&config.provider, passed),
        }
    }
}

impl App {
    /// The provider of the session, and where its key comes from or that there is none.
    pub fn provider_and_key(&self) -> (ProviderKind, String) {
        match &self.model_in_use {
            Some(used) => (used.provider.clone(), used.key.clone()),
            None => (ProviderKind::Anthropic, key_words(&ProviderKind::Anthropic, false)),
        }
    }

    /// Why the agent cannot be asked, for a session without a model, and the command that says what to do.
    pub fn no_model(&self) -> String {
        format!("The agent has no model. {} :settings shows what is set and what to do.", self.provider_and_key().1)
    }

    /// `:settings`: what is set, and where each of it is changed. Nothing is changed here.
    pub(crate) fn settings_command(&mut self, text: &str) {
        let theme = match Config::theme() {
            None => "auto".to_string(),
            Some(Ok(name)) => name,
            Some(Err(why)) => why,
        };
        let file = Config::config_path();
        let about = match std::fs::read_to_string(&file) {
            Err(_) => "It is not there yet. Make it to keep settings.".to_string(),
            Ok(text) => match Config::problem(&text) {
                Some(why) => format!("chennai cannot read it: {why}"),
                None => "chennai reads it when it starts.".to_string(),
            },
        };
        let mut rows = vec![["Theme".to_string(), theme, ":theme changes it".to_string()]];
        if let Some(used) = &self.model_in_use {
            let row = |name: &str, value: &str, how: &str| [name.to_string(), value.to_string(), how.to_string()];
            rows.extend([
                row("Provider", &used.provider.to_string(), "provider in the file: \"anthropic\" or \"openai\""),
                row("Model", &used.model, "model in the file"),
                row("Effort", &used.effort, "effort in the file: low, medium, high, xhigh or max"),
                row("Key", &used.key, "Set the variable in the shell that starts chennai. The file has no place for it."),
            ]);
        }
        rows.push(["File".to_string(), file.display().to_string(), about]);
        let cell = |v: String, k: &str| Cell { v: one_line(&v), k: k.into() };
        let rows: Vec<Vec<Cell>> = rows
            .into_iter()
            .map(|[name, value, how]| vec![cell(name, "name"), cell(value, "text"), cell(how, "text")])
            .collect();
        let total = rows.len();
        let columns = ["Setting", "Now", "How to change it"].map(String::from).to_vec();
        self.install_table(ResultTable { title: "Settings".into(), columns, rows, total: total as _, offset: 0 }, None);
        let status = "a change of the file or of a variable counts when chennai is started again".to_string();
        self.repl.record(text, status.clone(), true);
        self.status = status;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Summary;

    #[test]
    fn what_wins_over_the_file_is_named_and_a_key_is_never_said() {
        let given = Given { provider: Some("openai".into()), model: Some("x".into()), effort: None, key: true };
        let chosen = chosen("provider = \"anthropic\"\nmodel = \"m\"\neffort = \"high\"\n", &given);
        assert_eq!((chosen.provider, chosen.model.as_str(), chosen.effort.as_str()), (ProviderKind::OpenAI, "m", "high"));
        assert_eq!(chosen.wins, [Some("--provider"), Some("--model"), None]);
        assert_eq!(chosen.key, "The key was passed with --api-key.");
    }

    #[test]
    fn the_settings_are_a_table_that_names_the_file_and_not_the_key() {
        let mut app = App::new(None, "x".into(), Summary::default(), None);
        let config = Config::load(Some("openai"), Some("made-up"), Some("sk-secret"));
        app.model_in_use = Some(InUse::of(&config));
        app.execute(":settings");
        let table = app.output.clone().unwrap();
        let said: String = table.rows.iter().flatten().map(|c| format!("{} | ", c.v)).collect();
        for part in ["Theme", "openai", "made-up", "config.toml", "Key"] {
            assert!(said.contains(part), "{part}: {said}");
        }
        assert!(!said.contains("sk-secret"), "{said}");
    }

    #[test]
    fn a_question_without_a_model_names_the_reason_and_the_way_to_the_settings() {
        let mut app = App::new(None, "x".into(), Summary::default(), None);
        for asked in ["/explain", "/audit", "is this code safe to run"] {
            app.execute(asked);
            let said = &app.repl.entries.last().unwrap().status;
            assert!(said.contains("no model") && said.contains(":settings"), "{asked}: {said}");
        }
    }
}
