//! The setting `terminal`: `--terminal`, `CHENNAI_TERMINAL`, the config file, in that order.

use super::Kind;
use crate::config::Config;
use clap::ValueEnum;

/// The environment variable of the setting.
pub const VARIABLE: &str = "CHENNAI_TERMINAL";
/// The option of the setting.
pub const FLAG: &str = "--terminal";

/// What the user wants.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Choice {
    /// The terminal interface stays where it was started.
    #[default]
    Auto,
    Ghostty,
    Rex,
    Tmux,
    /// No terminal is opened.
    Off,
}

impl From<Kind> for Choice {
    fn from(kind: Kind) -> Choice {
        match kind {
            Kind::Ghostty => Choice::Ghostty,
            Kind::Rex => Choice::Rex,
            Kind::Tmux => Choice::Tmux,
        }
    }
}

impl Choice {
    pub fn word(self) -> &'static str {
        match self {
            Choice::Auto => "auto",
            Choice::Ghostty => "ghostty",
            Choice::Rex => "rex",
            Choice::Tmux => "tmux",
            Choice::Off => "off",
        }
    }

    /// The terminal that is named.
    pub fn kind(self) -> Option<Kind> {
        match self {
            Choice::Ghostty => Some(Kind::Ghostty),
            Choice::Rex => Some(Kind::Rex),
            Choice::Tmux => Some(Kind::Tmux),
            Choice::Auto | Choice::Off => None,
        }
    }

    fn read(word: &str) -> Option<Choice> {
        <Choice as ValueEnum>::from_str(word.trim(), true).ok()
    }
}

/// Where the setting that counts comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Flag,
    Variable,
    File,
    Default,
}

impl Source {
    pub fn name(self) -> &'static str {
        match self {
            Source::Flag => FLAG,
            Source::Variable => VARIABLE,
            Source::File => "config.toml",
            Source::Default => "the default",
        }
    }
}

/// The setting that counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    pub choice: Choice,
    pub source: Source,
    /// Why the value of the config file is not used, when it is not one of the words.
    pub problem: Option<String>,
}

fn unknown(name: &str, value: &str) -> String {
    let value = crate::views::one_line(value);
    format!("{name} is \"{value}\"; the terminal is auto, ghostty, rex, tmux or off")
}

/// The setting from the value of `--terminal`, that of `CHENNAI_TERMINAL` and the text of the
/// config file. An unknown value of the variable is an error, one of the file counts as `auto`.
pub fn resolve(flag: Option<Choice>, variable: Option<&str>, file: &str) -> Result<Setting, String> {
    let set = |choice, source| Ok(Setting { choice, source, problem: None });
    if let Some(choice) = flag {
        return set(choice, Source::Flag);
    }
    if let Some(value) = variable.filter(|v| !v.is_empty()) {
        return match Choice::read(value) {
            Some(choice) => set(choice, Source::Variable),
            None => Err(unknown(VARIABLE, value)),
        };
    }
    match Config::terminal_in(file) {
        None => set(Choice::Auto, Source::Default),
        Some(value) => match value.as_str().and_then(Choice::read) {
            Some(choice) => set(choice, Source::File),
            None => {
                let value = value.as_str().map_or_else(|| value.to_string(), str::to_string);
                Ok(Setting {
                    choice: Choice::Auto,
                    source: Source::Default,
                    problem: Some(unknown("terminal in config.toml", &value)),
                })
            }
        },
    }
}

/// The setting of this run, with `flag` of the command line.
pub fn setting(flag: Option<Choice>) -> Result<Setting, String> {
    let file = std::fs::read_to_string(Config::config_dir().join("config.toml")).unwrap_or_default();
    resolve(flag, crate::shared::environment::var(VARIABLE).as_deref(), &file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_flag_wins_over_the_variable_over_the_file_over_the_default() {
        let file = "terminal = \"rex\"\n";
        let counts = |flag, variable, file| {
            let setting = resolve(flag, variable, file).unwrap();
            (setting.choice, setting.source)
        };
        assert_eq!(counts(Some(Choice::Off), Some("ghostty"), file), (Choice::Off, Source::Flag));
        assert_eq!(counts(None, Some("ghostty"), file), (Choice::Ghostty, Source::Variable));
        assert_eq!(counts(None, Some(""), file), (Choice::Rex, Source::File));
        assert_eq!(counts(None, None, "model = \"x\"\n"), (Choice::Auto, Source::Default));
        assert_eq!(counts(None, Some("Rex"), ""), (Choice::Rex, Source::Variable));
    }

    #[test]
    fn an_unknown_value_names_the_words_and_only_that_of_the_file_is_passed_over() {
        let why = resolve(None, Some("iterm"), "").unwrap_err();
        assert!(why.contains("CHENNAI_TERMINAL") && why.contains("auto, ghostty, rex, tmux or off"), "{why}");
        // The flag wins, so the variable is not read.
        assert!(resolve(Some(Choice::Rex), Some("iterm"), "").is_ok());
        for bad in ["terminal = \"kitty\"\n", "terminal = 3\n"] {
            let setting = resolve(None, None, bad).unwrap();
            assert_eq!((setting.choice, setting.source), (Choice::Auto, Source::Default));
            assert!(setting.problem.unwrap().contains("auto, ghostty, rex, tmux or off"));
            // The rest of the file still counts.
            assert_eq!(Config::problem(bad), None);
        }
    }
}
