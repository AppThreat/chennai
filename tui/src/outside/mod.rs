//! What chennai shows outside of its own screen: links on the places of files, the progress of
//! work and the title of the window in the terminal, and a status in tmux.
//!
//! Each is written only where the terminal is known to understand it (see [`detect`]), and `links`
//! and `progress` in the config file turn them off. Everything that was written is taken back by
//! [`leave`].

mod detect;
pub mod places;
pub mod say;
pub mod screen;
mod said;
mod tell;
mod uri;

pub use detect::{Terminal, Way, shows_progress};
pub use said::{Said, Shown, Watch};
pub use tell::{Teller, command_progress, leave, leave_screen, part};
pub use uri::Links;

use crate::config::Config;

/// The settings `links` and `progress`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub links: bool,
    /// Progress, the title of the window and the status in tmux.
    pub progress: bool,
    /// What is wrong with a value of the file, which then counts as `auto`.
    pub problems: Vec<String>,
}

impl Settings {
    /// From the config file of the user.
    pub fn load() -> Self {
        Self::from_text(&std::fs::read_to_string(Config::config_path()).unwrap_or_default())
    }

    /// From the text of a config file.
    pub fn from_text(text: &str) -> Self {
        let table = text.parse::<toml::Table>().unwrap_or_default();
        let mut problems = Vec::new();
        let mut on = |name: &str, value: Option<&toml::Value>| match value.map(|v| v.as_str()) {
            None | Some(Some("auto")) => true,
            Some(Some("off")) => false,
            Some(_) => {
                problems.push(format!("{name} in config.toml is auto or off; auto counts"));
                true
            }
        };
        let links = on("links", table.get("links"));
        let progress = on("progress", table.get("progress"));
        Settings { links, progress, problems }
    }
}

/// The value of a variable of the process.
fn variable(name: &str) -> Option<String> {
    crate::shared::environment::var(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_and_off_are_read_and_another_value_is_named() {
        let both = Settings::from_text("");
        assert!(both.links && both.progress && both.problems.is_empty());
        let off = Settings::from_text("links = \"off\"\nprogress = \"auto\"\n");
        assert!(!off.links && off.progress && off.problems.is_empty());
        let wrong = Settings::from_text("links = false\nprogress = \"on\"\n");
        assert!(wrong.links && wrong.progress);
        assert_eq!(wrong.problems.len(), 2);
    }
}
