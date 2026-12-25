//! What is remembered between runs, in chennai's own configuration folder and never in a
//! project.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const RECENT: usize = 8;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    /// Light or dark as the system is.
    #[default]
    System,
    Light,
    Dark,
}

impl Theme {
    pub fn next(self) -> Theme {
        match self {
            Theme::System => Theme::Light,
            Theme::Light => Theme::Dark,
            Theme::Dark => Theme::System,
        }
    }

    pub fn words(self) -> &'static str {
        match self {
            Theme::System => "as the system",
            Theme::Light => "light",
            Theme::Dark => "dark",
        }
    }

    pub fn parse(word: &str) -> Option<Theme> {
        [Theme::System, Theme::Light, Theme::Dark]
            .into_iter()
            .find(|t| word == if *t == Theme::System { "system" } else { t.words() })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub theme: Theme,
    pub width: f32,
    pub height: f32,
    /// The section that was open last.
    pub section: String,
    /// The projects that were opened, the last one first.
    pub recent: Vec<PathBuf>,
}

impl Settings {
    /// The file of the settings.
    pub fn file() -> PathBuf {
        chennai::config::Config::config_dir().join("gui.json")
    }

    pub fn load(file: &Path) -> Settings {
        let text = std::fs::read_to_string(file).unwrap_or_default();
        serde_json::from_str(&text).unwrap_or_default()
    }

    /// Write the settings. What cannot be written is not remembered, which stops nothing.
    pub fn save(&self, file: &Path) {
        let Ok(text) = serde_json::to_string_pretty(self) else { return };
        if let Some(folder) = file.parent()
            && std::fs::create_dir_all(folder).is_ok()
            && let Err(e) = std::fs::write(file, text)
        {
            eprintln!("chennai-gui: the settings were not saved: {e}");
        }
    }

    pub fn opened(&mut self, path: &Path) {
        self.recent.retain(|p| p != path);
        self.recent.insert(0, path.to_path_buf());
        self.recent.truncate(RECENT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_project_is_remembered_once_and_the_last_is_first() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("sub/gui.json");
        let mut settings = Settings { theme: Theme::Dark, ..Default::default() };
        for name in ["a", "b", "a"] {
            settings.opened(Path::new(name));
        }
        settings.save(&file);
        let read = Settings::load(&file);
        assert_eq!(read.recent, [PathBuf::from("a"), PathBuf::from("b")]);
        assert_eq!(read, settings);
        assert_eq!(Settings::load(&dir.path().join("none")), Settings::default());
    }
}
