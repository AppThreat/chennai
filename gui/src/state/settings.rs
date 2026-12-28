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
    pub fn words(self) -> &'static str {
        match self {
            Theme::System => "system",
            Theme::Light => "light",
            Theme::Dark => "dark",
        }
    }

    pub fn parse(word: &str) -> Option<Theme> {
        [Theme::System, Theme::Light, Theme::Dark]
            .into_iter()
            .find(|t| word == t.words())
    }
}

/// Whether the system is asked to tell what happens while the window is not in front.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Notifications {
    #[default]
    On,
    Off,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub theme: Theme,
    /// The name of a colour theme, or `ghostty` for the one that Ghostty shows. Empty for the
    /// terminal light and dark ones, which `theme` chooses between.
    pub scheme: String,
    /// Whether the theme was chosen in the window. Without that the `theme` of config.toml counts.
    pub theme_chosen: bool,
    /// Whether the theme that is used is that of config.toml, which is not written here.
    #[serde(skip)]
    pub from_config: bool,
    /// The size of the text of code; 0 is the usual one.
    pub code_size: f32,
    /// Whether long lines of code are wrapped.
    pub wrap: bool,
    pub width: f32,
    pub height: f32,
    /// The section that was open last.
    pub section: String,
    /// The projects that were opened, the last one first.
    pub recent: Vec<PathBuf>,
    /// Where the last export was saved.
    pub export_folder: Option<PathBuf>,
    pub notifications: Notifications,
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

    /// Write the settings. A file that cannot be read as settings is kept beside the new one, and a
    /// file that is read only is left as it is.
    pub fn save(&self, file: &Path) -> Result<(), String> {
        let write = || -> std::io::Result<()> {
            if let Some(folder) = file.parent() {
                std::fs::create_dir_all(folder)?;
            }
            if let Ok(old) = std::fs::read(file) {
                if file.metadata()?.permissions().readonly() {
                    return Err(std::io::Error::other("the file is read only"));
                }
                if serde_json::from_slice::<Settings>(&old).is_err() {
                    std::fs::write(file.with_extension("json.damaged"), old)?;
                }
            }
            let mut kept = self.clone();
            if kept.from_config {
                (kept.theme, kept.scheme) = (Theme::System, String::new());
            }
            std::fs::write(file, serde_json::to_string_pretty(&kept)?)
        };
        write().map_err(|e| format!("The settings were not saved in {}: {e}", file.display()))
    }

    /// Take the word of `--theme`: light, dark, system, ghostty or the name of a theme. It is as
    /// if it was chosen in the window.
    pub fn theme_word(&mut self, word: &str) {
        (self.theme, self.scheme) = Settings::of_word(word);
        self.chose_theme();
    }

    /// The theme of the window is the user's choice from now on.
    pub fn chose_theme(&mut self) {
        (self.theme_chosen, self.from_config) = (true, false);
    }

    /// Take `theme` of config.toml, unless a theme was chosen in the window. Settings from before
    /// that was written down have a theme that is not the usual one when one was chosen.
    pub fn follow_config(&mut self, word: &str) -> bool {
        if self.theme_chosen || self.theme != Theme::System || !self.scheme.is_empty() {
            return false;
        }
        (self.theme, self.scheme) = Settings::of_word(word);
        self.from_config = true;
        true
    }

    /// What a word for a theme means to the window. Those about the terminal leave it as the
    /// system is.
    fn of_word(word: &str) -> (Theme, String) {
        match Theme::parse(word) {
            Some(theme) => (theme, String::new()),
            None if matches!(word, "auto" | "no-color" | "16-color") => (Theme::System, String::new()),
            None => (Theme::System, word.to_string()),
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
        settings.save(&file).unwrap();
        let read = Settings::load(&file);
        assert_eq!(read.recent, [PathBuf::from("a"), PathBuf::from("b")]);
        assert_eq!(read, settings);
        assert_eq!(Settings::load(&dir.path().join("none")), Settings::default());
    }

    #[test]
    fn a_file_without_the_newer_settings_is_read_and_a_word_names_a_theme() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("gui.json");
        std::fs::write(&file, r#"{"theme": "dark", "width": 900.0, "height": 600.0, "section": "Files", "recent": []}"#).unwrap();
        let mut read = Settings::load(&file);
        assert_eq!((read.theme, read.scheme.as_str(), read.code_size, read.wrap), (Theme::Dark, "", 0.0, false));
        read.theme_word("Dracula");
        assert_eq!((read.theme, read.scheme.as_str()), (Theme::System, "Dracula"));
        read.theme_word("light");
        assert_eq!((read.theme, read.scheme.as_str()), (Theme::Light, ""));
        // A file from before the setting has notifications on.
        assert_eq!(read.notifications, Notifications::On);
    }

    #[test]
    fn the_theme_of_the_config_file_counts_until_one_is_chosen_in_the_window() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("gui.json");
        let mut settings = Settings::default();
        assert!(settings.follow_config("Nord"));
        assert_eq!(settings.scheme, "Nord");
        settings.save(&file).unwrap();
        let mut read = Settings::load(&file);
        assert_eq!((read.theme, read.scheme.as_str()), (Theme::System, ""));
        assert!(read.follow_config("16-color") && read.scheme.is_empty());
        read.theme_word("system");
        assert!(!read.follow_config("Nord") && read.scheme.is_empty());
    }

    #[test]
    fn a_damaged_file_is_kept_and_a_read_only_one_is_left() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("gui.json");
        std::fs::write(&file, "{ \"theme\": ").unwrap();
        assert_eq!(Settings::load(&file), Settings::default());
        Settings::default().save(&file).unwrap();
        assert_eq!(std::fs::read_to_string(dir.path().join("gui.json.damaged")).unwrap(), "{ \"theme\": ");

        let before = std::fs::read(&file).unwrap();
        let mut permissions = file.metadata().unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&file, permissions).unwrap();
        let why = Settings { theme: Theme::Dark, ..Default::default() }.save(&file).unwrap_err();
        assert!(why.contains("read only"), "{why}");
        assert_eq!(std::fs::read(&file).unwrap(), before);
    }
}
