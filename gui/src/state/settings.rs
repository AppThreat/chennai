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
    /// Where the last export was saved.
    pub export_folder: Option<PathBuf>,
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
            std::fs::write(file, serde_json::to_string_pretty(self)?)
        };
        write().map_err(|e| format!("The settings were not saved in {}: {e}", file.display()))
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
