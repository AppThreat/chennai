//! The chosen theme, and the picker that changes it while one moves through it.

use super::State;
use super::settings::Theme;
use chennai::themes::{BUILTIN, Colors, Places, Scheme, shown};
use rune::{TextEdit, Tx};
use std::sync::Arc;

/// The name in the settings of the theme that follows Ghostty.
pub const GHOSTTY: &str = "ghostty";

#[derive(Default)]
pub struct ThemesState {
    pub places: Places,
    /// The colours of the chosen theme, or of the one that the picker shows. Without them the
    /// theme is the terminal light or dark one.
    pub scheme: Option<Scheme>,
    pub picker: Option<Picker>,
    /// Why the chosen theme could not be read, until it has been said in the window.
    pub problem: Option<String>,
}

/// Which themes the picker lists.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Shade {
    #[default]
    All,
    Light,
    Dark,
}

impl Shade {
    pub const ALL: [Shade; 3] = [Shade::All, Shade::Light, Shade::Dark];
}

/// One entry of the picker.
#[derive(Debug, Clone)]
pub struct Row {
    /// What the settings keep: light or dark, and the name of a theme.
    pub choice: (Theme, String),
    pub name: String,
    /// Or why the theme cannot be used. The terminal ones have no colours of their own.
    pub scheme: Result<Option<Scheme>, String>,
}

impl Row {
    fn fits(&self, words: &[String], shade: Shade) -> bool {
        let name = self.name.to_lowercase();
        let shade = match (shade, &self.scheme, self.choice.0) {
            (Shade::All, ..) => true,
            (shade, Ok(Some(scheme)), _) => [scheme.light, scheme.dark].iter().any(|c| c.dark() == (shade == Shade::Dark)),
            (shade, _, Theme::Light) => shade == Shade::Light,
            (shade, _, Theme::Dark) => shade == Shade::Dark,
            // As the system is either.
            (_, Ok(None), Theme::System) => true,
            _ => false,
        };
        shade && words.iter().all(|w| name.contains(w))
    }
}

pub struct Picker {
    pub query: TextEdit,
    pub shade: Shade,
    pub rows: Arc<Vec<Row>>,
    /// The rows that fit the query and the shade.
    pub shown: Arc<Vec<usize>>,
    /// The chosen one of those.
    pub at: usize,
    /// What Escape goes back to.
    before: ((Theme, String), Option<Scheme>),
    /// Whether the themes of the folders are still being read.
    pub reading: bool,
}

impl Picker {
    fn filter(&mut self, keep: &(Theme, String)) {
        let words: Vec<String> = self.query.text.to_lowercase().split_whitespace().map(String::from).collect();
        let fits = self.rows.iter().enumerate().filter(|(_, r)| r.fits(&words, self.shade)).map(|(i, _)| i);
        self.shown = Arc::new(fits.collect());
        self.at = self.shown.iter().position(|i| self.rows[*i].choice == *keep).unwrap_or(0);
    }

    pub fn chosen(&self) -> Option<&Row> {
        self.shown.get(self.at).map(|i| &self.rows[*i])
    }
}

fn standard() -> Vec<Row> {
    [(Theme::System, "System"), (Theme::Light, "Light"), (Theme::Dark, "Dark")]
        .map(|(theme, name)| Row { choice: (theme, String::new()), name: name.into(), scheme: Ok(None) })
        .into()
}

fn named(name: &str, colours: Result<Colors, String>) -> Row {
    Row { choice: (Theme::System, name.to_string()), name: shown(name), scheme: colours.map(|c| Some(Scheme::one(c))) }
}

/// The rows of everything there is. It reads every theme, for the colours that the list shows.
fn all_rows(places: &Places) -> Vec<Row> {
    let mut rows = standard();
    if places.has_config() {
        let scheme = places.ghostty().map(Some);
        rows.push(Row { choice: (Theme::System, GHOSTTY.into()), name: "As Ghostty".into(), scheme });
    }
    rows.extend(places.names().iter().map(|(name, path)| named(name, Places::colours(name, path.as_deref()))));
    rows
}

impl State {
    /// The name of the theme, as the settings and the sidebar show it.
    pub fn theme_name(&self) -> String {
        match (self.settings.scheme.as_str(), self.settings.theme) {
            ("", Theme::System) => "System".into(),
            ("", Theme::Light) => "Light".into(),
            ("", Theme::Dark) => "Dark".into(),
            (GHOSTTY, _) => "As Ghostty".into(),
            (name, _) => shown(name),
        }
    }

    /// Read the colours of the theme of the settings. This is for the start, before the window:
    /// it is one file, and the window would else be drawn in another theme first.
    pub fn load_theme(&mut self) {
        let loaded = match self.settings.scheme.as_str() {
            "" => Ok(None),
            GHOSTTY => self.themes.places.ghostty().map(Some),
            name => self.themes.places.find(name).map(|c| Some(Scheme::one(c))),
        };
        self.themes.problem = loaded.as_ref().err().cloned();
        self.themes.scheme = loaded.unwrap_or_default();
    }

    /// Say once that the chosen theme could not be read.
    pub fn say_theme_problem(&mut self, tx: &mut Tx) {
        if let Some(why) = self.themes.problem.take() {
            self.toast(why, tx);
        }
    }

    /// Choose the terminal light or dark theme, or the one of the system.
    pub fn set_theme(&mut self, theme: Theme, tx: &mut Tx) {
        self.settings.theme = theme;
        self.settings.scheme.clear();
        self.settings.chose_theme();
        self.themes.scheme = None;
        self.save_settings();
        self.say_unsaved(tx);
    }

    /// Open the list of themes. The window takes each one that is moved to.
    pub fn open_theme_picker(&mut self, tx: &mut Tx) {
        let choice = (self.settings.theme, self.settings.scheme.clone());
        let mut rows = standard();
        rows.extend(BUILTIN.iter().map(|(name, _)| named(name, Places::colours(name, None))));
        let mut picker = Picker {
            query: TextEdit::default(),
            shade: Shade::All,
            rows: Arc::new(rows),
            shown: Arc::default(),
            at: 0,
            before: (choice.clone(), self.themes.scheme),
            reading: true,
        };
        picker.query.focused = true;
        picker.filter(&choice);
        self.themes.picker = Some(picker);
        self.reveal_theme(tx);
        let places = self.themes.places.clone();
        self.jobs.run(
            move || all_rows(&places),
            |s, rows, tx| {
                let current = (s.settings.theme, s.settings.scheme.clone());
                let Some(picker) = &mut s.themes.picker else { return };
                picker.rows = Arc::new(rows);
                picker.reading = false;
                picker.filter(&current);
                // The config of Ghostty may have changed since it was read.
                if let Some(row) = picker.chosen()
                    && row.choice == current
                    && let Ok(scheme) = row.scheme
                {
                    s.themes.scheme = scheme;
                }
                s.reveal_theme(tx);
            },
        );
    }

    fn reveal_theme(&mut self, tx: &mut Tx) {
        if let Some(picker) = &self.themes.picker
            && let Some(at) = picker.shown.get(picker.at)
        {
            tx.scroll_into_view_in("theme-list", format!("theme-{at}"));
        }
    }

    /// Show the window in the theme at `at` of the listed ones.
    pub fn preview_theme(&mut self, at: usize, tx: &mut Tx) {
        let Some(picker) = &mut self.themes.picker else { return };
        picker.at = at.min(picker.shown.len().saturating_sub(1));
        let Some(row) = picker.chosen().cloned() else { return };
        match row.scheme {
            Ok(scheme) => {
                (self.settings.theme, self.settings.scheme) = row.choice;
                self.themes.scheme = scheme;
            }
            Err(why) => self.toast(why, tx),
        }
        self.reveal_theme(tx);
    }

    /// The query or the shade changed: list again, and show the first that fits when the chosen
    /// one does not.
    pub fn filter_themes(&mut self, tx: &mut Tx) {
        let current = (self.settings.theme, self.settings.scheme.clone());
        let Some(picker) = &mut self.themes.picker else { return };
        picker.filter(&current);
        let at = picker.at;
        self.preview_theme(at, tx);
    }

    /// Keep what the window shows.
    pub fn keep_theme(&mut self, tx: &mut Tx) {
        if self.themes.picker.take().is_some() {
            self.settings.chose_theme();
            self.save_settings();
            self.say_unsaved(tx);
        }
    }

    /// Go back to the theme that was there before the picker.
    pub fn leave_theme_picker(&mut self) {
        if let Some(picker) = self.themes.picker.take() {
            let ((theme, name), scheme) = picker.before;
            (self.settings.theme, self.settings.scheme) = (theme, name);
            self.themes.scheme = scheme;
        }
    }
}
