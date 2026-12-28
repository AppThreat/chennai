//! The colors of the terminal interface and the picker that changes them: a list at one side, while
//! the screen beside it shows the theme that is chosen. Enter writes `theme` in the config file and
//! Escape goes back. Themes are read and the file is written off the drawing thread.

use super::theme::{Terminal, Theme, Wanted, unknown};
use crate::config::file::{Change, write};
use crate::themes::{BUILTIN, Places};
use crate::views::one_line;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::JoinHandle;

mod draw;

/// The rows that a page key moves by.
const PAGE: usize = 10;

/// One entry of the picker.
#[derive(Debug, Clone)]
struct Row {
    wanted: Wanted,
    name: String,
    /// The theme of the entry, or why there is none.
    theme: Result<Theme, String>,
}

struct Picker {
    rows: Vec<Row>,
    search: String,
    /// The rows that fit the search.
    shown: Vec<usize>,
    /// The chosen one of those.
    at: usize,
    /// Whether the themes of the folders are still being read.
    reading: bool,
    /// The place of the list on the screen and its first shown line, for the mouse.
    list: ratatui::layout::Rect,
    top: usize,
}

impl Picker {
    fn chosen(&self) -> Option<&Row> {
        self.shown.get(self.at).map(|i| &self.rows[*i])
    }

    /// List what fits the search, and stay on `keep` when it does.
    fn filter(&mut self, keep: Option<&Wanted>) {
        let words: Vec<String> = self.search.to_lowercase().split_whitespace().map(String::from).collect();
        let fits = |row: &Row| {
            let name = row.name.to_lowercase();
            words.iter().all(|w| name.contains(w))
        };
        self.shown = (0..self.rows.len()).filter(|i| fits(&self.rows[*i])).collect();
        self.at = self.shown.iter().position(|i| Some(&self.rows[*i].wanted) == keep).unwrap_or(0);
    }
}

/// What came of work off the drawing thread.
enum Came {
    Listed(Vec<Row>),
    /// A theme that was asked for by its name.
    Named(Wanted, Result<Theme, String>),
    Saved(Result<String, String>),
}

/// The theme that the interface is drawn in, and what is needed to choose another.
pub struct Appearance {
    places: Places,
    terminal: Terminal,
    /// The config file that a chosen theme is written to.
    config: PathBuf,
    /// Whether `NO_COLOR` keeps the next start without colors.
    no_color: bool,
    wanted: Wanted,
    theme: Theme,
    picker: Option<Picker>,
    tell: Sender<Came>,
    came: Receiver<Came>,
    writing: Option<JoinHandle<()>>,
}

fn row_of(wanted: Wanted, terminal: &Terminal, places: &Places) -> Row {
    let theme = Theme::wanted(&wanted, terminal, places);
    Row { name: one_line(wanted.word()).to_string(), wanted, theme }
}

/// The entries that are there without reading a file.
fn first_rows(terminal: &Terminal) -> Vec<Row> {
    let builtin = Places::default();
    let words = super::theme::WORDS.iter().map(|w| Wanted::parse(w));
    let named = BUILTIN.iter().map(|(name, _)| Wanted::Named((*name).into()));
    words.chain(named).map(|wanted| row_of(wanted, terminal, &builtin)).collect()
}

/// All entries. It reads every theme, for the colors that the list shows.
fn all_rows(terminal: &Terminal, places: &Places) -> Vec<Row> {
    let builtin = Places::default();
    let mut rows: Vec<Row> = super::theme::WORDS.iter().map(|w| row_of(Wanted::parse(w), terminal, &builtin)).collect();
    if places.has_config() {
        rows.push(row_of(Wanted::Ghostty, terminal, places));
    }
    for (name, path) in places.names() {
        let wanted = Wanted::parse(&name);
        // A file that is called as a theme of chennai cannot be asked for.
        if !matches!(wanted, Wanted::Named(_)) {
            continue;
        }
        let theme = Places::colours(&name, path.as_deref()).map(|c| Theme::from_colors(&name, &c, terminal));
        rows.push(Row { wanted, name: one_line(&name).to_string(), theme });
    }
    rows
}

impl Appearance {
    /// The colors to start with. A theme that cannot be read is `auto`, with the reason.
    pub fn new(wanted: Wanted, terminal: Terminal, places: Places, config: PathBuf) -> (Appearance, Option<String>) {
        let (wanted, theme, problem) = match Theme::wanted(&wanted, &terminal, &places) {
            Ok(theme) => (wanted, theme, None),
            Err(why) => {
                let auto = Theme::wanted(&Wanted::Auto, &terminal, &places).unwrap_or_else(|_| Theme::dark());
                (Wanted::Auto, auto, Some(why))
            }
        };
        let (tell, came) = channel();
        let appearance =
            Appearance { places, terminal, config, no_color: false, wanted, theme, picker: None, tell, came, writing: None };
        (appearance, problem)
    }

    /// Say that `NO_COLOR` is set, so that whoever chooses a theme is told what it means.
    pub fn with_no_color(mut self, set: bool) -> Self {
        self.no_color = set;
        self
    }

    /// Whether `--theme word` names a theme that there is.
    pub fn check(word: &str, places: &Places) -> Result<(), String> {
        match Wanted::parse(word) {
            Wanted::Named(name) => places.find(&name).map(drop).map_err(|why| format!("{}. {why}", unknown(word))),
            Wanted::Ghostty => places.ghostty().map(drop),
            _ => Ok(()),
        }
    }

    /// The theme to draw with: that of the chosen entry while the picker is open.
    pub fn shown(&self) -> &Theme {
        let preview = self.picker.as_ref().and_then(|p| p.chosen()).and_then(|row| row.theme.as_ref().ok());
        preview.unwrap_or(&self.theme)
    }

    /// The word of the theme in use, as `--theme` takes it.
    pub fn word(&self) -> &str {
        self.wanted.word()
    }

    pub fn is_picking(&self) -> bool {
        self.picker.is_some()
    }

    /// Open the picker.
    pub fn open(&mut self) {
        let mut picker = Picker {
            rows: first_rows(&self.terminal),
            search: String::new(),
            shown: Vec::new(),
            at: 0,
            reading: true,
            list: Default::default(),
            top: 0,
        };
        picker.filter(Some(&self.wanted));
        self.picker = Some(picker);
        let (tell, terminal, places) = (self.tell.clone(), self.terminal, self.places.clone());
        std::thread::spawn(move || drop(tell.send(Came::Listed(all_rows(&terminal, &places)))));
    }

    /// Take the theme called `word`, as `:theme` asks.
    pub fn choose(&mut self, word: &str) {
        let wanted = Wanted::parse(word);
        let (tell, terminal, places) = (self.tell.clone(), self.terminal, self.places.clone());
        std::thread::spawn(move || {
            let theme = Theme::wanted(&wanted, &terminal, &places);
            drop(tell.send(Came::Named(wanted, theme)));
        });
    }

    /// Use `theme` from now on, and write it down.
    fn keep(&mut self, wanted: Wanted, theme: Theme) -> String {
        let word = wanted.word().to_string();
        (self.wanted, self.theme) = (wanted, theme);
        let (tell, file, before) = (self.tell.clone(), self.config.clone(), self.writing.take());
        let no_color = self.no_color;
        self.writing = Some(std::thread::spawn(move || {
            // One writes at a time, in the order in which the themes were chosen.
            before.map(JoinHandle::join);
            let said = write(&file, &[Change::word("theme", &word)]).map(|()| {
                let but = if no_color { "; NO_COLOR still wins at the next start" } else { "" };
                format!("theme {} is written in {}{but}", one_line(&word), one_line(&file.display().to_string()))
            });
            let _ = tell.send(Came::Saved(said));
        }));
        format!("theme {}", one_line(self.wanted.word()))
    }

    /// Take what came from off the drawing thread. Returns what is to be said, and `None` when
    /// nothing came.
    pub fn tick(&mut self) -> Option<Option<String>> {
        let mut said: Option<Vec<String>> = None;
        while let Ok(came) = self.came.try_recv() {
            let status = match came {
                Came::Listed(rows) => {
                    if let Some(picker) = &mut self.picker {
                        let keep = picker.chosen().map(|row| row.wanted.clone());
                        (picker.rows, picker.reading) = (rows, false);
                        picker.filter(keep.as_ref());
                    }
                    None
                }
                Came::Named(wanted, Ok(theme)) => Some(self.keep(wanted, theme)),
                Came::Named(_, Err(why)) => Some(one_line(&why).to_string()),
                Came::Saved(result) => Some(one_line(&result.unwrap_or_else(|why| why)).to_string()),
            };
            said.get_or_insert_default().extend(status);
        }
        said.map(|all| (!all.is_empty()).then(|| all.join("; ")))
    }

    /// What a key does in the open picker. Returns what is to be said.
    pub fn key(&mut self, key: KeyEvent) -> Option<String> {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let picker = self.picker.as_mut()?;
        let last = picker.shown.len().saturating_sub(1);
        match key.code {
            KeyCode::Esc => self.picker = None,
            KeyCode::Char('c') if ctrl => self.picker = None,
            KeyCode::Up => picker.at = picker.at.saturating_sub(1),
            KeyCode::Down => picker.at = (picker.at + 1).min(last),
            KeyCode::PageUp => picker.at = picker.at.saturating_sub(PAGE),
            KeyCode::PageDown => picker.at = (picker.at + PAGE).min(last),
            KeyCode::Home => picker.at = 0,
            KeyCode::End => picker.at = last,
            KeyCode::Enter => {
                let row = picker.chosen()?.clone();
                return match row.theme {
                    Ok(theme) => {
                        self.picker = None;
                        Some(self.keep(row.wanted, theme))
                    }
                    Err(why) => Some(one_line(&why).to_string()),
                };
            }
            KeyCode::Backspace => {
                picker.search.pop();
                picker.filter(Some(&self.wanted));
            }
            KeyCode::Char('u') if ctrl => {
                picker.search.clear();
                picker.filter(Some(&self.wanted));
            }
            KeyCode::Char(c) if !ctrl => {
                picker.search.push(c);
                picker.filter(Some(&self.wanted));
            }
            _ => {}
        }
        None
    }

    /// The wheel moves through the list.
    pub fn scroll(&mut self, down: bool) {
        self.key(KeyEvent::new(if down { KeyCode::Down } else { KeyCode::Up }, KeyModifiers::NONE));
    }

    /// A click on an entry shows it.
    pub fn click(&mut self, column: u16, row: u16) {
        let Some(picker) = &mut self.picker else { return };
        if picker.list.contains(ratatui::layout::Position::new(column, row)) {
            let at = picker.top + usize::from(row - picker.list.y);
            if at < picker.shown.len() {
                picker.at = at;
            }
        }
    }
}

impl Drop for Appearance {
    /// A theme that was just chosen is written before chennai is gone.
    fn drop(&mut self) {
        if let Some(writing) = self.writing.take() {
            let _ = writing.join();
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
