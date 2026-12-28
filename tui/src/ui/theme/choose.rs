//! Which theme is wanted, and the theme that it gives on a terminal.

use super::{Depth, Theme};
use crate::themes::{Places, color};
use crate::views::one_line;
use ratatui::style::Color;

/// What `--theme` and `theme` in the config file ask for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Wanted {
    /// The dark or the light theme, as the background of the terminal is.
    Auto,
    Dark,
    Light,
    NoColor,
    Sixteen,
    /// The colors that Ghostty shows.
    Ghostty,
    /// A theme of Ghostty by its name.
    Named(String),
}

/// The words that stand for themes of chennai itself.
pub const WORDS: [&str; 5] = ["auto", "dark", "light", "no-color", "16-color"];

impl Wanted {
    pub fn parse(word: &str) -> Wanted {
        match word {
            "auto" => Wanted::Auto,
            "dark" => Wanted::Dark,
            "light" => Wanted::Light,
            "no-color" => Wanted::NoColor,
            "16-color" => Wanted::Sixteen,
            "ghostty" => Wanted::Ghostty,
            name => Wanted::Named(name.to_string()),
        }
    }

    /// The word that is written in the config file.
    pub fn word(&self) -> &str {
        match self {
            Wanted::Auto => "auto",
            Wanted::Dark => "dark",
            Wanted::Light => "light",
            Wanted::NoColor => "no-color",
            Wanted::Sixteen => "16-color",
            Wanted::Ghostty => "ghostty",
            Wanted::Named(name) => name,
        }
    }
}

/// What is known of the terminal that a theme is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Terminal {
    pub depth: Depth,
    /// Its background, where it told.
    pub background: Option<u32>,
    /// What it is taken for when it did not tell: from `COLORFGBG`, else dark.
    dark: bool,
}

impl Terminal {
    pub fn new(env: impl Fn(&str) -> Option<String>, background: Option<u32>) -> Terminal {
        // `COLORFGBG` ends with the number of the background among the 16 colors.
        let number = env("COLORFGBG").and_then(|v| v.rsplit(';').next()?.parse::<u8>().ok());
        let dark = !number.is_some_and(|n| n == 7 || (9..16).contains(&n));
        Terminal { depth: Depth::of(env), background, dark }
    }

    pub fn dark(&self) -> bool {
        self.background.map_or(self.dark, color::is_dark)
    }
}

/// The theme that was asked for when chennai was started.
#[derive(Debug, Clone, PartialEq)]
pub struct Asked {
    pub wanted: Wanted,
    /// Whether `--theme` said it, which the other sources never override.
    pub by_option: bool,
    /// What was wrong with the config file, to be said.
    pub problem: Option<String>,
}

impl Asked {
    /// `--theme` wins, then `NO_COLOR` and a dumb terminal, then the config file.
    pub fn new(option: Option<&str>, file: Option<Result<String, String>>, env: impl Fn(&str) -> Option<String>) -> Asked {
        let (mut by_option, mut problem) = (false, None);
        let wanted = if let Some(word) = option {
            by_option = true;
            Wanted::parse(word)
        } else if env("NO_COLOR").is_some_and(|v| !v.is_empty()) || env("TERM").as_deref() == Some("dumb") {
            Wanted::NoColor
        } else {
            match file {
                Some(Ok(word)) => Wanted::parse(&word),
                Some(Err(why)) => {
                    problem = Some(why);
                    Wanted::Auto
                }
                None => Wanted::Auto,
            }
        };
        Asked { wanted, by_option, problem }
    }
}

/// The error for a word of `--theme` that is no theme.
pub fn unknown(word: &str) -> String {
    let words = WORDS.join(", ");
    format!("unknown theme '{}'; the themes are {words}, ghostty and the names of themes such as Dracula", one_line(word))
}

impl Theme {
    /// The theme that `wanted` gives on `terminal`. A named one is read from its file.
    pub fn wanted(wanted: &Wanted, terminal: &Terminal, places: &Places) -> Result<Theme, String> {
        let colors = match wanted {
            Wanted::Auto => return Ok(Theme::usual(terminal.dark(), terminal)),
            Wanted::Dark => return Ok(Theme::usual(true, terminal)),
            Wanted::Light => return Ok(Theme::usual(false, terminal)),
            Wanted::NoColor => return Ok(Theme::no_color()),
            Wanted::Sixteen => return Ok(Theme::usual(terminal.dark(), terminal).for_depth(Depth::Ansi)),
            Wanted::Ghostty => places.ghostty()?.of(terminal.dark()),
            Wanted::Named(name) => places.find(name)?,
        };
        Ok(Theme::from_colors(wanted.word(), &colors, terminal))
    }

    /// The dark or the light theme of chennai. On a terminal that is known to have the other kind
    /// of background, it brings its own.
    fn usual(dark: bool, terminal: &Terminal) -> Theme {
        let mut theme = if dark { Theme::dark() } else { Theme::light() };
        if terminal.background.is_some_and(|b| color::is_dark(b) != dark) {
            theme.background = if dark { Color::Rgb(0x1e, 0x22, 0x27) } else { Color::Rgb(0xff, 0xff, 0xff) };
        }
        theme.for_depth(terminal.depth)
    }
}
