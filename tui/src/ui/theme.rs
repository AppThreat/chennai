//! Color themes for the TUI. Drawing code takes every color from here.
//!
//! What is chosen or has the focus is also shown without color: a chosen row is bold, or
//! reversed where there are no colors, and the panel with the focus has a thick border.

use ratatui::style::{Color, Modifier, Style};

#[derive(Debug, Clone, PartialEq)]
pub struct Theme {
    pub name: &'static str,
    pub fg: Color,
    pub accent: Color,
    pub muted: Color,
    pub header: Color,
    pub selection_bg: Color,
    pub muted_selection_bg: Color,
    pub selection_fg: Color,
    /// Cell styling by kind.
    pub code: Color,
    pub link: Color,
    pub num: Color,
    pub error: Color,
    /// The REPL and the box of the starter questions.
    pub input_bg: Color,
    pub input_fg: Color,
    pub input_accent: Color,
    pub input_border: Color,
    /// Highlighted source code.
    pub keyword: Color,
    pub string: Color,
    pub number: Color,
    pub comment: Color,
    /// Whether there are no colors, so that modifiers say what colors would.
    pub mono: bool,
}

/// How many colors the terminal shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Depth {
    TrueColor,
    Indexed,
    Ansi,
}

impl Depth {
    /// What the terminal says it shows, from `COLORTERM` and `TERM`.
    pub fn of(env: impl Fn(&str) -> Option<String>) -> Depth {
        let colorterm = env("COLORTERM").unwrap_or_default().to_ascii_lowercase();
        let term = env("TERM").unwrap_or_default().to_ascii_lowercase();
        if colorterm.contains("truecolor") || colorterm.contains("24bit") || term.ends_with("-direct") {
            Depth::TrueColor
        } else if term.contains("256color") {
            Depth::Indexed
        } else if term.is_empty() && cfg!(windows) {
            // The consoles of Windows set no TERM and show all colors.
            Depth::TrueColor
        } else {
            Depth::Ansi
        }
    }
}

impl Theme {
    /// The names that `--theme` takes.
    pub const NAMES: [&'static str; 4] = ["dark", "light", "no-color", "16-color"];

    pub fn by_name(name: &str) -> Result<Theme, String> {
        match name {
            "dark" => Ok(Theme::dark()),
            "light" => Ok(Theme::light()),
            "no-color" => Ok(Theme::no_color()),
            "16-color" => Ok(Theme::dark().for_depth(Depth::Ansi)),
            other => Err(format!(
                "unknown theme '{}'; the themes are {}",
                crate::views::one_line(other),
                Theme::NAMES.join(", ")
            )),
        }
    }

    /// The theme for a session: the one asked for, else no colors when `NO_COLOR` is set or the
    /// terminal is a dumb one, else the dark one. Its colors are those that the terminal shows.
    pub fn choose(asked: Option<&str>, env: impl Fn(&str) -> Option<String>) -> Result<Theme, String> {
        let theme = match asked {
            Some(name) => Theme::by_name(name)?,
            None if env("NO_COLOR").is_some_and(|v| !v.is_empty()) || env("TERM").as_deref() == Some("dumb") => {
                Theme::no_color()
            }
            None => Theme::dark(),
        };
        Ok(theme.for_depth(Depth::of(env)))
    }

    pub fn dark() -> Self {
        Theme {
            name: "dark",
            fg: Color::Gray,
            accent: Color::Cyan,
            muted: Color::DarkGray,
            header: Color::Yellow,
            selection_bg: Color::Rgb(40, 60, 80),
            muted_selection_bg: Color::Rgb(45, 45, 45),
            selection_fg: Color::Gray,
            code: Color::White,
            link: Color::Blue,
            num: Color::Green,
            error: Color::Red,
            input_bg: Color::Rgb(0x2b, 0x3a, 0x42),
            input_fg: Color::Rgb(0xf8, 0xfa, 0xfb),
            input_accent: Color::Rgb(0xff, 0x75, 0x3d),
            input_border: Color::Rgb(0x5a, 0x7c, 0x90),
            keyword: Color::Magenta,
            string: Color::Green,
            number: Color::Yellow,
            comment: Color::DarkGray,
            mono: false,
        }
    }

    pub fn light() -> Self {
        Theme {
            name: "light",
            fg: Color::Black,
            accent: Color::Blue,
            muted: Color::Rgb(110, 110, 110),
            header: Color::Magenta,
            selection_bg: Color::Rgb(200, 220, 240),
            muted_selection_bg: Color::Rgb(225, 225, 225),
            selection_fg: Color::Black,
            code: Color::Black,
            link: Color::Blue,
            num: Color::Rgb(0, 120, 0),
            error: Color::Rgb(180, 0, 0),
            input_bg: Color::Rgb(236, 240, 244),
            input_fg: Color::Black,
            input_accent: Color::Rgb(170, 70, 20),
            input_border: Color::Rgb(90, 124, 144),
            keyword: Color::Rgb(130, 0, 130),
            string: Color::Rgb(0, 110, 0),
            number: Color::Rgb(140, 90, 0),
            comment: Color::Rgb(110, 110, 110),
            mono: false,
        }
    }

    /// No colors at all: every color is the terminal's own.
    pub fn no_color() -> Self {
        let none = Color::Reset;
        Theme {
            name: "no-color",
            fg: none,
            accent: none,
            muted: none,
            header: none,
            selection_bg: none,
            muted_selection_bg: none,
            selection_fg: none,
            code: none,
            link: none,
            num: none,
            error: none,
            input_bg: none,
            input_fg: none,
            input_accent: none,
            input_border: none,
            keyword: none,
            string: none,
            number: none,
            comment: none,
            mono: true,
        }
    }

    /// The same theme with the colors that a terminal of `depth` has.
    pub fn for_depth(mut self, depth: Depth) -> Self {
        if self.mono || depth == Depth::TrueColor {
            return self;
        }
        let light = self.name == "light";
        for color in [
            &mut self.fg,
            &mut self.accent,
            &mut self.muted,
            &mut self.header,
            &mut self.selection_bg,
            &mut self.muted_selection_bg,
            &mut self.selection_fg,
            &mut self.code,
            &mut self.link,
            &mut self.num,
            &mut self.error,
            &mut self.input_bg,
            &mut self.input_fg,
            &mut self.input_accent,
            &mut self.input_border,
            &mut self.keyword,
            &mut self.string,
            &mut self.number,
            &mut self.comment,
        ] {
            if let Color::Rgb(r, g, b) = *color {
                *color = match depth {
                    Depth::Indexed => Color::Indexed(indexed(r, g, b)),
                    _ => Color::Reset,
                };
            }
        }
        if depth == Depth::Ansi {
            // The colors that were cube colors have no close one among the sixteen, so they
            // are chosen by what they are for.
            self.selection_bg = if light { Color::Cyan } else { Color::Blue };
            self.selection_fg = if light { Color::Black } else { Color::White };
            self.muted_selection_bg = if light { Color::Gray } else { Color::DarkGray };
            self.input_bg = Color::Reset;
            self.input_fg = if light { Color::Black } else { Color::White };
            self.input_accent = if light { Color::Red } else { Color::Yellow };
            self.input_border = Color::Cyan;
            if light {
                self.muted = Color::DarkGray;
                self.num = Color::Green;
                self.error = Color::Red;
                self.keyword = Color::Magenta;
                self.string = Color::Green;
                self.number = Color::Red;
                self.comment = Color::DarkGray;
            }
        }
        self
    }

    /// A row of a list, chosen or not, in a panel that has the focus or not.
    pub fn row(&self, selected: bool, focused: bool) -> Style {
        if !selected {
            return Style::default().fg(self.fg);
        }
        if self.mono {
            let shown = if focused { Modifier::REVERSED } else { Modifier::UNDERLINED };
            return Style::default().add_modifier(Modifier::BOLD | shown);
        }
        let bg = if focused { self.selection_bg } else { self.muted_selection_bg };
        let fg = if focused { self.selection_fg } else { self.fg };
        Style::default().bg(bg).fg(fg).add_modifier(Modifier::BOLD)
    }

    /// The line of source code that is looked at.
    pub fn chosen_line(&self) -> Style {
        match self.mono {
            true => Style::default().add_modifier(Modifier::BOLD),
            false => Style::default().bg(self.muted_selection_bg),
        }
    }
}

/// The nearest of the 240 fixed colors of a 256 color terminal.
fn indexed(r: u8, g: u8, b: u8) -> u8 {
    const STEPS: [i32; 6] = [0, 95, 135, 175, 215, 255];
    let near = |v: u8| (0..6).min_by_key(|&i| (STEPS[i] - i32::from(v)).abs()).unwrap_or(0);
    let distance = |x: i32, y: i32, z: i32| {
        (x - i32::from(r)).pow(2) + (y - i32::from(g)).pow(2) + (z - i32::from(b)).pow(2)
    };
    let (cr, cg, cb) = (near(r), near(g), near(b));
    let cube = 16 + 36 * cr + 6 * cg + cb;
    // The 24 grays are 8, 18, to 238.
    let gray = ((i32::from(r) + i32::from(g) + i32::from(b)) / 3 - 8 + 5).clamp(0, 230) / 10;
    let level = 8 + 10 * gray;
    if distance(level, level, level) < distance(STEPS[cr], STEPS[cg], STEPS[cb]) {
        232 + gray as u8
    } else {
        cube as u8
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env<'a>(pairs: &'a [(&str, &str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |name| pairs.iter().find(|(n, _)| *n == name).map(|(_, v)| v.to_string())
    }

    fn colors(theme: &Theme) -> [Color; 19] {
        [
            theme.fg, theme.accent, theme.muted, theme.header, theme.selection_bg, theme.muted_selection_bg,
            theme.selection_fg, theme.code, theme.link, theme.num, theme.error, theme.input_bg, theme.input_fg,
            theme.input_accent, theme.input_border, theme.keyword, theme.string, theme.number, theme.comment,
        ]
    }

    #[test]
    fn an_unknown_theme_is_refused_with_the_names_there_are() {
        let why = Theme::choose(Some("solar"), env(&[])).unwrap_err();
        assert_eq!(why, "unknown theme 'solar'; the themes are dark, light, no-color, 16-color");
        for name in Theme::NAMES {
            assert!(Theme::by_name(name).is_ok(), "{name}");
        }
    }

    #[test]
    fn no_color_and_a_dumb_terminal_leave_the_colors_out_unless_a_theme_is_asked_for() {
        let full = ("COLORTERM", "truecolor");
        assert!(Theme::choose(None, env(&[("NO_COLOR", "1"), full])).unwrap().mono);
        assert!(Theme::choose(None, env(&[("TERM", "dumb")])).unwrap().mono);
        assert_eq!(Theme::choose(None, env(&[("NO_COLOR", ""), full])).unwrap().name, "dark");
        assert_eq!(Theme::choose(Some("light"), env(&[("NO_COLOR", "1"), full])).unwrap(), Theme::light());
        assert!(colors(&Theme::no_color()).iter().all(|c| *c == Color::Reset));
    }

    #[test]
    fn the_colors_fit_what_the_terminal_says_it_shows() {
        let rgb = |theme: &Theme| colors(theme).iter().any(|c| matches!(c, Color::Rgb(..)));
        let indexed = |theme: &Theme| colors(theme).iter().any(|c| matches!(c, Color::Indexed(_)));
        for name in [None, Some("light")] {
            let full = Theme::choose(name, env(&[("COLORTERM", "24bit"), ("TERM", "xterm")])).unwrap();
            assert!(rgb(&full));
            let many = Theme::choose(name, env(&[("TERM", "xterm-256color")])).unwrap();
            assert!(!rgb(&many) && indexed(&many));
            let few = Theme::choose(name, env(&[("TERM", "xterm")])).unwrap();
            assert!(!rgb(&few) && !indexed(&few));
            assert_ne!(few.selection_bg, Color::Reset);
        }
    }

    #[test]
    fn a_chosen_row_is_told_apart_without_color() {
        for theme in [Theme::dark(), Theme::light(), Theme::no_color(), Theme::by_name("16-color").unwrap()] {
            let chosen = theme.row(true, true).add_modifier;
            assert!(chosen.contains(Modifier::BOLD), "{}", theme.name);
            assert_eq!(theme.row(false, true).add_modifier, Modifier::empty());
        }
        assert!(Theme::no_color().row(true, true).add_modifier.contains(Modifier::REVERSED));
        assert_ne!(Theme::no_color().row(true, true), Theme::no_color().row(true, false));
    }

    #[test]
    fn colors_of_a_256_color_terminal_are_the_nearest_ones() {
        assert_eq!(indexed(0, 0, 0), 16);
        assert_eq!(indexed(255, 255, 255), 231);
        assert_eq!(indexed(95, 135, 175), 67);
        assert_eq!(indexed(45, 45, 45), 236);
    }
}
