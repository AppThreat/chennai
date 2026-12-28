//! Color themes for the TUI. Drawing code takes every color from here, by what the color is for.
//!
//! The background of the terminal is never painted. One accent marks the focus and what can be
//! acted on, red to blue-grey say how severe a finding is, and everything else is text, dim text
//! or faint text. Every color of text has a contrast of at least 4.5 on every background that
//! text is drawn on, and the lines of borders are exempt.
//!
//! What is chosen or has the focus is also shown without color: a chosen row has a bar at its left
//! and is bold, or reversed where there are no colors, and the panel with the focus then has a
//! thick border.

use crate::agent::finding::Severity;
use ratatui::style::{Color, Modifier, Style};

#[derive(Debug, Clone, PartialEq)]
pub struct Theme {
    pub name: &'static str,
    /// The background of a box that lies over the terminal's own, such as the input, and of the
    /// line of code that is looked at.
    pub surface: Color,
    /// The background of a key, a chip and a chosen row without the focus.
    pub raised: Color,
    /// The background of the chosen row.
    pub selection: Color,
    /// Borders and the thumb of a scrollbar.
    pub line: Color,
    pub text: Color,
    pub dim: Color,
    /// Line numbers, placeholders and comments.
    pub faint: Color,
    pub accent: Color,
    /// Links and paths.
    pub secondary: Color,
    pub critical: Color,
    pub high: Color,
    pub medium: Color,
    pub low: Color,
    /// What went well.
    pub ok: Color,
    /// Text on a chip that is filled with the accent or with a severity.
    pub ink: Color,
    /// Highlighted source code. Comments are faint.
    pub keyword: Color,
    pub string: Color,
    pub number: Color,
    /// Whether there are no colors, so that modifiers say what colors would.
    pub mono: bool,
    /// Whether there are only 16 colors. A chosen row then has one color of text.
    pub sixteen: bool,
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
        let rgb = |v: u32| Color::Rgb((v >> 16) as u8, (v >> 8) as u8, v as u8);
        Theme {
            name: "dark",
            surface: rgb(0x1d2429),
            raised: rgb(0x263038),
            selection: rgb(0x273a43),
            line: rgb(0x36434b),
            text: rgb(0xdfe6ea),
            dim: rgb(0xa8b6bf),
            faint: rgb(0x93a3ad),
            accent: rgb(0xff8552),
            secondary: rgb(0x6fbab0),
            critical: rgb(0xff7aab),
            high: rgb(0xff8a80),
            medium: rgb(0xf2b84b),
            low: rgb(0x8cb4d0),
            ok: rgb(0x7fc48a),
            ink: rgb(0x14181b),
            keyword: rgb(0xc9aaee),
            string: rgb(0x9fce94),
            number: rgb(0xe3bd7c),
            mono: false,
            sixteen: false,
        }
    }

    pub fn light() -> Self {
        let rgb = |v: u32| Color::Rgb((v >> 16) as u8, (v >> 8) as u8, v as u8);
        Theme {
            name: "light",
            surface: rgb(0xf1f4f6),
            raised: rgb(0xe7ecef),
            selection: rgb(0xd9e8ef),
            line: rgb(0xc3cdd3),
            text: rgb(0x1b2328),
            dim: rgb(0x42515a),
            faint: rgb(0x566570),
            accent: rgb(0xa8400b),
            secondary: rgb(0x17655d),
            critical: rgb(0xa80f34),
            high: rgb(0xb0241c),
            medium: rgb(0x7d5200),
            low: rgb(0x355d7c),
            ok: rgb(0x226330),
            ink: rgb(0xffffff),
            keyword: rgb(0x6b2d9c),
            string: rgb(0x1f6427),
            number: rgb(0x7d4e00),
            mono: false,
            sixteen: false,
        }
    }

    /// No colors at all: every color is the terminal's own.
    pub fn no_color() -> Self {
        let none = Color::Reset;
        Theme {
            name: "no-color",
            surface: none,
            raised: none,
            selection: none,
            line: none,
            text: none,
            dim: none,
            faint: none,
            accent: none,
            secondary: none,
            critical: none,
            high: none,
            medium: none,
            low: none,
            ok: none,
            ink: none,
            keyword: none,
            string: none,
            number: none,
            mono: true,
            sixteen: false,
        }
    }

    /// Every color of the theme, to change or to look at all of them.
    fn colors_mut(&mut self) -> [&mut Color; 18] {
        [
            &mut self.surface,
            &mut self.raised,
            &mut self.selection,
            &mut self.line,
            &mut self.text,
            &mut self.dim,
            &mut self.faint,
            &mut self.accent,
            &mut self.secondary,
            &mut self.critical,
            &mut self.high,
            &mut self.medium,
            &mut self.low,
            &mut self.ok,
            &mut self.ink,
            &mut self.keyword,
            &mut self.string,
            &mut self.number,
        ]
    }

    /// The same theme with the colors that a terminal of `depth` has.
    pub fn for_depth(mut self, depth: Depth) -> Self {
        if self.mono || depth == Depth::TrueColor {
            return self;
        }
        if depth == Depth::Indexed {
            for color in self.colors_mut() {
                if let Color::Rgb(r, g, b) = *color {
                    *color = Color::Indexed(indexed(r, g, b));
                }
            }
            return self;
        }
        // None of the colors has a close one among the sixteen, so they are chosen by what they
        // are for.
        let light = self.name == "light";
        let pick = |dark: Color, bright: Color| if light { bright } else { dark };
        self.sixteen = true;
        self.surface = Color::Reset;
        self.raised = pick(Color::DarkGray, Color::Gray);
        self.selection = pick(Color::Blue, Color::Cyan);
        self.line = pick(Color::DarkGray, Color::Gray);
        self.text = pick(Color::White, Color::Black);
        self.dim = pick(Color::Gray, Color::DarkGray);
        self.faint = pick(Color::DarkGray, Color::DarkGray);
        self.accent = pick(Color::Yellow, Color::Red);
        self.secondary = pick(Color::Cyan, Color::Blue);
        self.critical = pick(Color::LightRed, Color::Red);
        self.high = pick(Color::Red, Color::Red);
        self.medium = pick(Color::Yellow, Color::Magenta);
        self.low = pick(Color::Cyan, Color::Blue);
        self.ok = pick(Color::Green, Color::Green);
        self.ink = pick(Color::Black, Color::White);
        self.keyword = Color::Magenta;
        self.string = Color::Green;
        self.number = pick(Color::Yellow, Color::Red);
        self
    }

    /// The color that says how severe a finding is.
    pub fn severity(&self, severity: &Severity) -> Color {
        match severity {
            Severity::Critical => self.critical,
            Severity::High => self.high,
            Severity::Medium => self.medium,
            Severity::Low | Severity::Info => self.low,
        }
    }

    /// A row of a list, chosen or not, in a panel that has the focus or not.
    pub fn row(&self, selected: bool, focused: bool) -> Style {
        if !selected {
            return Style::default().fg(self.text);
        }
        if self.mono {
            let shown = if focused { Modifier::REVERSED } else { Modifier::UNDERLINED };
            return Style::default().add_modifier(Modifier::BOLD | shown);
        }
        let bg = if focused { self.selection } else { self.raised };
        Style::default().bg(bg).fg(self.text).add_modifier(Modifier::BOLD)
    }

    /// The line of source code that is looked at.
    pub fn chosen_line(&self) -> Style {
        match self.mono {
            true => Style::default().add_modifier(Modifier::BOLD),
            false if self.sixteen => Style::default().add_modifier(Modifier::BOLD),
            false => Style::default().bg(self.surface),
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

    fn colors(theme: &Theme) -> Vec<Color> {
        theme.clone().colors_mut().into_iter().map(|c| *c).collect()
    }

    /// The relative luminance of a color, as WCAG has it.
    fn luminance(color: Color) -> f64 {
        let Color::Rgb(r, g, b) = color else { panic!("{color:?} is not a true color") };
        let part = |v: u8| {
            let v = f64::from(v) / 255.0;
            if v <= 0.03928 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
        };
        0.2126 * part(r) + 0.7152 * part(g) + 0.0722 * part(b)
    }

    fn contrast(a: Color, b: Color) -> f64 {
        let (a, b) = (luminance(a), luminance(b));
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }

    #[test]
    fn text_has_a_contrast_of_at_least_4_5_on_every_background_in_both_themes() {
        // The terminal's own background is not known, so a usual one of each kind stands for it.
        for (theme, base) in [(Theme::dark(), Color::Rgb(0x1e, 0x22, 0x27)), (Theme::light(), Color::Rgb(255, 255, 255))] {
            let t = &theme;
            let texts = [
                t.text, t.dim, t.faint, t.accent, t.secondary, t.critical, t.high, t.medium, t.low, t.ok, t.keyword,
                t.string, t.number,
            ];
            for text in texts {
                for background in [base, t.surface, t.raised, t.selection] {
                    let found = contrast(text, background);
                    assert!(found >= 4.5, "{}: {text:?} on {background:?} is {found:.2}", t.name);
                }
            }
            // The text of the filled chips.
            for fill in [t.accent, t.critical, t.high, t.medium, t.low] {
                let found = contrast(t.ink, fill);
                assert!(found >= 4.5, "{}: ink on {fill:?} is {found:.2}", t.name);
            }
        }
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
            assert_ne!(few.selection, Color::Reset);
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
