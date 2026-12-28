//! Color themes for the TUI. Drawing code takes every color from here, by what the color is for.
//!
//! The background of the terminal is kept, except for a theme whose background differs from it,
//! which is then painted ([`Theme::background`]). One accent marks the focus and what can be
//! acted on, red to blue-grey say how severe a finding is, and everything else is text, dim text
//! or faint text. Every color of text has a contrast of at least 4.5 on every background that
//! text is drawn on, and the lines of borders are exempt.
//!
//! What is chosen or has the focus is also shown without color: a chosen row has a bar at its left
//! and is bold, or reversed where there are no colors, and the panel with the focus then has a
//! thick border.

mod choose;
mod derive;

pub use choose::{Asked, Terminal, WORDS, Wanted, unknown};

use crate::agent::finding::Severity;
use ratatui::style::{Color, Modifier, Style};

#[derive(Debug, Clone, PartialEq)]
pub struct Theme {
    pub name: String,
    /// Whether it is made for text that is darker than the background.
    pub light: bool,
    /// The background of the whole screen. `Reset` keeps that of the terminal.
    pub background: Color,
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
    pub fn dark() -> Self {
        let rgb = |v: u32| Color::Rgb((v >> 16) as u8, (v >> 8) as u8, v as u8);
        Theme {
            name: "dark".into(),
            light: false,
            background: Color::Reset,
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
            name: "light".into(),
            light: true,
            background: Color::Reset,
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
            name: "no-color".into(),
            light: false,
            background: Color::Reset,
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
    fn colors_mut(&mut self) -> [&mut Color; 19] {
        [
            &mut self.background,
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
        let light = self.light;
        let pick = |dark: Color, bright: Color| if light { bright } else { dark };
        self.sixteen = true;
        self.background = Color::Reset;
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
pub(super) fn indexed(r: u8, g: u8, b: u8) -> u8 {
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
mod tests;
