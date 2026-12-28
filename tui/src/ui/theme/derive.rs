//! A theme of chennai from the colors of a theme of Ghostty: the surfaces from its background,
//! the roles from its palette, and contrast repaired so that all text reads.

use super::{Depth, Terminal, Theme, indexed};
use crate::themes::Colors;
use crate::themes::color::{self, TEXT};
use ratatui::style::Color;

/// How far two backgrounds may be apart to count as the same one.
const SAME: f64 = 0.02;

fn rgb(c: u32) -> Color {
    let [_, r, g, b] = c.to_be_bytes();
    Color::Rgb(r, g, b)
}

/// The color that one of the 240 fixed colors of a 256 color terminal stands for.
fn of_index(n: u8) -> u32 {
    if n >= 232 {
        return 0x010101 * u32::from(8 + 10 * (n - 232));
    }
    let n = u32::from(n.saturating_sub(16));
    let step = |i: u32| [0, 95, 135, 175, 215, 255][i as usize];
    (step(n / 36) << 16) | (step(n / 6 % 6) << 8) | step(n % 6)
}

fn nearest(c: u32) -> u32 {
    let [_, r, g, b] = c.to_be_bytes();
    of_index(indexed(r, g, b))
}

impl Theme {
    /// The theme of `colors` under the name `name`, for `terminal`.
    pub fn from_colors(name: &str, colors: &Colors, terminal: &Terminal) -> Theme {
        if terminal.depth == Depth::Ansi {
            // The 16 colors are those of the terminal, so a theme cannot bring its own.
            let dark = terminal.background.map_or(colors.dark(), color::is_dark);
            let mut theme = if dark { Theme::dark() } else { Theme::light() };
            theme.name = name.to_string();
            return theme.for_depth(Depth::Ansi);
        }
        let snap: fn(u32) -> u32 = match terminal.depth {
            Depth::Indexed => nearest,
            _ => |c| c,
        };
        let painted = terminal.background.is_none_or(|own| color::apart(own, colors.background) > SAME);
        let bg = match terminal.background {
            Some(own) if !painted => own,
            _ => snap(color::background(colors)),
        };
        let pole = if color::is_dark(bg) { color::WHITE } else { color::BLACK };
        let text_base = color::readable(colors.foreground, &[bg], 7.0);

        // A step from the background towards the text, far enough to be seen in 256 colors.
        let step = |part: f64| {
            (0..6).map(|i| snap(color::mix(bg, pole, part + 0.03 * f64::from(i)))).find(|c| *c != bg).unwrap_or(bg)
        };
        let surface = step(0.04);
        let raised = step(0.09);
        let line = step(0.22);

        let usual = if color::is_dark(bg) { Theme::dark() } else { Theme::light() };
        let palette = |at: usize, fallback: Color| {
            color::of_palette(colors, at, Theme::value(fallback).unwrap_or(text_base))
        };
        let [blue, cyan, magenta] = [palette(4, usual.low), palette(6, usual.secondary), palette(5, usual.critical)];

        // The chosen row has the selection of the theme where text can be read on it and it is
        // seen, else a little of the blue in the background.
        let seen = |c: u32| color::contrast(c, text_base) >= TEXT && color::apart(c, bg) >= 0.04 && color::contrast(c, bg) <= 1.8;
        let selection = colors.selection.map(snap).filter(|c| seen(*c)).unwrap_or_else(|| {
            let mixed = (0..5).map(|i| snap(color::mix(bg, blue[0], 0.16 + 0.05 * f64::from(i))));
            mixed.into_iter().find(|c| *c != bg && *c != raised).unwrap_or(raised)
        });

        let fills = [bg, surface, raised, selection];
        let read = |c: u32| color::readable_as(c, &fills, TEXT, snap);
        let text = read(text_base);
        // Quiet text is the text with some of the background in it, and still reads.
        let dim = read(color::mix(text, bg, 0.20));
        let faint = read(color::mix(text, bg, 0.38));

        // The severities, the one that is most often seen first. Each is told apart from those
        // before it, where the theme has colors for that, by its hue or by how light it is.
        let mut taken: Vec<u32> = Vec::new();
        // A hue, then a little darker or lighter than what of it reads just so. Much lighter
        // turns a color into white.
        let shifted = |color: u32| [-0.08, 0.08, -0.15].map(|by| color::lightened(read(color), by));
        let mut role = |mut candidates: Vec<u32>| {
            // A grey in the place of a color says nothing about a severity, except for "low".
            candidates.retain(|c| *c == dim || color::chroma(*c) >= 0.05);
            candidates.push(text);
            let found = color::pick(&candidates, &fills, &taken, snap);
            taken.push(found);
            found
        };
        let red = palette(1, usual.high);
        let yellow = palette(3, usual.medium);
        let green_of = palette(2, usual.ok)[0];
        let plain = |hue: [u32; 3]| [&hue[..2], &shifted(hue[0])[..]].concat();
        let high = role([plain(red), vec![red[2]]].concat());
        // A yellow that reads on a light background is nearly black when it is made darker still, so
        // that comes last, and in small steps.
        let darker = [-0.11, -0.13, -0.15].map(|by| color::lightened(read(yellow[0]), by));
        let medium = role([&yellow[..2], &shifted(yellow[0])[..2], &yellow[2..], &darker[..]].concat());
        // Where the magenta is too close to the red, a violet may still be told from it.
        let violet = color::mix(magenta[0], blue[0], 0.5);
        let critical = role([magenta[..2].to_vec(), vec![violet], shifted(magenta[0]).to_vec(), plain(red), vec![magenta[2]]].concat());
        // "Low" is cool or quiet, never a red or an orange.
        let cool = [cyan[0], green_of].into_iter().filter(|c| color::oklab(*c)[2] < 0.0).collect();
        let low = role([blue[..2].to_vec(), cool, vec![dim], shifted(blue[0]).to_vec(), vec![blue[2]]].concat());

        // The accent is the cyan or blue of most themes, and another color where those say "low".
        let mut candidates = vec![cyan[0], blue[0], magenta[0], cyan[1], blue[1]];
        candidates.extend(colors.cursor.filter(|c| color::chroma(*c) >= 0.08));
        candidates.extend([yellow[0], green_of, palette(3, usual.accent)[2]]);
        let accent = color::pick(&candidates, &fills, &[high, medium], snap);
        let green = read(green_of);
        let secondary = color::pick(&[cyan[0], green, cyan[1], blue[0]], &fills, &[accent], snap);

        let shown = |c: u32| match terminal.depth {
            Depth::Indexed => {
                let [_, r, g, b] = c.to_be_bytes();
                Color::Indexed(indexed(r, g, b))
            }
            _ => rgb(c),
        };
        Theme {
            name: name.to_string(),
            light: !color::is_dark(bg),
            background: if painted { shown(bg) } else { Color::Reset },
            surface: shown(surface),
            raised: shown(raised),
            selection: shown(selection),
            line: shown(line),
            text: shown(text),
            dim: shown(dim),
            faint: shown(faint),
            accent: shown(accent),
            secondary: shown(secondary),
            critical: shown(critical),
            high: shown(high),
            medium: shown(medium),
            low: shown(low),
            ok: shown(green),
            // Every fill reads on the background, so the background reads on every fill.
            ink: shown(bg),
            keyword: shown(read(magenta[0])),
            string: shown(green),
            number: shown(read(yellow[0])),
            mono: false,
            sixteen: false,
        }
    }

    /// The color as `0xRRGGBB`, where it is one that is known.
    pub fn value(color: Color) -> Option<u32> {
        match color {
            Color::Rgb(r, g, b) => Some(u32::from_be_bytes([0, r, g, b])),
            Color::Indexed(n) if n >= 16 => Some(of_index(n)),
            _ => None,
        }
    }

    /// The note about severities that are hard to tell apart in this theme.
    pub fn look_alike(&self) -> Option<String> {
        let [a, b, c, d] = [self.critical, self.high, self.medium, self.low].map(Theme::value);
        color::look_alike([a?, b?, c?, d?])
    }
}
