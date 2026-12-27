//! What the window is drawn with: the kit, the colours of code and the style of Markdown, made
//! from the chosen theme and kept until that changes.

use crate::state::themes::Colors;
use rune::{Color, SelectionStyle, TextStyle};
use rune_kit::syntax::{Syntax, SyntaxTheme};
use rune_kit::{PopupBackdrop, Kit, MarkdownStyle, PaletteFocus, PaletteSeed, legible_on_all};
use std::cell::RefCell;
use std::rc::Rc;

/// The smallest, the usual and the largest size of code.
pub const SIZES: (f32, f32, f32) = (9.0, 13.0, 24.0);
/// How strongly the lines of the chosen step and of another are filled with their colour.
pub const CHOSEN: f32 = 0.18;
pub const OTHER: f32 = 0.09;
/// The same for added and removed lines of a patch, and for what changed inside one.
pub const CHANGED: f32 = 0.13;
pub const INSIDE: f32 = 0.28;

/// The least contrast of text, of the quiet text of comments and of what is only decoration.
const TEXT: f32 = 4.5;
const QUIET: f32 = 3.5;
const FAINT: f32 = 3.0;

pub struct Look {
    pub kit: Kit,
    pub syntax: SyntaxTheme,
    pub selection: SelectionStyle,
    /// The font of code, in the chosen size.
    pub mono: TextStyle,
    /// The height of a line of code and the width of one of its characters.
    pub line: f32,
    pub advance: f32,
    /// Markdown for reading.
    pub prose: MarkdownStyle,
}

/// What a look is made from. Without colours it is the terminal light or dark one.
type Key = (Option<Colors>, bool, u32, bool);

/// The look that was made last.
#[derive(Default)]
pub struct Cache(RefCell<Option<(Key, Rc<Look>)>>);

impl Cache {
    pub fn of(&self, colors: Option<Colors>, dark: bool, size: f32, effects: bool) -> Rc<Look> {
        let size = match size > 0.0 {
            true => size.clamp(SIZES.0, SIZES.2),
            false => SIZES.1,
        };
        let key = (colors, dark, size.to_bits(), effects);
        if let Some((made, look)) = self.0.borrow().as_ref()
            && *made == key
        {
            return look.clone();
        }
        let mut look = make(colors, dark, size);
        if effects {
            // Menus and popovers are over a soft blur of what is behind them.
            look.kit.metrics.popup_backdrop = Some(PopupBackdrop { sigma: 16.0, fill_alpha: 0.82, fill: None });
        }
        let look = Rc::new(look);
        *self.0.borrow_mut() = Some((key, look.clone()));
        look
    }

    /// The look of the frame that is drawn or was drawn last.
    pub fn last(&self) -> Rc<Look> {
        let made = self.0.borrow().as_ref().map(|(_, look)| look.clone());
        made.unwrap_or_else(|| self.of(None, true, 0.0, false))
    }
}

/// A colour of a theme. [`Color`] holds linear light.
pub fn rgb(colour: u32) -> Color {
    let [_, r, g, b] = colour.to_be_bytes().map(|c| decode(f32::from(c) / 255.0));
    Color { r, g, b, a: 1.0 }
}

fn decode(c: f32) -> f32 {
    if c <= 0.04045 { c / 12.92 } else { ((c + 0.055) / 1.055).powf(2.4) }
}

fn encode(c: f32) -> f32 {
    if c <= 0.003_130_8 { c * 12.92 } else { 1.055 * c.powf(1.0 / 2.4) - 0.055 }
}

fn contrast(a: Color, b: Color) -> f32 {
    let (a, b) = (a.luminance(), b.luminance());
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}

/// `top` at `alpha` over `under`, as the window paints it.
pub fn over(top: Color, under: Color, alpha: f32) -> Color {
    let mix = |t: f32, u: f32| decode(encode(u) + (encode(t) - encode(u)) * alpha);
    Color { r: mix(top.r, under.r), g: mix(top.g, under.g), b: mix(top.b, under.b), a: 1.0 }
}

/// How far two colours are apart to the eye.
pub fn apart(a: Color, b: Color) -> f32 {
    let (a, b) = (a.to_oklab(), b.to_oklab());
    (0..3).map(|i| (a[i] - b[i]) * (a[i] - b[i])).sum::<f32>().sqrt()
}

/// The first of the `candidates` that keeps its hue when it is made to read on `surfaces` and is
/// not taken for one of `taken`. A theme may have the same colour twice, or none at all.
fn pick(candidates: &[Color], surfaces: &[Color], taken: &[Color]) -> Color {
    let mut best = (0.0, surfaces[0]);
    for candidate in candidates {
        let read = legible_on_all(*candidate, surfaces, TEXT);
        let nearest = taken.iter().map(|t| apart(read, *t)).fold(f32::MAX, f32::min);
        if nearest >= 0.09 {
            return read;
        }
        if nearest > best.0 {
            best = (nearest, read);
        }
    }
    best.1
}

/// The colours of the palette at `normal` and its bright one, the better read first.
fn of_palette(colors: &Colors, normal: usize, fallback: Color) -> [Color; 3] {
    let (a, b) = (rgb(colors.palette[normal]), rgb(colors.palette[normal + 8]));
    let background = rgb(colors.background);
    // A grey in the place of a colour would say nothing.
    let worth = |c: Color| {
        let [_, x, y, _] = c.to_oklab();
        if x.hypot(y) < 0.04 { 0.0 } else { contrast(c, background) }
    };
    let (first, second) = if worth(b) > worth(a).max(TEXT) { (b, a) } else { (a, b) };
    [first, second, fallback]
}

/// A background on which black or white can be read well. A theme in the middle of the two is
/// moved away from it.
fn background(colors: &Colors) -> Color {
    let dark = colors.dark();
    let pole = if dark { Color::WHITE } else { Color::BLACK };
    let mut background = rgb(colors.background);
    for _ in 0..20 {
        if contrast(pole, background) >= 10.0 {
            break;
        }
        background = over(if dark { Color::BLACK } else { Color::WHITE }, background, 0.1);
    }
    background
}

/// Give the raised surfaces and the borders the hue of the background. The kit takes that of the
/// text when it is the stronger one, and a light theme with blue text then has blue panels.
fn calm(k: &mut Kit, bg: Color) {
    let [_, x, y, _] = bg.to_oklab();
    let c = &mut k.c;
    for colour in [
        &mut c.layer_01,
        &mut c.layer_02,
        &mut c.layer_03,
        &mut c.layer_04,
        &mut c.bg_button_neutral,
        &mut c.surface_base,
        &mut c.surface_weak,
        &mut c.surface_raised,
        &mut c.surface_raised_base,
        &mut c.surface_raised_hover,
        &mut c.surface_disabled,
        &mut c.border_weak,
        &mut c.border_hover,
        &mut c.border_active,
        &mut c.border_disabled,
        &mut c.std_border,
    ] {
        let [light, a, b, alpha] = colour.to_oklab();
        *colour = Color::from_oklab([light, x + (a - x) * 0.25, y + (b - y) * 0.25, alpha]);
    }
}

fn themed(colors: &Colors) -> (Kit, SyntaxTheme, SelectionStyle) {
    let bg = background(colors);
    let fg = legible_on_all(rgb(colors.foreground), &[bg], 7.0);
    let neutral = Kit::neutral(colors.dark());
    let blue = of_palette(colors, 4, neutral.c.text_accent);
    let seed = PaletteSeed { bg, fg, accent: blue[0] };
    let cursor = colors.cursor.map(rgb).filter(|c| contrast(*c, bg) >= FAINT);
    let mut k = Kit::from_palette_focus(seed, PaletteFocus::Custom(cursor.unwrap_or_else(|| legible_on_all(blue[0], &[bg], FAINT))));
    calm(&mut k, bg);
    let surfaces = [bg, k.c.layer_01, k.c.layer_02];

    let red = of_palette(colors, 1, neutral.c.danger.fg);
    let danger = pick(&red, &surfaces, &[]);
    let yellow = of_palette(colors, 3, neutral.c.warning.fg);
    let warning = pick(&yellow, &surfaces, &[danger]);
    let green = of_palette(colors, 2, neutral.c.success.fg);
    let success = pick(&green, &surfaces, &[danger, warning]);
    // The accent marks the chosen step and the medium severity beside the two above.
    let [cyan, magenta] = [6, 5].map(|at| rgb(colors.palette[at]));
    let accent = pick(&[blue[0], blue[1], cyan, magenta, blue[2], neutral.c.text_accent], &surfaces, &[danger, warning]);
    let selection = k.alpha(accent, 0.3);

    let all = [bg, k.c.layer_01, k.c.layer_02, over(accent, bg, 0.3)];
    let muted = legible_on_all(legible_on_all(k.c.text_muted, &surfaces, TEXT), &all, FAINT);
    let faint = legible_on_all(k.c.text_faint, &surfaces, FAINT);
    let state = |mut state: rune_kit::StateColors, colour: Color| {
        state.bg = over(colour, bg, 0.12);
        state.border = over(colour, bg, 0.4);
        state.fg = legible_on_all(colour, &[bg, k.c.layer_01, k.c.layer_02, state.bg], TEXT);
        state.icon = state.fg;
        state
    };
    k.c.danger = state(k.c.danger, danger);
    k.c.warning = state(k.c.warning, warning);
    k.c.success = state(k.c.success, success);
    k.c.info = state(k.c.info, accent);
    k.c.text_accent = accent;
    // Text is also read on the marked and changed lines of code, which have the colours above.
    let base = legible_on_all(fg, &[&all[..], &under_code(&k)].concat(), TEXT);
    let c = &mut k.c;
    c.icon_accent = accent;
    c.bg_accent = accent;
    for colour in [&mut c.text_base, &mut c.text_strong, &mut c.std_text, &mut c.icon_base, &mut c.std_icon_strong] {
        *colour = base;
    }
    for colour in [&mut c.text_muted, &mut c.text_weak, &mut c.icon_muted, &mut c.std_icon] {
        *colour = muted;
    }
    for colour in [&mut c.text_faint, &mut c.icon_faint, &mut c.icon_weaker] {
        *colour = faint;
    }

    let syntax = syntax(&k, colors);
    let marked = colors.selection.map(rgb).map(|chosen| {
        // As much of the colour of the theme as leaves the text readable on it.
        let ink = colors.selection_text.map(rgb).filter(|ink| contrast(*ink, chosen) >= TEXT);
        match ink {
            Some(ink) => SelectionStyle::new(chosen).ink(ink),
            None => {
                let alpha = [1.0, 0.75, 0.55, 0.4].into_iter().find(|a| contrast(base, over(chosen, bg, *a)) >= TEXT);
                SelectionStyle::new(k.alpha(chosen, alpha.unwrap_or(0.3)))
            }
        }
    });
    (k, syntax, marked.unwrap_or_else(|| SelectionStyle::new(selection)))
}

/// The surfaces that code is read on: the page, a code block, and the marked and changed lines.
pub fn under_code(k: &Kit) -> [Color; 8] {
    let c = &k.c;
    let on = |colour: Color, alpha: f32| over(colour, c.bg_base, alpha);
    [
        c.bg_base,
        c.layer_01,
        on(c.text_accent, CHOSEN),
        on(c.warning.fg, OTHER),
        on(c.success.fg, CHANGED),
        on(c.danger.fg, CHANGED),
        on(c.success.fg, INSIDE),
        on(c.danger.fg, INSIDE),
    ]
}

fn syntax(k: &Kit, colors: &Colors) -> SyntaxTheme {
    let surfaces = under_code(k);
    let neutral = SyntaxTheme::from_kit(k);
    // What the theme has, unless that is a grey.
    let paint = |at: usize, kind: Syntax| {
        let [first, ..] = of_palette(colors, at, neutral.color(kind));
        let [_, x, y, _] = first.to_oklab();
        legible_on_all(if x.hypot(y) < 0.04 { neutral.color(kind) } else { first }, &surfaces, TEXT)
    };
    let text = |colour: Color| legible_on_all(colour, &surfaces, TEXT);
    let grey = rgb(colors.palette[8]);
    let comment = if contrast(grey, rgb(colors.background)) >= QUIET { grey } else { k.c.text_muted };
    let mut theme = neutral;
    for (kind, at) in [
        (Syntax::Keyword, 5),
        (Syntax::String, 2),
        (Syntax::Number, 3),
        (Syntax::Type, 6),
        (Syntax::Function, 4),
        (Syntax::Property, 1),
        (Syntax::Heading, 5),
        (Syntax::Link, 6),
        (Syntax::Regex, 6),
        (Syntax::Attribute, 3),
    ] {
        theme = theme.with(kind, paint(at, kind));
    }
    theme
        .with(Syntax::Comment, legible_on_all(comment, &surfaces, QUIET))
        .with(Syntax::Punctuation, text(k.c.text_muted))
        .with(Syntax::Operator, text(k.c.text_muted.mix(k.c.text_base, 0.5)))
        .with(Syntax::Variable, text(k.c.text_base))
        .with(Syntax::Parameter, text(k.c.text_base))
        .with(Syntax::Inserted, text(k.c.success.fg))
        .with(Syntax::Deleted, text(k.c.danger.fg))
}

fn prose(k: &Kit, syntax: SyntaxTheme, mono: TextStyle) -> MarkdownStyle {
    let c = &k.c;
    let body = TextStyle { size: k.text_size(14.0), line_height: k.text_size(22.0), ..k.ty.body };
    let heading = |size: f32, line: f32| TextStyle { size: k.text_size(size), weight: 600.0, line_height: k.text_size(line), ..body };
    // The width of 76 characters of prose.
    let sample = "the quick brown fox jumps over the lazy dog and 12 of its friends, then rests.";
    let average = rune::text::measure(sample, &[], body, None).0 / sample.chars().count() as f32;
    MarkdownStyle::from_kit(k)
        .body_font(body)
        .prose_width(average * 76.0)
        .paragraph_margin(0.0, 12.0)
        .heading_font(1, heading(21.0, 28.0))
        .heading_font(2, heading(17.0, 24.0))
        .heading_font(3, heading(14.0, 22.0))
        .heading_margin(1, 24.0, 12.0)
        .heading_margin(2, 20.0, 8.0)
        .heading_margin(3, 16.0, 6.0)
        .heading_color(c.text_base)
        .heading_rule(1, c.border_base, 6.0)
        .list(k.text_size(24.0), 4.0)
        .quote(over(c.text_accent, c.bg_base, 0.6), 3.0, 14.0, c.text_muted)
        .inline_code_bg(k.alpha(c.text_base, 0.09))
        .inline_code_pad(4.0)
        // The frame of a block of code is drawn around it, with its language and a button.
        .code_block(Color::TRANSPARENT, Color::TRANSPARENT)
        .code_block_radius(0.0)
        .code_block_font(mono)
        .code_margin(12.0, 14.0)
        .syntax_theme(syntax)
        .diagram_max_width(820.0)
        .diagram_surface(c.bg_base.mix(c.layer_01, 0.5), c.border_weak, k.alpha(c.text_base, 0.05))
}

fn make(colors: Option<Colors>, dark: bool, size: f32) -> Look {
    let (kit, syntax, selection) = match &colors {
        Some(colors) => themed(colors),
        None => {
            let kit = Kit::neutral(dark);
            let syntax = SyntaxTheme::from_kit(&kit);
            let selection = SelectionStyle::new(kit.selection());
            (kit, syntax, selection)
        }
    };
    // A font that has no weights draws these as it draws the rest.
    let syntax = syntax.with_weight(Syntax::Keyword, 600.0).with_weight(Syntax::Heading, 700.0);
    let line = (size * 1.55).round();
    let mono = TextStyle { size, line_height: line, ..kit.ty.mono };
    let advance = rune::text::measure(&"0".repeat(100), &[], mono, None).0 / 100.0;
    let prose = prose(&kit, syntax, mono);
    Look { kit, syntax, selection, mono, line, advance, prose }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::themes::{BUILTIN, Places, parse};

    /// Everything that the window promises of a theme.
    fn holds(name: &str, colors: Colors) {
        let look = make(Some(colors), colors.dark(), SIZES.1);
        let (k, syntax) = (&look.kit, &look.syntax);
        let c = &k.c;
        let reads = |what: &str, fg: Color, bg: Color, least: f32| {
            let got = contrast(fg, bg);
            assert!(got >= least - 0.05, "{name}: {what} reads at {got:.2}, not {least}");
        };
        for surface in [c.bg_base, c.layer_01, c.layer_02] {
            reads("text", c.text_base, surface, TEXT);
            reads("muted text", c.text_muted, surface, TEXT);
            reads("faint text", c.text_faint, surface, FAINT);
            reads("accent", c.text_accent, surface, TEXT);
            for state in [c.danger, c.warning, c.success] {
                reads("a state", state.fg, surface, TEXT);
                reads("a state on its own", state.fg, state.bg, TEXT);
            }
        }
        let chosen_row = over(c.text_accent, c.bg_base, 0.3);
        reads("text of the chosen row", c.text_base, chosen_row, TEXT);
        reads("muted text of the chosen row", c.text_muted, chosen_row, FAINT);
        reads("contrast button", c.text_contrast, c.bg_contrast, TEXT);
        let kinds = [
            Syntax::Keyword, Syntax::String, Syntax::Number, Syntax::Type, Syntax::Function, Syntax::Property,
            Syntax::Punctuation, Syntax::Operator, Syntax::Variable, Syntax::Attribute, Syntax::Link,
        ];
        for surface in under_code(k) {
            reads("code", c.text_base, surface, TEXT);
            reads("a comment", syntax.color(Syntax::Comment), surface, QUIET);
            for kind in kinds {
                reads(&format!("{kind:?}"), syntax.color(kind), surface, TEXT);
            }
        }
        // The severities and the marks are told apart, and the chosen row from the others.
        let told = [c.danger.fg, c.warning.fg, c.text_accent];
        for (i, a) in told.iter().enumerate() {
            for b in &told[i + 1..] {
                assert!(apart(*a, *b) >= 0.05, "{name}: two marks look alike: {a:?} {b:?}");
            }
        }
        assert!(contrast(chosen_row, c.bg_base) >= 1.15, "{name}: the chosen row is not seen");
        assert!(apart(over(c.text_accent, c.bg_base, CHOSEN), c.bg_base) >= 0.03, "{name}: the chosen line is not seen");
        // The two kinds of marked lines have bars of these colours too, and numbers.
        assert!(apart(over(c.text_accent, c.bg_base, CHOSEN), over(c.warning.fg, c.bg_base, OTHER)) >= 0.01, "{name}: the marked lines look alike");
    }

    #[test]
    fn every_built_in_theme_reads_and_marks_well() {
        for (name, text) in BUILTIN {
            holds(name, parse(text).unwrap());
        }
    }

    #[test]
    fn every_theme_of_this_computer_reads_and_marks_well() {
        let places = Places::of_user();
        let mut held = 0;
        for (name, path) in places.names() {
            // A file that is no theme is said to be one that cannot be used.
            if let Ok(colors) = Places::colours(&name, path.as_deref()) {
                holds(&name, colors);
                held += 1;
            }
        }
        println!("{held} themes");
    }

    #[test]
    fn themes_of_one_colour_or_in_the_middle_still_read() {
        for (name, text) in [
            ("grey", "background = #777777\nforeground = #888888"),
            ("black", "background = #000000\nforeground = #000000"),
            ("same", "background = #202020\nforeground = #eeeeee\npalette = 1=#eeeeee\npalette = 2=#eeeeee\npalette = 3=#eeeeee\npalette = 4=#eeeeee"),
        ] {
            holds(name, parse(text).unwrap());
        }
    }

    #[test]
    fn a_look_is_made_once_while_nothing_changes() {
        let cache = Cache::default();
        let first = cache.of(None, true, 0.0, false);
        assert!(Rc::ptr_eq(&first, &cache.of(None, true, 13.0, false)));
        assert!(!Rc::ptr_eq(&first, &cache.of(None, false, 0.0, false)));
        assert_eq!(cache.of(None, true, 99.0, false).mono.size, SIZES.2);
    }
}
