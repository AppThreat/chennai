//! How the marks of the places on a flow are drawn: the glyph is that of [`Role`], which the terminal
//! interface has too, and the colour and the shape of a node belong to it here.

use crate::state::graph::NODE;
use chennai::marks::Role;
use rune::{Color, El, Span, text};
use rune_kit::Kit;

pub fn color(k: &Kit, role: Role) -> Color {
    match role {
        Role::Source => k.c.text_accent,
        Role::Sink => k.c.danger.fg,
        Role::Check => k.c.success.fg,
        Role::Other => k.c.border_strong,
    }
}

/// The corners of a node of the graph: a source is round like its mark, a sink has corners, and a
/// check is in between.
pub fn radius(role: Role) -> f32 {
    match role {
        Role::Source => NODE[1] / 2.0,
        Role::Sink => 2.0,
        Role::Check => 14.0,
        Role::Other => 8.0,
    }
}

/// The mark in its colour. What it says is in the words beside it or in the label around it.
pub fn mark(k: &Kit, role: Role) -> El {
    let color = if role == Role::Other { k.c.text_faint } else { color(k, role) };
    text(role.glyph()).font(k.ty.small_medium).color(color).w(12.0)
}

/// What a flow goes from and to in one line, each end with its mark. The ends of the chosen flow
/// stand out.
pub fn ends(k: &Kit, source: &str, sink: &str, chosen: bool) -> El {
    let from = format!("{} {source}", Role::Source.glyph());
    let to = format!("{} {sink}", Role::Sink.glyph());
    let line = format!("{from} \u{2192} {to}");
    let second = line.len() - to.len();
    let end = |at: usize, whole: &str, role: Role| {
        let glyph = Span::new(at, at + role.glyph().len()).color(color(k, role));
        let name = Span::new(at + role.glyph().len(), at + whole.len());
        [glyph, if chosen { name.weight(600.0) } else { name }]
    };
    let spans: Vec<Span> = end(0, &from, Role::Source).into_iter().chain(end(second, &to, Role::Sink)).collect();
    text(line).spans(spans).font(k.ty.mono).color(k.c.text_base)
}
