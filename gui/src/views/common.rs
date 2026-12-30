//! What the pages share: headings and empty states.

use chennai::agent::finding::Severity;
use chennai::agent::markdown::visible;
use crate::state::State;
use rune::{Color, El, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit};

/// A page that has nothing to show, with what that means.
pub fn empty(k: &Kit, key: &str, title: &str, what: &str) -> El {
    col()
        .key(format!("{key}-empty"))
        .w_full()
        .h_full()
        .items_center()
        .justify_center()
        .gap(6.0)
        .padding(24.0)
        .child(text(title.to_string()).font(k.ty.body_medium).color(k.c.text_base))
        .child(text(what.to_string()).font(k.ty.ui).color(k.c.text_muted).wrap().max_w(440.0))
}

/// The way to try again where the code could not be analyzed.
pub fn analyze_again(k: &Kit, key: &str) -> El {
    Button::new("Analyze again")
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press(State::analyze_again)
        .build(k)
        .key(key.to_string())
}

/// The colour of a severity. The word is always shown with it.
pub fn tone(k: &Kit, severity: &Severity) -> Color {
    match severity {
        Severity::Critical => k.c.danger.fg,
        Severity::High => k.c.warning.fg,
        Severity::Medium => k.c.text_accent,
        Severity::Low | Severity::Info => k.c.text_muted,
    }
}

/// The end of a path in `most` characters, which keeps the file and its line readable.
pub fn tail(path: &str, most: usize) -> String {
    let count = path.chars().count();
    if count <= most {
        return path.to_string();
    }
    let end: String = path.chars().skip(count - most.saturating_sub(1)).collect();
    format!("\u{2026}{end}")
}

/// A switch between a few things, each with its whole name.
pub fn tabs(k: &Kit, key: &str, label: &str, names: &[&str], chosen: usize, pick: fn(&mut State, usize, &mut Tx)) -> El {
    let tabs = names.iter().enumerate().map(|(i, name)| {
        let mut tab = row()
            .key(format!("{key}-{i}"))
            .h(24.0)
            .px(10.0)
            .items_center()
            .radius(k.radius.sm)
            .role("tab")
            .a11y_selected(i == chosen)
            .label((*name).to_string())
            .focusable(true)
            .press_on_return()
            .on_press(move |s: &mut State, tx: &mut Tx| pick(s, i, tx))
            .child(text((*name).to_string()).font(k.ty.ui_medium).color(if i == chosen { k.c.text_base } else { k.c.text_muted }));
        tab = if i == chosen { tab.fill(k.c.bg_base).border(1.0, k.c.border_base) } else { tab.hover_fill(k.c.hover) };
        tab
    });
    row()
        .key(key.to_string())
        .role("tablist")
        .label(label.to_string())
        .padding(2.0)
        .gap(2.0)
        .radius(k.radius.md)
        .fill(k.c.layer_02)
        .children(tabs)
}

/// What is said about an analysis that may not be about the code as it is.
pub fn older_analysis(s: &State, k: &Kit) -> Option<El> {
    let note = visible(s.app()?.analysis.note.as_deref()?);
    Some(
        col()
            .key("older-analysis")
            .w_full()
            .padding(10.0)
            .radius(k.radius.md)
            .fill(k.c.warning.fg.alpha(0.12))
            .role("status")
            .label(note.clone())
            .child(text(note).font(k.ty.small).color(k.c.text_base)),
    )
}
