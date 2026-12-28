//! The list of themes, which changes the window while one moves through it.

use super::common;
use super::look::{hex, over, rgb};
use crate::state::State;
use crate::state::picker::{Row, Shade};
use chennai::themes::{Colors, color as themes};
use rune::{Color, El, GrowthSpec, Key, KeyEvent, ScrollSpec, Tx, col, row, text};
use rune_kit::{Dialog, Kit, TextInput};
use std::borrow::Cow;

const ROW: f32 = 30.0;

fn keys(s: &mut State, ev: &KeyEvent, tx: &mut Tx) -> bool {
    let Some(picker) = &s.themes.picker else { return false };
    let at = picker.at;
    let to = match ev.key {
        Key::Down => at + 1,
        Key::Up => at.saturating_sub(1),
        Key::PageDown => at + 10,
        Key::PageUp => at.saturating_sub(10),
        Key::Enter => {
            s.keep_theme(tx);
            return true;
        }
        _ => return false,
    };
    s.preview_theme(to, tx);
    true
}

/// A few of the colours of a theme.
fn dots(k: &Kit, colors: Colors) -> El {
    let dot = |c: u32| col().w(9.0).h(9.0).radius(4.5).fill(rgb(c));
    let some = [colors.foreground, colors.palette[1], colors.palette[2], colors.palette[3], colors.palette[4], colors.palette[5]];
    row()
        .px(6.0)
        .h(18.0)
        .gap(4.0)
        .items_center()
        .radius(k.radius.sm)
        .fill(rgb(colors.background))
        .border(1.0, over(k.c.text_base, k.c.bg_base, 0.2))
        .children(some.map(dot))
}

fn one(k: &Kit, at: usize, index: usize, listed: &Row, chosen: bool, dark: bool) -> El {
    let about = match &listed.scheme {
        Ok(Some(scheme)) if scheme.light == scheme.dark => {
            if scheme.dark.dark() { ", dark theme" } else { ", light theme" }
        }
        Ok(Some(_)) => ", light and dark theme",
        Ok(None) => "",
        Err(_) => ", cannot be used",
    };
    let mut out = row()
        .key(format!("theme-{index}"))
        .w_full()
        .h(ROW)
        .px(10.0)
        .gap(10.0)
        .items_center()
        .radius(k.radius.md)
        .role("option")
        .a11y_selected(chosen)
        .label(format!("{}{about}", listed.name))
        .on_press(move |s: &mut State, tx: &mut Tx| {
            s.preview_theme(at, tx);
            s.keep_theme(tx);
        })
        .child(text(listed.name.clone()).font(k.ty.ui).color(k.c.text_base).grow(1.0).min_w(0.0).truncate());
    out = match &listed.scheme {
        Ok(Some(scheme)) => out.child(dots(k, scheme.of(dark))),
        Ok(None) => out,
        Err(_) => out.child(text("cannot be used").font(k.ty.small).color(k.c.warning.fg)),
    };
    if chosen { out.fill(k.selection()) } else { out.hover_fill(k.c.hover) }
}

pub fn view(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some(picker) = &s.themes.picker else { return };
    let query = TextInput::new(&picker.query)
        .label("Search themes")
        .placeholder("Search themes")
        .leading_icon(k.glyph.search)
        .on_edit(|s: &mut State| match &mut s.themes.picker {
            Some(picker) => &mut picker.query,
            // The field is only drawn while the picker is open.
            None => &mut s.findings.filter,
        })
        .on_change(|s: &mut State, tx| s.filter_themes(tx))
        .on_key_preview(keys)
        .build(k)
        .key("theme-query")
        .w_full()
        .autofocus();
    let shade = Shade::ALL.iter().position(|x| *x == picker.shade).unwrap_or(0);
    let shades = common::tabs(k, "theme-shade", "Light or dark themes", &["All", "Light", "Dark"], shade, |s, i, tx| {
        if let Some(picker) = &mut s.themes.picker {
            picker.shade = Shade::ALL[i];
        }
        s.filter_themes(tx);
    });
    let (kit, rows, shown, at) = (k.clone(), picker.rows.clone(), picker.shown.clone(), picker.at);
    let listed = shown.clone();
    let keys = rows.clone();
    // The system's appearance, for a theme that has one of each.
    let dark = k.dark;
    let virtual_rows = col().key("theme-rows").w_full().growth(GrowthSpec::default()).virtual_rows(
        shown.len(),
        ROW,
        move |_: &State, i| Cow::Owned(format!("theme-{}", listed.get(i).copied().unwrap_or(keys.len()))),
        move |_: &State, i| match shown.get(i) {
            Some(index) => one(&kit, i, *index, &rows[*index], i == at, dark),
            None => col(),
        },
    );
    let mut list = col()
        .key("theme-list")
        .role("listbox")
        .label("Themes")
        .w_full()
        .h(330.0)
        .scroll(ScrollSpec::default())
        .child(virtual_rows);
    if picker.shown.is_empty() {
        list = col().key("theme-list").w_full().h(330.0).px(10.0).child(
            text("No theme has these words.").font(k.ty.ui).color(k.c.text_muted),
        );
    }
    // Of the theme that the window shows now.
    let severities = [k.c.danger.fg, k.c.warning.fg, k.c.text_accent, k.c.text_muted].map(hex);
    let note = themes::look_alike(severities)
        .filter(|_| s.themes.scheme.is_some())
        .map(|why| format!("{why} Their words still tell them apart."));
    let count = if picker.reading { "Reading the themes...".to_string() } else { format!("{} listed", picker.shown.len()) };
    let foot = row()
        .w_full()
        .pt(6.0)
        .gap(12.0)
        .items_center()
        .child(text(count).key("theme-count").font(k.ty.small).color(k.c.text_muted).grow(1.0))
        .child(text("\u{21b5} keeps  Esc goes back").font(k.ty.small).color(k.c.text_faint));
    // The window behind shows the theme, so it is not dimmed.
    let mut clear = k.clone();
    clear.c.scrim = Color::TRANSPARENT;
    let mut dialog = Dialog::new("themes", "Theme")
        .open(true)
        .width(440.0)
        .fit()
        .body_padded(true)
        .on_close(State::leave_theme_picker)
        .child(query)
        .child(row().w_full().pt(8.0).pb(6.0).child(shades))
        .child(list);
    if let Some(note) = note {
        dialog = dialog.child(text(note).key("theme-note").w_full().pt(6.0).font(k.ty.small).color(k.c.text_muted));
    }
    dialog.child(foot).build(&clear, layer);
}
