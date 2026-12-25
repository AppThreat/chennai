//! A file of the project, coloured, with line numbers and marked lines. Only the lines on screen
//! are built, so the size of the file does not matter.

use crate::state::State;
use crate::state::scrolls::Scrolls;
use crate::state::source::Doc;
use rune::{El, GrowthSpec, ScrollSpec, Tx, col, row, text};
use rune_kit::Kit;
use rune_kit::syntax::SyntaxTheme;
use std::borrow::Cow;
use std::sync::Arc;

/// The key of the code view of the findings, which is scrolled to the chosen step.
pub const KEY: &str = "code";
const LINE: f32 = 20.0;
/// The width of one character of the monospaced font.
const CHARACTER: f32 = 7.9;
const GUTTER: f32 = 68.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkKind {
    /// The step that was chosen.
    Chosen,
    /// Another step of the path, or a place of a finding.
    Other,
}

/// A line that stands out, with a short label such as the number of the step.
#[derive(Debug, Clone, PartialEq)]
pub struct Mark {
    pub line: u32,
    pub kind: MarkKind,
    pub label: String,
}

/// What pressing a marked line does, with the number of the line.
pub type Press = fn(&mut State, u32, &mut Tx);

pub fn line_key(line: u32) -> String {
    format!("L{line}")
}

/// What all lines of a view share.
#[derive(Clone, Copy)]
struct Layout {
    /// Of the largest line number.
    digits: usize,
    width: f32,
    /// The most white space that is left out at the start of a line, in bytes.
    shift: usize,
    /// What pressing a marked line does.
    press: Option<Press>,
}

fn one(k: &Kit, theme: &SyntaxTheme, doc: &Doc, marks: &[Mark], at: usize, layout: Layout) -> El {
    let Layout { digits, width, shift, press } = layout;
    let number = at as u32 + 1;
    let mark = marks
        .iter()
        .filter(|m| m.line == number)
        .min_by_key(|m| if m.kind == MarkKind::Chosen { 0 } else { 1 });
    let line = doc.lines.as_ref().ok().and_then(|l| l.get(at));
    let (content, paints) = line.map_or_else(|| ("", Vec::new()), |l| l.shifted(shift));
    let accent = match mark.map(|m| m.kind) {
        Some(MarkKind::Chosen) => Some(k.c.text_accent),
        Some(MarkKind::Other) => Some(k.c.warning.fg),
        None => None,
    };
    let label = mark.map(|m| m.label.clone()).unwrap_or_default();
    let mut out = row()
        .w_full()
        .min_w(width)
        .h(LINE)
        .items_center()
        .child(col().w(3.0).h(LINE).fill(accent.unwrap_or(k.c.bg_base.alpha(0.0))))
        .child(
            text(label)
                .font(k.ty.small_medium)
                .color(accent.unwrap_or(k.c.text_muted))
                .w(26.0)
                .px(4.0),
        )
        .child(
            text(format!("{number:>digits$}"))
                .font(k.ty.mono)
                .color(if mark.is_some() { k.c.text_base } else { k.c.text_faint })
                .w(GUTTER - 29.0),
        )
        .child(text(content.to_string()).font(k.ty.mono).color(k.c.text_base).spans(theme.spans(&paints, 0)));
    if let Some(accent) = accent {
        out = out.fill(accent.alpha(if mark.is_some_and(|m| m.kind == MarkKind::Chosen) { 0.18 } else { 0.09 }));
    }
    if let (Some(press), Some(mark)) = (press, mark) {
        out = out
            .role("button")
            .label(format!("Line {number}, mark {}: {}", mark.label, chennai::agent::markdown::visible(content)))
            .focusable(true)
            .press_on_return()
            .on_press(move |s: &mut State, tx: &mut Tx| press(s, number, tx));
    }
    out
}

/// The code of `doc` in a box that scrolls both ways.
pub fn view(k: &Kit, scrolls: &Scrolls, key: &'static str, doc: Arc<Doc>, marks: Vec<Mark>) -> El {
    view_with(k, scrolls, key, doc, marks, 0, None)
}

/// [`view`] without up to `shift` bytes of the white space that each line begins with.
pub fn view_shifted(k: &Kit, scrolls: &Scrolls, key: &'static str, doc: Arc<Doc>, marks: Vec<Mark>, shift: usize) -> El {
    view_with(k, scrolls, key, doc, marks, shift, None)
}

/// [`view`] whose marked lines can be pressed.
pub fn pressable(k: &Kit, scrolls: &Scrolls, key: &'static str, doc: Arc<Doc>, marks: Vec<Mark>, press: Option<Press>) -> El {
    view_with(k, scrolls, key, doc, marks, 0, press)
}

fn view_with(k: &Kit, scrolls: &Scrolls, key: &'static str, doc: Arc<Doc>, marks: Vec<Mark>, shift: usize, press: Option<Press>) -> El {
    let count = match &doc.lines {
        Ok(lines) => lines.len(),
        Err(why) => return message(k, key, why),
    };
    let digits = count.to_string().len();
    let width = GUTTER + doc.widest.saturating_sub(shift) as f32 * CHARACTER + 16.0;
    let label = format!("Code of {}", chennai::agent::markdown::visible(&doc.file));
    let kit = k.clone();
    let theme = SyntaxTheme::from_kit(k);
    let rows = col().key(format!("{key}-rows")).w_full().min_w(width).growth(GrowthSpec::default()).virtual_rows(
        count,
        LINE,
        |_: &State, i| Cow::Owned(line_key(i as u32 + 1)),
        move |_: &State, i| one(&kit, &theme, &doc, &marks, i, Layout { digits, width, shift, press }),
    );
    // One element cannot scroll both ways, so the lines scroll up and down inside a box that
    // scrolls sideways.
    let lines = col().key(key).w_full().min_w(width).h_full().min_h(0.0).scroll(ScrollSpec::default()).child(rows);
    let lines = scrolls.watch(lines, key);
    col()
        .key(format!("{key}-box"))
        .role("group")
        .label(label)
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .min_w(0.0)
        .radius(k.radius.md)
        .border(1.0, k.c.border_weak)
        .fill(k.c.bg_base)
        .scroll_x()
        .child(lines)
}

/// Why there is no code, in the place of it.
pub fn message(k: &Kit, key: &str, why: &str) -> El {
    col()
        .key(key.to_string())
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .items_center()
        .justify_center()
        .padding(24.0)
        .radius(k.radius.md)
        .border(1.0, k.c.border_weak)
        .child(text(why.to_string()).font(k.ty.ui).color(k.c.text_muted).wrap())
}
