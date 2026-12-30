//! A file of the project, coloured, with line numbers and marked lines. Only the lines on screen
//! are built, so the size of the file does not matter.

use super::look::{CHOSEN, Look, OTHER};
use super::marks;
use crate::state::State;
use crate::state::source::{Doc, Line, TAB};
use chennai::marks::Role;
use rune::{El, GrowthSpec, ScrollSpec, Tx, VirtualDocumentCopyRange, col, row, text};
use rune_kit::Kit;
use std::borrow::Cow;
use std::rc::Rc;
use std::sync::Arc;

/// The key of the code view of the findings, which is scrolled to the chosen step.
pub const KEY: &str = "code";
/// The bar of a mark and the room for its label, left of the line numbers.
const LABEL: f32 = 3.0 + 30.0;
/// The room between the line numbers and the code.
const GAP: f32 = 16.0;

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
    /// What the place is on a flow, which is drawn as its mark.
    pub role: Role,
    pub label: String,
}

impl Mark {
    /// The mark in words.
    fn words(&self) -> String {
        match (self.role.word(), self.label.as_str()) {
            (Some(role), "") => role.to_string(),
            (Some(role), label) => format!("{role}, step {label}"),
            (None, label) => format!("mark {label}"),
        }
    }
}

/// What pressing a marked line does, with the number of the line.
pub type Press = fn(&mut State, u32, &mut Tx);

pub fn line_key(line: u32) -> String {
    format!("L{line}")
}

/// What all lines of a view share.
struct Lines {
    look: Rc<Look>,
    doc: Arc<Doc>,
    marks: Vec<Mark>,
    /// Of the line numbers, and of them and what is left of them.
    number: f32,
    gutter: f32,
    /// The width of the longest line, when lines are not wrapped.
    width: f32,
    wrap: bool,
    /// The most white space that is left out at the start of a line, in bytes.
    shift: usize,
    /// What pressing a marked line does.
    press: Option<Press>,
}

/// The mark of a line: the chosen one before others, and then the one whose role matters most.
fn mark_of(marks: &[Mark], line: u32) -> Option<&Mark> {
    let here = marks.iter().filter(|m| m.line == line);
    here.min_by_key(|m| (m.kind != MarkKind::Chosen, std::cmp::Reverse(m.role)))
}

/// The colour of the bar and the label of a mark. Its role has a colour of its own.
fn tone(k: &Kit, mark: &Mark) -> rune::Color {
    match mark.role {
        Role::Other => accent(k, mark.kind),
        role => marks::color(k, role),
    }
}

fn accent(k: &Kit, kind: MarkKind) -> rune::Color {
    match kind {
        MarkKind::Chosen => k.c.text_accent,
        MarkKind::Other => k.c.warning.fg,
    }
}

fn one(of: &Lines, at: usize) -> El {
    let Lines { look, doc, number, gutter, shift, .. } = of;
    let (k, number_of) = (&look.kit, at as u32 + 1);
    let mark = mark_of(&of.marks, number_of);
    let line = doc.lines.as_ref().ok().and_then(|l| l.get(at));
    let (content, paints) = line.map_or_else(|| ("", Vec::new()), |l| l.shifted(*shift));
    let accent = mark.map(|m| accent(k, m.kind));
    let tone = mark.map(|m| tone(k, m));
    let label = mark.map(|m| match m.role {
        Role::Other => m.label.clone(),
        role => format!("{}{}", role.glyph(), m.label),
    });
    let mut label = text(label.unwrap_or_default()).font(k.ty.small_medium).color(tone.unwrap_or(k.c.text_muted));
    if let Some(mark) = mark.filter(|m| m.role != Role::Other) {
        label = label.label(mark.words());
    }
    // What is in the gutter stays at the first row of a wrapped line.
    let mut out = row()
        .w_full()
        .min_w(of.width)
        .min_h(look.line)
        .items_start()
        .child(col().w(3.0).h_full().min_h(look.line).fill(tone.unwrap_or(k.c.bg_base.alpha(0.0))))
        .child(
            row().w(LABEL - 3.0).h(look.line).items_center().justify_center().child(label),
        )
        .child(
            row().w(*number).h(look.line).items_center().justify_end().child(
                text(number_of.to_string())
                    .font(rune::TextStyle { size: look.mono.size - 1.0, ..look.mono })
                    .color(if mark.is_some() { k.c.text_base } else { k.c.text_faint }),
            ),
        );
    let mut code = text(content.to_string())
        .font(look.mono)
        .color(k.c.text_base)
        .spans(look.syntax.spans(&paints, 0))
        .selectable(true)
        .selection_style(look.selection)
        .ml(GAP);
    if of.wrap {
        code = code.wrap().grow(1.0).shrink().min_w(0.0).pr(8.0);
    }
    out = out.child(code);
    // A thin line for each level of indentation that the line is inside of.
    if let (Some(line), Ok(lines)) = (line, &doc.lines) {
        let left_out = lines[at].text.len() - content.len();
        let columns = usize::from(line.indent).saturating_sub(left_out);
        let guide = k.c.text_base.alpha(0.09);
        let levels = (1..).map(|level| level * doc.unit).take_while(|column| *column < columns);
        out = out.children(levels.take(24).map(|column| {
            col().absolute(gutter + column as f32 * look.advance, 0.0).w(1.0).h_full().fill(guide)
        }));
    }
    if let (Some(accent), Some(mark)) = (accent, mark) {
        out = out.fill(accent.alpha(if mark.kind == MarkKind::Chosen { CHOSEN } else { OTHER }));
    }
    if let (Some(press), Some(mark)) = (of.press, mark) {
        out = out
            .role("button")
            .label(format!("Line {number_of}, {}: {}", mark.words(), chennai::agent::markdown::visible(content)))
            .focusable(true)
            .press_on_return()
            .on_press(move |s: &mut State, tx: &mut Tx| press(s, number_of, tx));
    }
    out
}

/// What is copied of the lines from one end of a selection to the other, of which most were
/// never built.
fn copied(lines: &[Line], shift: usize, range: &VirtualDocumentCopyRange) -> Option<String> {
    let (start, end) = (range.start(), range.end());
    let line = |at: usize| lines.get(at).map(|l| l.shifted(shift).0);
    if start.row_index() == end.row_index() {
        return Some(line(start.row_index())?.get(start.byte_offset()..end.byte_offset())?.to_string());
    }
    let mut out = line(start.row_index())?.get(start.byte_offset()..)?.to_string();
    for at in start.row_index() + 1..end.row_index() {
        out.push('\n');
        out.push_str(line(at)?);
    }
    out.push('\n');
    out.push_str(line(end.row_index())?.get(..end.byte_offset())?);
    Some(out)
}

/// Where the marks are in the whole file, beside its scroll bar. Each is pressed to go there.
fn overview(k: &Kit, key: &'static str, marks: &[Mark], count: usize) -> El {
    let mut lines: Vec<u32> = marks.iter().map(|m| m.line).filter(|l| (1..=count as u32).contains(l)).collect();
    lines.sort_unstable();
    lines.dedup();
    let mut out = col()
        .key(format!("{key}-marks"))
        .role("group")
        .label("Marked lines")
        .w(12.0)
        .h_full()
        .min_h(0.0)
        .py(2.0);
    let mut before = 0;
    for line in lines {
        let Some(mark) = mark_of(marks, line) else { continue };
        out = out.child(col().grow((line - 1 - before) as f32)).child(
            col()
                .key(format!("{key}-mark-{line}"))
                .w_full()
                .h(5.0)
                .radius(2.0)
                .fill(tone(k, mark))
                .role("button")
                .label(format!("Go to line {line}, {}", mark.words()))
                .help(format!("Line {line}"))
                .focusable(true)
                .press_on_return()
                .on_press(move |_: &mut State, tx: &mut Tx| tx.scroll_center_in(key, line_key(line))),
        );
        before = line;
    }
    out.child(col().grow((count as u32 - before) as f32))
}

/// The code of `doc` in a box that scrolls both ways.
pub fn view(s: &State, key: &'static str, doc: Arc<Doc>, marks: Vec<Mark>) -> El {
    view_with(s, key, doc, marks, 0, None)
}

/// [`view`] without up to `shift` bytes of the white space that each line begins with.
pub fn view_shifted(s: &State, key: &'static str, doc: Arc<Doc>, marks: Vec<Mark>, shift: usize) -> El {
    view_with(s, key, doc, marks, shift, None)
}

/// [`view`] whose marked lines can be pressed.
pub fn pressable(s: &State, key: &'static str, doc: Arc<Doc>, marks: Vec<Mark>, press: Option<Press>) -> El {
    view_with(s, key, doc, marks, 0, press)
}

/// The box of a code view, with its switch for long lines.
fn view_with(s: &State, key: &'static str, doc: Arc<Doc>, marks: Vec<Mark>, shift: usize, press: Option<Press>) -> El {
    let look = s.look.last();
    let k = &look.kit;
    let count = match &doc.lines {
        Ok(lines) => lines.len(),
        Err(why) => return message(k, key, why),
    };
    let wrap = s.settings.wrap;
    let number = count.to_string().len().max(3) as f32 * look.advance;
    let gutter = LABEL + number + GAP;
    let width = if wrap { 0.0 } else { gutter + doc.widest.saturating_sub(shift) as f32 * look.advance + 24.0 };
    let label = format!("Code of {}", chennai::agent::markdown::visible(&doc.file));
    let overview = (!marks.is_empty()).then(|| overview(k, key, &marks, count));
    let text_of = doc.clone();
    let line = look.line;
    // Another file has other keys, and drops a selection.
    let revision = Arc::as_ptr(&doc) as u64 ^ shift as u64;
    let of = Lines { look: look.clone(), doc, marks, number, gutter, width, wrap, shift, press };
    let rows = col()
        .key(format!("{key}-rows"))
        .w_full()
        .min_w(width)
        .py(4.0)
        .selection_group(true)
        .growth(GrowthSpec::default())
        .virtual_rows(count, line, |_: &State, i| Cow::Owned(line_key(i as u32 + 1)), move |_: &State, i| one(&of, i))
        .virtual_document_copy(revision, move |range| copied(text_of.lines.as_ref().ok()?, shift, range));
    let lines = col().key(key).grow(1.0).min_w(0.0).h_full().min_h(0.0).child(rows);
    let lines = if wrap { lines.scroll(ScrollSpec::default()) } else { lines.scroll_xy() };
    let lines = s.scrolls.watch(lines, key);
    row()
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
        .child(lines)
        .children(overview)
}

/// The number of columns that `text` takes, a tab going to the next stop.
pub fn columns(text: &str) -> usize {
    text.chars().fold(0, |at, c| if c == '\t' { (at / TAB + 1) * TAB } else { at + 1 })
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
