//! The log, the result or the coverage of a run, in the place of its detail: a patch file by file
//! and every text as lines of which only those on screen are built.

use crate::state::State;
use super::code::columns;
use super::look::{CHANGED, INSIDE, Look, over};
use crate::state::diff::{Change, File, Line};
use crate::state::scrolls::Watched;
use crate::state::workflows::{Content, Patch, Shown};
use chennai::agent::markdown::visible;
use rune::text::TextHighlight;
use rune::{El, GrowthSpec, ScrollSpec, Span, TextStyle, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit};
use std::borrow::Cow;
use std::rc::Rc;
use std::sync::Arc;

fn small(label: impl Into<String>) -> Button {
    Button::new(label.into()).variant(ButtonVariant::Outline).control_size(ControlSize::Small)
}

/// What the lines of a run's text or patch are drawn from.
fn line_of(content: &Content, file: usize, i: usize) -> (Option<&Line>, &str) {
    match content {
        Content::Text(lines) => (None, &lines[i]),
        Content::Patch(Patch { files, notes, .. }) => match files.get(file) {
            Some(file) if i < file.lines.len() => (Some(&file.lines[i]), &file.lines[i].text),
            // What was found out about the patch follows its lines.
            file => (None, &notes[i - file.map_or(0, |f| f.lines.len())]),
        },
    }
}

/// The two numbers of a line of a patch.
fn numbers(look: &Look, line: Option<&Line>, width: f32) -> El {
    let number = |n: Option<u32>| {
        let font = TextStyle { size: look.mono.size - 1.0, ..look.mono };
        let text = text(n.map(|n| n.to_string()).unwrap_or_default()).font(font).color(look.kit.c.text_faint);
        row().w(width).justify_end().child(text)
    };
    row().h(look.line).items_center().gap(8.0).child(number(line.and_then(|l| l.old))).child(number(line.and_then(|l| l.new)))
}

/// One line of a patch or of a text.
fn one(look: &Look, content: &Content, file: usize, i: usize, number: f32, width: f32, wrap: bool) -> El {
    let k = &look.kit;
    let (line, words) = line_of(content, file, i);
    let change = line.map_or(Change::Kept, |l| l.change);
    let hue = match change {
        Change::Added => Some(k.c.success.fg),
        Change::Removed => Some(k.c.danger.fg),
        Change::Head | Change::Kept => None,
    };
    let mut spans = line.map(|l| look.syntax.spans(&l.paints, 1)).unwrap_or_default();
    if let Some(hue) = hue {
        // The `+` or `-` says what the colour says.
        let mut mark = Span::new(0, 1);
        mark.color = Some(hue);
        spans.insert(0, mark);
    }
    let color = if change == Change::Head { k.c.text_muted } else { k.c.text_base };
    let mut code = text(words.to_string())
        .font(look.mono)
        .color(color)
        .spans(spans)
        .selectable(true)
        .selection_style(look.selection)
        .px(8.0);
    if let (Some(hue), Some(changed)) = (hue, line.and_then(|l| l.inside.clone())) {
        code = code.text_highlight(TextHighlight::new(changed, over(hue, k.c.bg_base, INSIDE)));
    }
    if wrap {
        code = code.wrap().grow(1.0).shrink().min_w(0.0);
    }
    let mut out = row().w_full().min_w(width).min_h(look.line).items_start();
    if matches!(content, Content::Patch(_)) {
        out = out.child(numbers(look, line, number).pl(8.0));
    }
    out = out.child(code);
    match hue {
        Some(hue) => out.fill(hue.alpha(CHANGED)),
        // Where a piece begins is set apart from the code.
        None if words.starts_with("@@") && line.is_some() => out.fill(k.c.layer_01),
        None => out,
    }
}

/// Lines of which only those on screen are built.
fn lines(s: &State, look: &Rc<Look>, key: &'static str, content: Arc<Content>, file: usize) -> El {
    let k = &look.kit;
    let count = match content.as_ref() {
        Content::Text(lines) => lines.len(),
        Content::Patch(Patch { files, notes, .. }) => files.get(file).map_or(0, |f| f.lines.len()) + notes.len(),
    };
    let wrap = s.settings.wrap;
    let shown = match content.as_ref() {
        Content::Patch(patch) => patch.files.get(file),
        Content::Text(_) => None,
    };
    let most = shown.and_then(|f| f.lines.iter().filter_map(|l| l.old.max(l.new)).max()).unwrap_or(0);
    let number = most.to_string().len().max(3) as f32 * look.advance;
    let widest = (0..count).map(|i| columns(line_of(&content, file, i).1)).max().unwrap_or(0);
    let width = match (wrap, shown.is_some()) {
        (true, _) => 0.0,
        (false, patch) => widest as f32 * look.advance + 32.0 + if patch { 2.0 * number + 16.0 } else { 0.0 },
    };
    let (of, text_of, line) = (look.clone(), content.clone(), look.line);
    let revision = Arc::as_ptr(&content) as u64 ^ file as u64;
    let rows = col()
        .key(format!("{key}-rows"))
        .w_full()
        .min_w(width)
        .py(4.0)
        .selection_group(true)
        .growth(GrowthSpec::default())
        .virtual_rows(
            count,
            line,
            move |_: &State, i| Cow::Owned(format!("line-{i}")),
            move |_: &State, i| one(&of, &content, file, i, number, width, wrap),
        )
        .virtual_document_copy(revision, move |range| {
            let (start, end) = (range.start(), range.end());
            let mut out = Vec::new();
            for i in start.row_index()..=end.row_index().min(count.saturating_sub(1)) {
                let words = line_of(&text_of, file, i).1;
                let from = if i == start.row_index() { start.byte_offset() } else { 0 };
                let to = if i == end.row_index() { end.byte_offset() } else { words.len() };
                out.push(words.get(from..to)?);
            }
            Some(out.join("\n"))
        });
    let lines = col().key(key).w_full().grow(1.0).min_h(0.0).radius(k.radius.md).border(1.0, k.c.border_weak).child(rows);
    let lines = if wrap { lines.scroll(ScrollSpec::default()) } else { lines.scroll_xy() };
    lines.watched(&s.scrolls, key)
}

fn file_row(k: &Kit, i: usize, file: &File, chosen: bool) -> El {
    let name = visible(&file.name);
    let counts = format!("+{}  -{}", file.added, file.removed);
    let out = row()
        .key(format!("patch-file-{i}"))
        .w_full()
        .px(8.0)
        .py(3.0)
        .gap(8.0)
        .radius(k.radius.sm)
        .role("tab")
        .a11y_selected(chosen)
        .label(format!("{name}, {} lines added, {} removed", file.added, file.removed))
        .focusable(true)
        .press_on_return()
        .on_press(move |s: &mut State, _: &mut Tx| {
            if let Some(shown) = &mut s.workflows.shown {
                shown.file = i;
            }
        })
        .child(text(super::common::tail(&name, 48)).font(k.ty.ui).color(k.c.text_base).grow(1.0).min_w(0.0).truncate())
        .child(text(counts).font(k.ty.small).color(k.c.text_muted));
    if chosen { out.fill(k.selection()) } else { out.hover_fill(k.c.hover) }
}

/// The log or the result of a run.
pub fn view(s: &State, k: &Kit, shown: &Shown, title: String) -> El {
    let mut bar = row()
        .w_full()
        .gap(8.0)
        .items_center()
        .flex_wrap()
        .child(text(format!("{title}: {}", shown.title)).font(k.ty.ui_medium).color(k.c.text_base))
        .child(col().grow(1.0));
    let patch = match shown.content.as_deref() {
        Some(Content::Patch(patch)) => Some(patch),
        _ => None,
    };
    let copyable = patch.is_some_and(|p| !p.files.is_empty() && p.refused.is_none());
    let copy = |label: &str, key: &str, all: bool| {
        small(label).on_press(move |s: &mut State, tx: &mut Tx| s.copy_patch(all, tx)).build(k).key(key.to_string())
    };
    if copyable {
        bar = bar.child(copy("Copy this file  c", "copy-file", false)).child(copy("Copy all  C", "copy-all", true));
    } else if shown.content.is_some() && patch.is_none() {
        bar = bar.child(copy("Copy  c", "copy-all", true));
    }
    bar = bar.child(
        small("Back  Esc")
            .on_press(|s: &mut State, _: &mut Tx| s.workflows.shown = None)
            .build(k)
            .key("shown-back"),
    );
    let mut out = col().key("shown").w_full().h_full().min_h(0.0).gap(8.0).child(bar);
    let Some(content) = &shown.content else {
        return out.child(text("Reading...").key("reading").font(k.ty.ui).color(k.c.text_muted));
    };
    let key = match content.as_ref() {
        Content::Patch(..) => "patch-lines",
        Content::Text(_) => "shown-lines",
    };
    if let Content::Patch(patch) = content.as_ref() {
        let files = &patch.files;
        let warn = |said: String, key: &str| text(said).key(key.to_string()).font(k.ty.small).color(k.c.warning.fg).w_full().wrap();
        if let Some(why) = &patch.refused {
            let said = format!("This patch cannot be copied. {why} Its file is in the folder of the run.");
            out = out.child(warn(visible(&said), "not-copied"));
        } else if patch.odd {
            let said = "The patch holds control or bidirectional characters. What is copied keeps them; here they are made visible.";
            out = out.child(warn(said.into(), "hidden-characters"));
        }
        if files.get(shown.file).is_some_and(|f| f.cut) {
            let said = "Only a part of this file is shown. Copying takes all of it.";
            out = out.child(warn(said.into(), "part-shown"));
        }
        if files.is_empty() {
            out = out.child(text("The patch changes no file.").font(k.ty.ui).color(k.c.text_muted));
        } else {
            out = out.child(
                col()
                    .key("patch-files")
                    .role("tablist")
                    .label("Files of the patch")
                    .w_full()
                    .max_h(110.0)
                    .min_h(0.0)
                    .scroll(ScrollSpec::default())
                    .children(files.iter().enumerate().map(|(i, f)| file_row(k, i, f, i == shown.file))),
            );
            out = out.child(text("Nothing was changed in the project. Apply the diff yourself.").font(k.ty.small).color(k.c.text_muted));
        }
    }
    out.child(lines(s, &s.look.last(), key, content.clone(), shown.file))
}
