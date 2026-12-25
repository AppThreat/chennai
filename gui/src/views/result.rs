//! The log, the result or the coverage of a run, in the place of its detail: a patch file by file
//! and every text as lines of which only those on screen are built.

use crate::state::State;
use crate::state::diff::{Change, File};
use crate::state::scrolls::Watched;
use crate::state::workflows::{Content, Patch, Shown};
use chennai::agent::markdown::visible;
use rune::{El, GrowthSpec, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit};
use std::borrow::Cow;
use std::sync::Arc;

const LINE: f32 = 19.0;

fn small(label: impl Into<String>) -> Button {
    Button::new(label.into()).variant(ButtonVariant::Outline).control_size(ControlSize::Small)
}

/// Lines of which only those on screen are built.
fn lines(s: &State, k: &Kit, key: &'static str, content: Arc<Content>, file: usize) -> El {
    fn line_of(content: &Content, file: usize, i: usize) -> (Change, &str) {
        match content {
            Content::Text(lines) => (Change::Kept, &lines[i]),
            Content::Patch(Patch { files, notes, .. }) => match files.get(file) {
                Some(file) if i < file.lines.len() => (file.lines[i].0, &file.lines[i].1),
                // What was found out about the patch follows its lines.
                file => (Change::Kept, &notes[i - file.map_or(0, |f| f.lines.len())]),
            },
        }
    }
    let count = match content.as_ref() {
        Content::Text(lines) => lines.len(),
        Content::Patch(Patch { files, notes, .. }) => files.get(file).map_or(0, |f| f.lines.len()) + notes.len(),
    };
    let kit = k.clone();
    let rows = col().key(format!("{key}-rows")).w_full().growth(GrowthSpec::default()).virtual_rows(
        count,
        LINE,
        move |_: &State, i| Cow::Owned(format!("line-{i}")),
        move |_: &State, i| {
            let (change, line) = line_of(&content, file, i);
            let (color, fill) = match change {
                Change::Added => (kit.c.text_base, Some(kit.c.success.fg.alpha(0.14))),
                Change::Removed => (kit.c.text_base, Some(kit.c.danger.fg.alpha(0.14))),
                Change::Head => (kit.c.text_muted, None),
                Change::Kept => (kit.c.text_base, None),
            };
            let mut out = row()
                .w_full()
                .h(LINE)
                .px(8.0)
                .items_center()
                .child(text(line.to_string()).font(kit.ty.mono).color(color).truncate());
            if let Some(fill) = fill {
                out = out.fill(fill);
            }
            out
        },
    );
    col()
        .key(key)
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .radius(k.radius.md)
        .border(1.0, k.c.border_weak)
        .scroll(ScrollSpec::default())
        .watched(&s.scrolls, key)
        .child(rows)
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
    out.child(lines(s, k, key, content.clone(), shown.file))
}
