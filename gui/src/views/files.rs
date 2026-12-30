//! The Files section: the tree of the project on the left, the chosen file on the right.

use super::code::{self, Mark, MarkKind};
use super::common;
use super::findings::severity_badge;
use crate::state::scrolls::Watched;
use crate::state::State;
use crate::state::files::{CODE, Here};
use chennai::agent::markdown::visible;
use rune::{Cx, El, GrowthSpec, Key, KeyEvent, ScrollSpec, Tx, col, icon, row, text};
use rune_kit::{Button, ButtonVariant, Checkbox, ControlSize, Kit, TextInput};
use std::borrow::Cow;

const ROW: f32 = 26.0;
const INDENT: f32 = 14.0;
/// The most findings that are listed above the code, before the list scrolls.
const HERE_ROWS: usize = 4;

/// The worst severity and the number of findings at a place.
fn badge(k: &Kit, s: &State, path: &str) -> Option<(El, String)> {
    let tally = s.files.tallies.get(path)?;
    let tone = common::tone(k, &tally.worst);
    let words = format!("{:?} {}", tally.worst, tally.count);
    let label = format!("{} findings, worst {:?}", tally.count, tally.worst);
    let out = text(words).font(k.ty.small_medium).color(tone).px(6.0).radius(k.radius.sm).fill(tone.alpha(0.14));
    Some((out, label))
}

fn node(s: &State, k: &Kit, at: usize) -> El {
    let Some(node) = s.files.tree.as_ref().and_then(|t| t.nodes.get(at)) else { return col().h(ROW) };
    let unfolded = node.folder && (s.files.open.contains(&node.path) || !s.files.filter.text.is_empty() || s.files.only);
    let chosen = s.files.cursor.as_deref() == Some(node.path.as_str());
    let name = visible(&node.name);
    let kind = match (node.folder, unfolded) {
        (true, true) => ", folder, unfolded",
        (true, false) => ", folder, folded",
        _ => "",
    };
    let glyph = node.folder.then_some(if unfolded { k.glyph.triangle_down } else { k.glyph.triangle_right });
    let mut mark = col().w(12.0).items_center();
    if let Some(glyph) = glyph {
        mark = mark.child(icon(glyph, 12.0).color(k.c.icon_faint));
    }
    let path = node.path.clone();
    let mut out = row()
        .key(format!("node-{}", node.path))
        .w_full()
        .h(ROW)
        .pl(6.0 + node.depth as f32 * INDENT)
        .pr(8.0)
        .gap(6.0)
        .items_center()
        .radius(k.radius.sm)
        .role("treeitem")
        .a11y_selected(chosen)
        .focusable(true)
        .press_on_return()
        .on_press(move |s: &mut State, tx: &mut Tx| s.pick_node(&path, tx))
        .child(mark)
        .child(text(name.clone()).font(k.ty.ui).color(k.c.text_base).grow(1.0).min_w(0.0).truncate());
    let mut label = format!("{name}{kind}");
    if let Some((badge, words)) = badge(k, s, &node.path) {
        out = out.child(badge);
        label = format!("{label}, {words}");
    }
    out = out.label(label);
    let out = if chosen { out.fill(k.selection()) } else { out.hover_fill(k.c.hover) };
    // The list of rows has keys of its own, so the row is inside one.
    col().w_full().h(ROW).child(out)
}

fn tree(s: &State, k: &Kit, width: f32) -> El {
    let filter = TextInput::new(&s.files.filter)
        .label("Filter files")
        .placeholder("Filter by words  ( / )")
        .leading_icon(k.glyph.search)
        .clear_button()
        .on_edit(|s: &mut State| &mut s.files.filter)
        .on_change(|s: &mut State, tx| {
            s.files.list();
            tx.scroll_to_instant("tree", 0.0, 0.0);
        })
        .build(k)
        .key("file-filter")
        .w_full();
    let only = Checkbox::new(s.files.only)
        .label("Only files with findings  o")
        .on_toggle(State::only_with_findings)
        .build(k)
        .key("only-findings");
    let shown = s.files.shown.clone();
    let body = if shown.is_empty() {
        let (title, what) = if s.files.tree.is_none() && s.files.loading() {
            ("Reading the project", "The files appear when that is done.")
        } else if s.files.tree.is_none() {
            ("No source folder", "The folder with the source code is not known. Give it with --source.")
        } else if !s.files.filter.text.is_empty() {
            ("Nothing matches", "No file that is listed has all of these words.")
        } else if s.files.only {
            ("No file has findings", "Switch off the box above to see all files.")
        } else {
            ("No files", "The folder of the project has no files that are listed.")
        };
        common::empty(k, "tree", title, what)
    } else {
        let (keys, built) = (shown.clone(), shown.clone());
        let tree = s.files.tree.clone();
        let kit = k.clone();
        col().key("tree-rows").w_full().growth(GrowthSpec::default()).virtual_rows(
            shown.len(),
            ROW,
            move |_: &State, i| {
                let path = tree.as_ref().and_then(|t| t.nodes.get(keys[i])).map(|n| n.path.clone());
                Cow::Owned(path.unwrap_or_default())
            },
            move |s: &State, i| node(s, &kit, built[i]),
        )
    };
    let mut out = col()
        .key("tree-pane")
        .w(width)
        .h_full()
        .min_h(0.0)
        .padding(8.0)
        .gap(8.0)
        .child(filter)
        .child(only)
        .child(
            col()
                .key("tree")
                .role("tree")
                .label("Files of the project")
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default()).watched(&s.scrolls, "tree")
                .child(body),
        );
    if let Some(tree) = s.files.tree.as_ref().filter(|t| !t.left_out.is_empty()) {
        let said = format!("Not listed: {}", visible(&tree.left_out.join(" ")));
        out = out.child(text(said).key("not-listed").font(k.ty.small).color(k.c.text_muted).wrap().w_full());
    }
    out
}

fn small(k: &Kit, label: &str, key: &str, act: fn(&mut State, &mut Tx)) -> El {
    Button::new(label)
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut State, tx: &mut Tx| act(s, tx))
        .build(k)
        .key(key.to_string())
}

/// A finding of the file, which marks its line. Its number is that of the mark.
fn here_row(s: &State, k: &Kit, number: usize, here: &Here) -> El {
    let chosen = here.line.is_some() && here.line == s.files.line;
    let at = here.line.map(|l| format!("line {l}")).unwrap_or_else(|| "no line".into());
    let open = here.id.clone();
    let line = here.line;
    let out = row()
        .key(format!("here-{}", here.id))
        .w_full()
        .h(ROW)
        .px(6.0)
        .gap(8.0)
        .items_center()
        .radius(k.radius.sm)
        .role("button")
        .a11y_selected(chosen)
        .label(format!("{number}: {:?} {}, {at}", here.severity, here.title))
        .focusable(true)
        .press_on_return()
        .on_press(move |s: &mut State, tx: &mut Tx| {
            s.files.line = line;
            s.files.center(tx);
        })
        .child(text(number.to_string()).font(k.ty.small_medium).color(k.c.text_muted).w(20.0))
        .child(severity_badge(k, &here.severity))
        .child(text(here.title.clone()).font(k.ty.ui).color(k.c.text_base).grow(1.0).min_w(0.0).truncate())
        .child(text(at).font(k.ty.small).color(k.c.text_muted))
        .child(
            Button::new("Open")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .help("Open the finding  f")
                .on_press(move |s: &mut State, tx: &mut Tx| s.show_finding(&open, tx))
                .build(k)
                .key(format!("open-{}", here.id)),
        );
    if chosen { out.fill(k.selection()) } else { out.hover_fill(k.c.hover) }
}

fn file(s: &State, k: &Kit, width: f32) -> El {
    let out = col().key("file-pane").grow(1.0).min_w(0.0).h_full().min_h(0.0).padding(8.0).gap(8.0);
    let Some(path) = &s.files.file else {
        return out.child(common::empty(k, "file", "No file is chosen", "Choose one in the tree, with the mouse or with j and k."));
    };
    let most = ((if width < 560.0 { width } else { width - 250.0 }) / 7.5) as usize;
    let title = text(common::tail(&visible(path), most)).font(k.ty.ui_medium).color(k.c.text_base).grow(1.0).min_w(0.0).truncate();
    let in_tab = path.clone();
    let actions = row()
        .gap(8.0)
        .child(
            Button::new("Open in a new tab  t")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .help("Open this file in a tab of its own")
                .on_press(move |s: &mut State, tx: &mut Tx| s.file_in_new_tab(&in_tab, tx))
                .build(k)
                .key("file-in-tab"),
        )
        .child(small(k, "Open in editor  e", "edit-file", State::edit_file))
        .child(small(k, "Copy path  c", "copy-file-path", State::copy_file_path));
    // In a narrow pane the path has a line of its own.
    let head = if width < 560.0 {
        col().w_full().gap(6.0).child(title.w_full()).child(actions)
    } else {
        row().w_full().gap(8.0).items_center().child(title).child(actions)
    };
    let here = s.files.here.clone();
    let findings = if here.is_empty() {
        text("No finding has its dangerous call in this file.").key("none-here").font(k.ty.small).color(k.c.text_muted)
    } else {
        col()
            .key("here")
            .role("group")
            .label(format!("{} findings in this file, n and p go through them", here.len()))
            .w_full()
            .h(here.len().min(HERE_ROWS) as f32 * ROW)
            .scroll(ScrollSpec::default()).watched(&s.scrolls, "here")
            .children(here.iter().enumerate().map(|(i, h)| here_row(s, k, i + 1, h)))
    };
    let body = match s.files.doc.as_ref() {
        Some(doc) => {
            let marks = here
                .iter()
                .enumerate()
                .filter_map(|(i, h)| {
                    let line = h.line?;
                    let kind = if Some(line) == s.files.line { MarkKind::Chosen } else { MarkKind::Other };
                    Some(Mark { line, kind, role: Default::default(), label: (i + 1).to_string() })
                })
                .chain(
                    s.files
                        .line
                        .filter(|line| !here.iter().any(|h| h.line == Some(*line)))
                        .map(|line| Mark { line, kind: MarkKind::Chosen, role: Default::default(), label: String::new() }),
                )
                .collect();
            code::pressable(s, CODE, doc.clone(), marks, Some(State::open_finding_at))
        }
        None => code::message(k, CODE, "Reading the file"),
    };
    let mut out = out.child(head).child(findings);
    if here.len() > HERE_ROWS {
        let said = format!("{} findings in this file. n and p go through them.", here.len());
        out = out.child(text(said).key("more-here").font(k.ty.small).color(k.c.text_muted));
    }
    out.child(body)
}

/// The section's page.
pub fn view(s: &State, k: &Kit, cx: &mut Cx<State>) -> El {
    let window = cx.window_size().0;
    let width = if window < 1000.0 { 240.0 } else if window < 1320.0 { 280.0 } else { 340.0 };
    let code = window - width - if s.sidebar.is_open() { 256.0 } else { 16.0 };
    let page = row()
        .key("files-page")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .child(tree(s, k, width))
        .child(col().w(1.0).h_full().fill(k.c.border_weak))
        .child(file(s, k, code));
    col().key("files").w_full().h_full().min_h(0.0).child(col().w_full().px(8.0).pt(8.0).child(super::tabs::view(s, k, cx))).child(page)
}

/// A key that nothing else took while this section is open. Returns whether it was used.
pub fn key(s: &mut State, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if ev.mods.cmd || ev.mods.ctrl || ev.mods.alt {
        return false;
    }
    match &ev.key {
        Key::Up => s.move_node(-1, tx),
        Key::Down => s.move_node(1, tx),
        Key::Left => s.unfold(false, tx),
        Key::Right => s.unfold(true, tx),
        Key::Enter => {
            let Some(path) = s.files.cursor.clone() else { return false };
            s.pick_node(&path, tx);
        }
        Key::Text(t) => match t.as_str() {
            "k" => s.move_node(-1, tx),
            "j" => s.move_node(1, tx),
            "n" => s.next_finding_here(true, tx),
            "p" => s.next_finding_here(false, tx),
            "f" => {
                let Some(line) = s.files.line else { return true };
                s.open_finding_at(line, tx);
            }
            "o" => s.only_with_findings(),
            "t" => {
                let Some(path) = s.files.cursor.clone().or_else(|| s.files.file.clone()) else { return true };
                let file = s.files.tree.as_ref().is_some_and(|t| t.nodes.iter().any(|n| n.path == path && !n.folder));
                if file {
                    s.file_in_new_tab(&path, tx);
                }
            }
            "e" => s.edit_file(tx),
            "c" => s.copy_file_path(tx),
            "r" => s.reload_files(),
            "/" => {
                s.files.filter.focused = true;
                tx.focus("file-filter", false);
            }
            _ => return false,
        },
        _ => return false,
    }
    true
}
