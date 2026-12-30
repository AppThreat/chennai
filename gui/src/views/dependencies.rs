//! The tree of the Components section, and what is said about how a component got into the
//! project.

use super::common;
use crate::state::State;
use crate::state::dependencies::{ROWS, row_key};
use crate::state::scrolls::Watched;
use chennai::bom::tree::{Id, Item, Mark, NOT_RECORDED, Row, TreeView, how_to_record};
use rune::{El, GrowthSpec, Key, KeyEvent, ScrollSpec, Tx, col, icon, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit};
use std::borrow::Cow;

const ROW: f32 = 28.0;
const INDENT: f32 = 16.0;
/// The most ways to a component that are told before they are asked for.
const FEW_WAYS: usize = 3;
/// The most neighbours of a component that are listed.
const MOST: usize = 12;

/// The switch between the list and the tree.
pub fn switch(s: &State, k: &Kit) -> El {
    common::tabs(k, "components-as", "Show the components as", &["List", "Tree"], s.components.tree.shown.into(), |s, i, tx| {
        s.show_as_tree(i == 1, tx);
    })
}

/// The mark of a row, which unfolds or folds it.
fn sign(k: &Kit, at: usize, mark: Mark) -> El {
    let shown = col().key(format!("sign-{at}")).w(20.0).h(ROW).items_center().justify_center();
    let (glyph, what) = match mark {
        Mark::Leaf => return shown,
        Mark::Folded => (k.glyph.triangle_right, "Unfold"),
        Mark::Unfolded => (k.glyph.triangle_down, "Fold"),
        Mark::Elsewhere | Mark::Circle => (k.glyph.search, "Go to where it is unfolded"),
    };
    shown
        .role("button")
        .label(what)
        .radius(k.radius.sm)
        .hover_fill(k.c.hover)
        .on_press(move |s: &mut State, tx: &mut Tx| s.toggle_row(at, tx))
        .child(icon(glyph, 12.0).color(k.c.icon_faint))
}

/// What a screen reader says of a row.
fn label(view: &TreeView, line: &Row) -> String {
    let (name, version, note) = view.tree.words(line);
    let state = match line.mark {
        Mark::Folded => "folded",
        Mark::Unfolded => "unfolded",
        _ => "",
    };
    let level = format!("level {}", line.depth + 1);
    let name = format!("{name} {version}");
    [name.trim(), &note, state, &level].into_iter().filter(|w| !w.is_empty()).collect::<Vec<_>>().join(", ")
}

fn line(s: &State, k: &Kit, at: usize, width: f32) -> El {
    let Some((view, row_at)) = s.components.tree.tree().and_then(|v| Some((v, *v.rows.get(at)?))) else {
        return col().h(ROW);
    };
    let chosen = view.at == at;
    let (name, version, note) = view.tree.words(&row_at);
    // What only leads to what was found steps back.
    let strong = matches!(row_at.item, Item::Component(_)) && (view.found().is_none() || row_at.found);
    let indent = (row_at.depth as f32 * INDENT).min((width * 0.4).floor());
    let mut out = row()
        .key(format!("at-{at}"))
        .w_full()
        .h(ROW)
        .pl(indent)
        .pr(8.0)
        .gap(6.0)
        .items_center()
        .radius(k.radius.sm)
        .role("treeitem")
        .level(row_at.depth as u32 + 1)
        .position_in_set(row_at.place.0, row_at.place.1)
        .a11y_selected(chosen)
        .label(label(view, &row_at))
        .focusable(true)
        .press_on_return()
        .on_press(move |s: &mut State, tx: &mut Tx| s.press_row(at, tx))
        .child(sign(k, at, row_at.mark))
        .child(text(name).font(k.ty.ui).color(if strong { k.c.text_base } else { k.c.text_muted }).min_w(0.0).truncate())
        .child(text(version).font(k.ty.ui).color(k.c.text_muted).min_w(0.0).truncate());
    if matches!(row_at.mark, Mark::Folded | Mark::Unfolded) {
        out = out.expanded(row_at.mark == Mark::Unfolded);
    }
    if !note.is_empty() {
        out = out.child(col().grow(1.0)).child(text(note).font(k.ty.small).color(k.c.text_muted).min_w(0.0).truncate());
    }
    let out = if chosen { out.fill(k.selection()) } else { out.hover_fill(k.c.hover) };
    col().w_full().h(ROW).child(out)
}

fn small(k: &Kit, label: &str, key: &str, act: fn(&mut State, &mut Tx)) -> El {
    Button::new(label)
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut State, tx: &mut Tx| act(s, tx))
        .build(k)
        .key(key.to_string())
}

/// What stands in the place of the tree when the BOM records no dependencies.
fn not_recorded(s: &State, k: &Kit) -> El {
    let source = s.app().and_then(|a| a.source_root.clone());
    let reports = s.driver().map(|d| d.reports_dir().to_path_buf()).unwrap_or_default();
    let [why, how, command] = how_to_record(source.as_deref(), &reports);
    col()
        .key("no-dependencies")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .items_center()
        .gap(8.0)
        .padding(24.0)
        .child(text(NOT_RECORDED).font(k.ty.body_medium).color(k.c.text_base).role("heading"))
        .children([why, how].into_iter().map(|w| {
            text(w).font(k.ty.ui).color(k.c.text_muted).wrap().w_full().max_w(480.0).selectable(true)
        }))
        .child(text(command).key("how-command").font(k.ty.mono).color(k.c.text_base).wrap().w_full().max_w(480.0).selectable(true))
}

/// The tree under the search, in the place of the table.
pub fn tree(s: &State, k: &Kit, width: f32) -> Vec<El> {
    let Some(view) = s.components.tree.tree() else { return vec![not_recorded(s, k)] };
    let rows = view.rows.clone();
    let body = if rows.is_empty() {
        common::empty(k, "dependencies", "Nothing matches", "No component has all of these words.")
    } else {
        let (keys, kit) = (rows.clone(), k.clone());
        col().key("dependency-rows").w_full().growth(GrowthSpec::default()).virtual_rows(
            rows.len(),
            ROW,
            move |_: &State, i| Cow::Owned(row_key(&keys[i])),
            move |s: &State, i| line(s, &kit, i, width),
        )
    };
    let count = match view.found() {
        Some(1) => "1 component found, with the ways to it".to_string(),
        Some(n) => format!("{n} components found, with the ways to them"),
        None => format!("{} components", s.components.packages.len()),
    };
    let tree = col()
        .key(ROWS)
        .role("tree")
        .label("Dependencies")
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .watched(&s.scrolls, ROWS)
        .child(body);
    let foot = row()
        .w_full()
        .gap(6.0)
        .items_center()
        .child(text(count).key("dependency-count").font(k.ty.small).color(k.c.text_muted).grow(1.0).min_w(0.0).truncate())
        .child(small(k, "Unfold all  +", "unfold-all", State::unfold_all_dependencies))
        .child(small(k, "Fold all  -", "fold-all", State::fold_all_dependencies));
    vec![tree, foot]
}

/// A component next to the chosen one, which is shown in the tree when it is pressed.
fn neighbour(k: &Kit, view: &TreeView, what: &str, id: Id) -> El {
    let name = view.tree.name(id);
    row()
        .key(format!("{what}-{id}"))
        .w_full()
        .px(4.0)
        .py(2.0)
        .radius(k.radius.sm)
        .role("button")
        .label(format!("Show {name} in the tree"))
        .focusable(true)
        .press_on_return()
        .hover_fill(k.c.hover)
        .on_press(move |s: &mut State, tx: &mut Tx| s.show_in_tree(id, tx))
        .child(text(name).font(k.ty.ui).color(k.c.text_accent).truncate().min_w(0.0))
}

/// What brings the chosen component in, and what is next to it. `title` and `words` make a heading
/// and a paragraph of the details.
pub fn why(s: &State, k: &Kit, title: fn(&Kit, &str) -> El, words: fn(&Kit, String) -> El) -> El {
    let dependencies = &s.components.tree;
    let (Some(view), Some(why)) = (&dependencies.view, &dependencies.why) else { return col() };
    let Some(id) = dependencies.chosen(s.components.chosen) else { return col() };
    let mut out = Vec::new();
    if view.tree.is_bare(id) {
        out.push(words(k, "The BOM refers to it and does not have it among its components.".into()));
    }
    out.push(title(k, "What brings it in"));
    out.push(words(k, why.said.clone()));
    if !why.ways.is_empty() {
        out.push(words(k, view.tree.ways_title(why)));
        let few = if dependencies.all_ways { why.ways.len() } else { FEW_WAYS };
        out.extend(why.ways.iter().take(few).enumerate().map(|(i, way)| {
            let way = view.tree.way_words(way);
            col().key(format!("way-{i}")).w_full().pl(8.0).py(2.0).child(
                text(way).font(k.ty.ui).color(k.c.text_base).wrap().w_full().selectable(true),
            )
        }));
        if why.ways.len() > few {
            let more = format!("Show {} more", why.ways.len() - few);
            out.push(row().child(small(k, &more, "all-ways", |s, _| s.components.tree.all_ways = true)));
        }
    }
    for (what, key, ids) in
        [("Needed by", "needed-by", why.needed_by.as_slice()), ("Depends on", "depends-on", view.tree.needs(id))]
    {
        if ids.is_empty() {
            continue;
        }
        out.push(title(k, &format!("{what} {}", ids.len())));
        out.extend(ids.iter().take(MOST).map(|&id| neighbour(k, view, key, id)));
        if ids.len() > MOST {
            out.push(words(k, format!("and {} more", ids.len() - MOST)));
        }
    }
    // The number of lines changes with the component, so they stand together under its key.
    col().key(format!("why-{id}")).w_full().gap(4.0).children(out)
}

/// A key while the tree is shown, before those of the section. Returns whether it was used.
pub fn key(s: &mut State, ev: &KeyEvent, tx: &mut Tx) -> bool {
    match &ev.key {
        Key::Up => s.step_in_tree(-1, tx),
        Key::Down => s.step_in_tree(1, tx),
        Key::Left => s.unfold_dependency(false, tx),
        Key::Right => s.unfold_dependency(true, tx),
        Key::Enter => s.toggle_chosen(tx),
        Key::Text(t) => match t.as_str() {
            "k" => s.step_in_tree(-1, tx),
            "j" => s.step_in_tree(1, tx),
            "+" => s.unfold_all_dependencies(tx),
            "-" => s.fold_all_dependencies(tx),
            // The tree is by name.
            "s" | "d" => return true,
            _ => return false,
        },
        _ => return false,
    }
    true
}
