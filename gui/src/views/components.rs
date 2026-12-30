//! The Components section: the packages of the BOM as a table, and what is known about the chosen
//! one.

use super::{common, dependencies};
use crate::state::scrolls::Watched;
use crate::state::State;
use chennai::agent::markdown::visible;
use chennai::bom::rows::{Column, Package};
use rune::{Cx, El, GrowthSpec, Key, KeyEvent, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit, TextInput};
use std::borrow::Cow;

const ROW: f32 = 28.0;
/// The room of the page from which the details are beside the table.
const BESIDE: f32 = 820.0;
const DETAIL: f32 = 340.0;
/// The most places of use that are listed.
const MOST_USES: usize = 50;

type Columns = Vec<(Column, &'static str, f32)>;

/// The columns of a table of `width` with their widths. The name takes what is left.
fn columns(width: f32, vulnerable: bool) -> Columns {
    let mut out = vec![(Column::Name, "Name", 0.0), (Column::Version, "Version", 96.0)];
    if width >= 420.0 {
        out.push((Column::License, "Licence", 110.0));
    }
    if width >= 560.0 {
        out.push((Column::Kind, "Type", 82.0));
    }
    if vulnerable {
        out.push((Column::Vulnerabilities, "Vulns", 56.0));
    }
    // The padding of the pane and of a row, and the gaps.
    let others: f32 = out.iter().map(|c| c.2 + 8.0).sum::<f32>() + 24.0;
    out[0].2 = (width - others).max(80.0).floor();
    out
}

fn cell(k: &Kit, words: String, width: f32, strong: bool) -> El {
    text(words).font(k.ty.ui).color(if strong { k.c.text_base } else { k.c.text_muted }).truncate().w(width)
}

fn header(s: &State, k: &Kit, columns: &Columns) -> El {
    let cells = columns.iter().map(|&(column, name, width)| {
        let sorted = s.components.column == column;
        let arrow = match (sorted, s.components.descending) {
            (false, _) => "",
            (true, false) => " \u{2191}",
            (true, true) => " \u{2193}",
        };
        let order = match (sorted, s.components.descending) {
            (false, _) => "not sorted",
            (true, false) => "sorted ascending",
            (true, true) => "sorted descending",
        };
        row()
            .key(format!("sort-{}", name.to_lowercase()))
            .h(ROW)
            .items_center()
            .role("columnheader")
            .label(format!("{name}, {order}"))
            .focusable(true)
            .press_on_return()
            .hover_fill(k.c.hover)
            .on_press(move |s: &mut State, tx: &mut Tx| s.sort_components(column, tx))
            .child(text(format!("{name}{arrow}")).font(k.ty.small_medium).color(k.c.text_muted).truncate())
            .w(width)
    });
    row().key("columns").w_full().px(8.0).gap(8.0).children(cells)
}

fn line(s: &State, k: &Kit, at: usize, columns: &Columns) -> El {
    let Some(package) = s.components.packages.get(at) else { return col().h(ROW) };
    let chosen = s.components.chosen == Some(at);
    let words = |column: Column| match column {
        Column::Name => package.full_name(),
        Column::Version => package.version.clone(),
        Column::License => package.licenses.join(", "),
        Column::Kind => package.kind.clone(),
        Column::Vulnerabilities => match package.vulnerabilities.len() {
            0 => String::new(),
            n => n.to_string(),
        },
    };
    let label: Vec<String> = columns.iter().map(|(c, ..)| words(*c)).filter(|w| !w.is_empty()).collect();
    let cells = columns.iter().map(|&(column, _, width)| cell(k, words(column), width, column == Column::Name));
    let out = row()
        .key(format!("package-{at}"))
        .w_full()
        .h(ROW)
        .px(8.0)
        .gap(8.0)
        .items_center()
        .radius(k.radius.sm)
        .role("row")
        .a11y_selected(chosen)
        .label(label.join(", "))
        .focusable(true)
        .press_on_return()
        .on_press(move |s: &mut State, tx: &mut Tx| s.choose_component(at, tx))
        .children(cells);
    let out = if chosen { out.fill(k.selection()) } else { out.hover_fill(k.c.hover) };
    col().w_full().h(ROW).child(out)
}

fn table(s: &State, k: &Kit, width: f32) -> El {
    let search = TextInput::new(&s.components.query)
        .label("Search components")
        .placeholder("Search name, purl or licence  ( / )")
        .leading_icon(k.glyph.search)
        .clear_button()
        .on_edit(|s: &mut State| &mut s.components.query)
        .on_change(|s: &mut State, tx| s.search_components(tx))
        .build(k)
        .key("component-search")
        .w_full();
    let search = row()
        .w_full()
        .gap(8.0)
        .items_center()
        .child(col().grow(1.0).min_w(0.0).child(search))
        .child(dependencies::switch(s, k));
    let pane = col().key("table-pane").grow(1.0).min_w(0.0).min_h(0.0).padding(8.0).gap(6.0).child(search);
    if s.components.tree.shown {
        return pane.children(dependencies::tree(s, k, width));
    }
    let columns = columns(width, s.components.packages.iter().any(|p| !p.vulnerabilities.is_empty()));
    let listed = s.components.listed.clone();
    let body = if listed.is_empty() {
        common::empty(k, "components", "Nothing matches", "No component has all of these words.")
    } else {
        let (keys, built) = (listed.clone(), listed.clone());
        let (kit, shown) = (k.clone(), columns.clone());
        col().key("component-rows").w_full().growth(GrowthSpec::default()).virtual_rows(
            listed.len(),
            ROW,
            move |_: &State, i| Cow::Owned(format!("line-{}", keys[i])),
            move |s: &State, i| line(s, &kit, built[i], &shown),
        )
    };
    let count = format!("{} of {} components", listed.len(), s.components.packages.len());
    pane.child(header(s, k, &columns))
        .child(
            col()
                .key("components")
                .role("grid")
                .label("Components")
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default()).watched(&s.scrolls, "components")
                .child(body),
        )
        .child(text(count).key("component-count").font(k.ty.small).color(k.c.text_muted))
}

fn title(k: &Kit, words: &str) -> El {
    text(words.to_string()).font(k.ty.ui_medium).color(k.c.text_base).role("heading").pt(8.0)
}

fn muted(k: &Kit, words: impl Into<String>) -> El {
    text(words.into()).font(k.ty.ui).color(k.c.text_muted).wrap().w_full().selectable(true)
}

fn value(k: &Kit, words: impl Into<String>) -> El {
    text(words.into()).font(k.ty.mono).color(k.c.text_base).wrap().w_full().selectable(true)
}

/// A file of the project that can be opened.
fn place(k: &Kit, key: String, file: String, line: Option<u32>, what: &str) -> El {
    let at = line.map(|l| format!(":{l}")).unwrap_or_default();
    let shown = format!("{}{at}", visible(&file));
    let what = visible(what);
    let label = format!("Open {shown} {what}");
    let mut out = col()
        .key(key)
        .w_full()
        .px(4.0)
        .py(2.0)
        .radius(k.radius.sm)
        .role("button")
        .label(label)
        .focusable(true)
        .press_on_return()
        .hover_fill(k.c.hover)
        .on_press(move |s: &mut State, _: &mut Tx| s.open_code(&file, line))
        .child(text(common::tail(&shown, 44)).font(k.ty.ui).color(k.c.text_accent).truncate());
    if !what.is_empty() {
        out = out.child(text(what).font(k.ty.small).color(k.c.text_muted).truncate());
    }
    out
}

fn uses(s: &State, k: &Kit, package: &Package) -> Vec<El> {
    let mut out = vec![title(k, "Where it is used")];
    let declared = package.declared.iter().enumerate();
    if package.declared.is_empty() {
        out.push(muted(k, "The BOM names no file that declares it."));
    } else {
        out.push(muted(k, "Named by these files:"));
        out.extend(declared.map(|(i, file)| place(k, format!("declared-{i}"), file.clone(), None, "")));
    }
    if s.components.reading {
        out.push(muted(k, "Reading where the code uses it"));
    } else if !s.components.uses_listed() {
        out.push(muted(k, "The analysis listed no uses in the code, so nothing is known about them. The agent can look for them."));
    } else if s.components.used.is_empty() {
        out.push(muted(
            k,
            "No use in the code was tied to this package by its name. Reflection, configuration and names that differ \
             from the package can still use it.",
        ));
    } else {
        out.push(muted(k, format!("{} uses in the code:", s.components.used.len())));
        out.extend(s.components.used.iter().take(MOST_USES).enumerate().map(|(i, u)| {
            let member = if u.path.is_empty() { u.module.clone() } else { format!("{} {}", u.module, u.path) };
            let line = u32::try_from(u.line).ok().filter(|l| *l > 0);
            place(k, format!("use-{i}"), u.file.clone(), line, &member)
        }));
        if s.components.used.len() > MOST_USES {
            out.push(muted(k, format!("and {} more", s.components.used.len() - MOST_USES)));
        }
    }
    out
}

fn detail(s: &State, k: &Kit) -> El {
    let out = col().key("component-detail").w_full().h_full().min_h(0.0).scroll(ScrollSpec::default()).watched(&s.scrolls, "component-detail").role("region").label("Component");
    let Some(package) = s.components.chosen_package() else {
        return out.child(common::empty(k, "component", "Nothing is chosen", "Choose a component in the table."));
    };
    let mut body = vec![
        text(package.full_name()).font(k.ty.body_medium).color(k.c.text_base).wrap().w_full().selectable(true),
        muted(k, [package.version.as_str(), &package.kind, &package.scope].iter().filter(|w| !w.is_empty()).copied().collect::<Vec<_>>().join("  \u{b7}  ")),
    ];
    if !package.description.is_empty() {
        body.push(muted(k, package.description.clone()));
    }
    body.push(dependencies::why(s, k, title, muted));
    body.push(title(k, "Package URL"));
    if package.purl.is_empty() {
        body.push(muted(k, "It has no purl."));
    } else {
        body.push(value(k, package.purl.clone()));
        body.push(
            row().child(
                Button::new("Copy purl  c")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(|s: &mut State, tx: &mut Tx| s.copy_purl(tx))
                    .build(k)
                    .key("copy-purl"),
            ),
        );
    }
    body.push(title(k, "Licences"));
    body.push(match package.licenses.is_empty() {
        true => muted(k, "The BOM names no licence."),
        false => muted(k, package.licenses.join(", ")),
    });
    body.push(title(k, "Vulnerabilities"));
    if package.vulnerabilities.is_empty() {
        body.push(muted(k, "The BOM lists none for it. That does not show that it has none."));
    }
    for (i, v) in package.vulnerabilities.iter().enumerate() {
        let head = format!("{} {}", v.id, v.severity);
        let mut entry = col().key(format!("vulnerability-{i}")).w_full().child(value(k, head));
        for words in [&v.description, &v.recommendation] {
            if !words.is_empty() {
                entry = entry.child(muted(k, words.clone()));
            }
        }
        body.push(entry);
    }
    body.extend(uses(s, k, package));
    body.push(title(k, "Hashes"));
    if package.hashes.is_empty() {
        body.push(muted(k, "The BOM has none."));
    }
    for (algorithm, content) in &package.hashes {
        body.push(col().w_full().child(muted(k, algorithm.clone())).child(value(k, content.clone())));
    }
    out.child(col().w_full().padding(12.0).gap(4.0).children(body))
}

/// The section's page.
pub fn view(s: &State, k: &Kit, cx: &mut Cx<State>) -> El {
    if !s.components.loaded {
        return common::empty(
            k,
            "components",
            "No BOM was read",
            "The components come from a CycloneDX BOM, which chennai makes with cdxgen. See the background tasks in Overview.",
        );
    }
    if s.components.packages.is_empty() {
        return common::empty(k, "components", "The BOM has no components", "cdxgen found no packages in this project.");
    }
    let (window, height) = cx.window_size();
    let width = window - if s.sidebar.is_open() { 256.0 } else { 16.0 };
    if width >= BESIDE {
        row()
            .key("components-page")
            .w_full()
            .h_full()
            .min_h(0.0)
            .child(table(s, k, width - DETAIL - 16.0).h_full())
            .child(col().w(1.0).h_full().fill(k.c.border_weak))
            .child(col().w(DETAIL).h_full().min_h(0.0).child(detail(s, k)))
    } else {
        col()
            .key("components-page")
            .w_full()
            .h_full()
            .min_h(0.0)
            .child(table(s, k, width - 16.0))
            .child(col().w_full().h(1.0).fill(k.c.border_weak))
            .child(col().w_full().h((height * 0.4).round()).min_h(0.0).child(detail(s, k)))
    }
}

/// A key that nothing else took while this section is open. Returns whether it was used.
pub fn key(s: &mut State, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if ev.mods.cmd || ev.mods.ctrl || ev.mods.alt {
        return false;
    }
    if s.components.tree.shown && dependencies::key(s, ev, tx) {
        return true;
    }
    match &ev.key {
        Key::Up => s.move_component(-1, tx),
        Key::Down => s.move_component(1, tx),
        Key::Text(t) => match t.as_str() {
            "k" => s.move_component(-1, tx),
            "j" => s.move_component(1, tx),
            "c" => s.copy_purl(tx),
            "t" => s.show_as_tree(!s.components.tree.shown, tx),
            "s" => {
                let next = match s.components.column {
                    Column::Name => Column::Version,
                    Column::Version => Column::License,
                    Column::License => Column::Kind,
                    Column::Kind => Column::Vulnerabilities,
                    Column::Vulnerabilities => Column::Name,
                };
                s.sort_components(next, tx);
            }
            "d" => s.sort_components(s.components.column, tx),
            "/" => {
                s.components.query.focused = true;
                tx.focus("component-search", false);
            }
            _ => return false,
        },
        _ => return false,
    }
    true
}
