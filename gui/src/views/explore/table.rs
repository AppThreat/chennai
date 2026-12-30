//! A result as a table that can be filtered, sorted and resized, with the chosen row in full and
//! the code that it names.

use super::{CODE, button, keys_of_table, open_in_files};
use crate::state::State;
use crate::state::explore::{Data, TableShown};
use crate::views::code::{self, Mark, MarkKind};
use chennai::agent::markdown::visible;
use rune::{Align, El, ScrollSpec, Tx, col, row, text};
use rune_kit::{Cell, ColumnResizeMode, Kit, Table, TableColumn, TextInput};
use std::borrow::Cow;

/// The width of one character of the monospaced font.
const CHARACTER: f32 = 7.9;

/// Words that the core made to say something, such as why a view has nothing.
fn prose(s: &State, k: &Kit, shown: &TableShown) -> El {
    let words = shown.table.rows.iter().filter_map(|r| r.first()).map(|c| c.v.as_str());
    let answer = shown.table.columns[0] == "Answer";
    let lines = words.take(2000).map(|line| {
        let line = if line.is_empty() { " " } else { line };
        let font = if answer { k.ty.mono } else { k.ty.ui };
        text(line.to_string()).font(font).color(k.c.text_base).w_full().max_w(760.0).wrap().selectable(true)
    });
    col()
        .key("prose")
        .role("document")
        .label(visible(&shown.table.title))
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .gap(2.0)
        .scroll(ScrollSpec::default())
        .child(
            row()
                .w_full()
                .gap(8.0)
                .items_center()
                .child(text(visible(&shown.table.title)).font(k.ty.body_medium).color(k.c.text_base).grow(1.0))
                // Only an answer is a result; other words say why there is none.
                .children(answer.then(|| crate::views::export::button(s, k))),
        )
        .children(lines)
}

fn bar(s: &State, k: &Kit, shown: &TableShown) -> El {
    let (all, listed) = (shown.table.rows.len(), shown.order.len());
    let count = match (shown.ordering, listed == all) {
        (true, _) => "Sorting...".to_string(),
        (false, true) => format!("{all} row{}", if all == 1 { "" } else { "s" }),
        (false, false) => format!("{listed} of {all} rows"),
    };
    let filter = TextInput::new(&shown.filter)
        .label("Filter the rows")
        .placeholder("Filter, or column:word")
        .leading_icon(k.glyph.search)
        .on_edit(|s: &mut State| {
            // The field is only drawn while a table is shown.
            match s.explore.results.get_mut(s.explore.at).map(|r| &mut r.data) {
                Some(Data::Table(t)) => &mut t.filter,
                _ => &mut s.explore.line,
            }
        })
        .on_change(|s: &mut State, tx| s.filter_table(tx))
        .build(k)
        .key("table-filter")
        .w_full();
    let title = visible(&shown.table.title);
    row()
        .w_full()
        .gap(8.0)
        .items_center()
        .child(text(title).key("table-title").font(k.ty.body_medium).color(k.c.text_base).shrink().truncate())
        .child(col().grow(1.0).min_w(120.0).max_w(320.0).child(filter))
        .child(text(count).key("row-count").font(k.ty.small).color(k.c.text_muted).grow(1.0))
        .child(button("Copy row  c", State::copy_row).disabled(shown.chosen.is_none()).build(k).key("copy-row"))
        .child(button("Copy all  C", State::copy_table).disabled(listed == 0).build(k).key("copy-all"))
        .child(crate::views::export::button(s, k))
}

fn grid(s: &State, k: &Kit, shown: &TableShown, number: u64) -> El {
    let mut table = Table::new_opt(
        |s: &State| s.explore.table().map(|t| &t.grid),
        |s: &mut State| s.explore.table_mut().map(|t| &mut t.grid),
        |s: &State| s.explore.table().map_or(0, |t| t.order.len()),
        |s: &State, i| Cow::Owned(s.explore.table().and_then(|t| t.order.get(i)).map_or_else(String::new, usize::to_string)),
    );
    let last = shown.table.columns.len().saturating_sub(1);
    for (at, name) in shown.table.columns.iter().enumerate() {
        let width = (shown.lengths[at] as f32 * CHARACTER + 24.0).clamp(64.0, 440.0);
        let mut column = TableColumn::new(format!("c{at}"), visible(name)).min(56.0).sortable();
        column = if at == last { column.flex(1.0).min(width) } else { column.width(width) };
        let numbers = shown.table.rows.iter().take(50).filter_map(|r| r.get(at)).all(|c| c.v.is_empty() || c.k == "num" || c.v.parse::<f64>().is_ok());
        if numbers {
            column = column.align(Align::End);
        }
        table = table.column(column);
    }
    let empty = shown.order.is_empty() && !shown.ordering;
    let body = table
        .cell(|s: &State, i, column| {
            let at: usize = column.strip_prefix('c').and_then(|n| n.parse().ok()).unwrap_or(0);
            let value = s.explore.table().and_then(|t| t.table.rows.get(*t.order.get(i)?)?.get(at));
            // A cell is one line, and only its start can be on screen.
            let start = value.map_or("", |c| c.v.char_indices().nth(400).map_or(&c.v, |(end, _)| &c.v[..end]));
            Cell::text(visible(&chennai::views::one_line(start))).mono()
        })
        .on_sort(|s: &mut State, column, direction, _| s.sort_table(column, direction))
        .on_select(|s: &mut State, id, tx: &mut Tx| {
            if let Ok(row) = id.parse() {
                s.choose_row(row, tx);
            }
        })
        .scroll_wide(true)
        .resize_mode(ColumnResizeMode::Single)
        .keyboard_resize(true)
        .build(s, k)
        // The table takes the height that is left and scrolls its rows within it.
        .grow(1.0)
        .min_h(0.0)
        .label(format!("Result {number}, {}", visible(&shown.table.title)));
    let mut out = col()
        .key("table-box")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .min_w(0.0)
        .radius(k.radius.md)
        .border(1.0, k.c.border_weak)
        .child(body);
    if empty {
        out = out.child(text("No row holds these words.").font(k.ty.ui).color(k.c.text_muted).padding(12.0));
    }
    out
}

/// `value` with a break in every word that is longer than `room`, after a dot or a slash where
/// there is one. Text wraps between words only, and names and paths are one long word.
fn folded(value: &str, room: usize) -> String {
    let mut out = String::with_capacity(value.len());
    let mut run = 0;
    // Where in `out` the run could be broken, and how long it was there.
    let mut at: Option<(usize, usize)> = None;
    for c in value.chars() {
        if c.is_whitespace() {
            (run, at) = (0, None);
            out.push(c);
            continue;
        }
        if run >= room {
            let (place, before) = at.filter(|(_, before)| *before > room / 3).unwrap_or((out.len(), run));
            out.insert(place, '\n');
            (run, at) = (run - before, None);
        }
        out.push(c);
        run += 1;
        if matches!(c, '.' | '/' | ':' | '(' | ',') {
            at = Some((out.len(), run));
        }
    }
    out
}

/// The chosen row in full: each value with a button that copies it, then the code.
fn details(s: &State, k: &Kit, shown: &TableShown, narrow: bool) -> Option<El> {
    let cells = shown.chosen_row()?;
    let mut values: Vec<(Option<usize>, String, String)> = shown
        .table
        .columns
        .iter()
        .zip(cells)
        .enumerate()
        .map(|(i, (name, cell))| (Some(i), visible(name), cell.v.clone()))
        .collect();
    if let Some(detail) = &shown.detail {
        let known: Vec<String> = values.iter().map(|v| v.1.to_lowercase()).collect();
        let more = detail.props.iter().filter(|p| !known.contains(&p.label.to_lowercase()));
        values.extend(more.map(|p| (None, visible(&p.label), p.value.clone())));
    }
    // The characters that fit across the panel.
    let room = if narrow { 34 } else { 44 };
    let fields = values.into_iter().enumerate().map(|(i, (column, name, value))| {
        let shown_value = if value.is_empty() { "-".to_string() } else { visible(&value) };
        let mut head = row()
            .w_full()
            .h(22.0)
            .gap(8.0)
            .items_center()
            .child(text(name.clone()).font(k.ty.small).color(k.c.text_muted).grow(1.0));
        if let Some(column) = column {
            let copy = button("Copy", move |s, tx| s.copy_cell(column, tx)).variant(rune_kit::ButtonVariant::Ghost);
            head = head.child(copy.build(k).key(format!("copy-field-{column}")).label(format!("Copy {name}")));
        }
        let value = text(folded(&shown_value, room)).font(k.ty.mono).color(k.c.text_base).w_full().wrap().selectable(true);
        col().key(format!("field-{i}")).w_full().pb(4.0).child(head).child(value)
    });
    let mut facts = col()
        .key("fields")
        .w_full()
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .children(fields);
    if shown.waiting {
        facts = facts.child(text("Asking the engine for more...").font(k.ty.small).color(k.c.text_muted));
    }
    if let Some(detail) = shown.detail.as_ref().filter(|d| !d.child_rows.is_empty()) {
        let head = format!("{} ({})", visible(&detail.child_title), detail.child_rows.len());
        facts = facts.child(text(head).font(k.ty.ui_medium).color(k.c.text_base).pt(8.0));
        facts = facts.children(detail.child_rows.iter().take(100).map(|r| {
            let line = r.iter().map(|c| visible(&c.v)).collect::<Vec<_>>().join("  ");
            text(line).font(k.ty.mono).color(k.c.text_base).w_full().truncate()
        }));
    }
    let code = code_of_row(s, k, shown);
    let mut panel = col().key("row-details").role("group").label("Chosen row").min_h(0.0).min_w(0.0).gap(8.0);
    panel = if narrow { panel.w_full().grow(1.0) } else { panel.w(380.0).h_full() };
    let facts = match (&code, narrow) {
        (None, _) => facts.grow(1.0),
        (Some(_), false) => facts.max_h(260.0),
        (Some(_), true) => facts.grow(1.0),
    };
    Some(match code {
        Some(code) if narrow => {
            let facts = col().w(300.0).h_full().min_h(0.0).child(facts);
            panel.child(row().w_full().grow(1.0).min_h(0.0).gap(10.0).child(facts).child(code))
        }
        Some(code) => panel.child(facts).child(code),
        None => panel.child(facts),
    })
}

/// The code that the row names, at its real lines: the file when it can be read, or else what the
/// engine sent with the details.
fn code_of_row(s: &State, k: &Kit, shown: &TableShown) -> Option<El> {
    let engine_code = shown.detail.as_ref().and_then(|d| d.code.as_ref());
    let head = |words: String, open: bool| {
        let mut out = row()
            .w_full()
            .gap(8.0)
            .items_center()
            .child(text(words).key("code-path").font(k.ty.small).color(k.c.text_muted).grow(1.0).min_w(0.0).truncate());
        if open {
            out = out.child(button("Open in Files  e", |s, _| open_in_files(s)).build(k).key("open-file"));
        }
        out
    };
    let column = |head: El, body: El| col().grow(1.0).min_h(0.0).min_w(0.0).h_full().w_full().gap(6.0).child(head).child(body);
    if let Some(spot) = &s.explore.spot {
        let place = visible(&match spot.line {
            Some(line) => format!("{}:{line}", spot.file),
            None => spot.file.clone(),
        });
        match s.explore.doc.as_ref().filter(|d| d.file == spot.file) {
            None => return Some(column(head(place, false), code::message(k, "code-reading", "Reading the file..."))),
            Some(doc) if doc.lines.is_ok() => {
                let marks = spot.line.map(|line| Mark { line, kind: MarkKind::Chosen, role: Default::default(), label: String::new() });
                let body = code::view(s, CODE, doc.clone(), marks.into_iter().collect());
                return Some(column(head(place, true), body));
            }
            Some(doc) if engine_code.is_none() => {
                let why = doc.lines.as_ref().err().cloned().unwrap_or_default();
                return Some(column(head(place, false), code::message(k, CODE, &why)));
            }
            Some(_) => {}
        }
    }
    let code = engine_code?;
    // The engine sends the code around a call from four lines above it.
    let first = shown
        .spot()
        .and_then(|s| s.line)
        .map_or(1, |line| if shown.kind.as_deref() == Some("calls") { line.saturating_sub(4).max(1) } else { line });
    let lines = code.lines().take(400).enumerate().map(|(i, line)| {
        let number = first as usize + i;
        row()
            .w_full()
            .gap(10.0)
            .child(text(number.to_string()).font(k.ty.mono).color(k.c.text_faint).w(44.0))
            .child(text(visible(&line.replace('\t', "    "))).font(k.ty.mono).color(k.c.text_base))
    });
    let body = col()
        .key(CODE)
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .children(lines);
    Some(column(head("From the engine".into(), false), body))
}

pub fn view(s: &State, k: &Kit, shown: &TableShown, number: u64, narrow: bool, height: f32) -> El {
    if shown.prose() {
        return prose(s, k, shown);
    }
    let hint = text(keys_of_table()).font(k.ty.small).color(k.c.text_faint).w_full().truncate();
    let main = col()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .w_full()
        .gap(8.0)
        .child(bar(s, k, shown))
        .child(grid(s, k, shown, number));
    let details = details(s, k, shown, narrow);
    let body = match details {
        None => main.grow(1.0),
        Some(details) if narrow => col()
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .gap(8.0)
            .child(main.max_h((height * 0.34).max(160.0)))
            .child(details),
        Some(details) => row().w_full().grow(1.0).min_h(0.0).gap(10.0).child(main.h_full()).child(details),
    };
    let (body, hint) = (body.key("table-body"), hint.key("table-hint"));
    col().key("table-view").w_full().grow(1.0).min_h(0.0).gap(6.0).child(body).child(hint)
}

#[cfg(test)]
mod tests {
    use super::folded;

    #[test]
    fn a_long_name_is_broken_after_its_dots_and_nothing_is_lost() {
        let name = "org.example.controller.CommandExecution.run";
        let shown = folded(name, 20);
        assert!(shown.lines().all(|l| l.chars().count() <= 20), "{shown}");
        assert_eq!(shown.replace('\n', ""), name);
        assert_eq!(shown.lines().next(), Some("org.example."));
        assert_eq!(folded("two short words", 20), "two short words");
    }
}
