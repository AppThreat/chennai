//! Data flows as a list, with the chain of steps of the chosen one beside the code that the steps
//! are marked in.

use super::{CODE, button, explainer, flow_set, open_in_files};
use crate::state::scrolls::Watched;
use crate::state::State;
use crate::state::explore::FlowsShown;
use crate::views::code::{self, Mark, MarkKind};
use crate::views::common::{self, tail};
use crate::views::marks;
use chennai::agent::markdown::visible;
use chennai::app::StepRow;
use chennai::marks::Role;
use chennai::model::{Flow, FlowStep};
use rune::{El, GrowthSpec, ScrollSpec, Tx, col, row, text};
use rune_kit::{Checkbox, Kit};
use std::borrow::Cow;

const ROW: f32 = 44.0;

fn file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// Where a flow begins or ends, in one line.
fn end(step: Option<&FlowStep>, otherwise: &str) -> String {
    match step {
        Some(s) if !s.file.is_empty() => visible(&format!("{}:{}", file_name(&s.file), s.line)),
        _ => otherwise.to_string(),
    }
}

/// The row `i` of the list, for the flow at `at` of the set.
fn flow_row(k: &Kit, i: usize, at: usize, shown: &FlowsShown, flow: &Flow, wide: usize) -> El {
    let chosen = i == shown.flow;
    let aside = shown.work.aside(at).map(|t| visible(&t.words()));
    let source = visible(&flow.source);
    let sink = visible(&flow.sink);
    let from = end(flow.steps.first(), &source);
    let to = end(flow.steps.last(), &sink);
    let mut notes = format!("{} steps", flow.steps.len());
    if flow.has_check() {
        notes.push_str(", has a check to read");
    }
    let places = tail(&visible(&format!("{from} to {to}")), wide);
    let second = match &aside {
        Some(words) => words.clone(),
        None => format!("{places}  \u{b7}  {notes}"),
    };
    if let Some(words) = &aside {
        notes.push_str(&format!(", {words}"));
    }
    let mut lines = col()
        .key(format!("flow-{i}"))
        .grow(1.0)
        .min_w(0.0)
        .h(ROW)
        .justify_center()
        .gap(2.0)
        .radius(k.radius.md)
        .role("option")
        .a11y_selected(chosen)
        .label(format!("Flow {}, from source {source} at {from} to sink {sink} at {to}, {notes}", i + 1))
        .on_press(move |s: &mut State, tx: &mut Tx| s.choose_flow(i, tx))
        .child(marks::ends(k, &source, &sink, chosen).w_full().truncate())
        .child(
            text(second)
                .font(k.ty.small)
                .color(k.c.text_muted)
                .w_full()
                .truncate(),
        );
    if aside.is_some() {
        lines = lines.opacity(0.6);
    }
    let mut out = row()
        .key(format!("flow-row-{i}"))
        .w_full()
        .h(ROW)
        .px(8.0)
        .gap(8.0)
        .items_center()
        .radius(k.radius.md)
        .hover_fill(k.c.hover)
        .child(
            Checkbox::new(shown.work.ticked.contains(&at))
                .label(format!("Tick flow {}", i + 1))
                .hide_label()
                .on_toggle(move |s: &mut State| s.tick_flow(at))
                .build(k)
                .key(format!("tick-flow-{i}")),
        )
        .child(lines);
    if chosen {
        out = out.fill(k.selection());
    }
    out
}

/// The list of flows, where each row has room for `wide` characters of its places.
fn list(s: &State, k: &Kit, shown: &FlowsShown, wide: usize) -> El {
    let kit = k.clone();
    let rows = col().key("flow-rows").w_full().growth(GrowthSpec::default()).virtual_rows(
        shown.listed.len(),
        ROW,
        |_: &State, i| Cow::Owned(format!("flow-row-{i}")),
        move |s: &State, i| {
            let row = s.explore.flows().and_then(|shown| {
                let at = *shown.listed.get(i)?;
                Some(flow_row(&kit, i, at, shown, shown.set.flows.get(at)?, wide))
            });
            row.unwrap_or_else(col)
        },
    );
    col()
        .key("explore-flows")
        .role("listbox")
        .label("Data flows")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default()).watched(&s.scrolls, "explore-flows")
        .child(rows)
}

fn step_row(k: &Kit, i: usize, step: &FlowStep, chosen: bool, inset: bool, more: Option<(usize, bool, usize)>) -> El {
    let place = format!("{}:{}", file_name(&step.file), step.line);
    let code_line = visible(step.code.lines().next().unwrap_or_default().trim());
    let kind = match step.kind.as_str() {
        "" => "step".to_string(),
        // As older data names it.
        "sanitizer" => "check".to_string(),
        kind => visible(kind),
    };
    let role = Role::of(&step.kind);
    let tone = if role == Role::Other { k.c.text_muted } else { marks::color(k, role) };
    let mut top = row()
        .w_full()
        .gap(8.0)
        .items_center()
        .child(text((i + 1).to_string()).font(k.ty.small_medium).color(k.c.text_faint).w(22.0))
        .child(marks::mark(k, role))
        .child(text(kind.clone()).font(k.ty.small_medium).color(tone))
        .child(text(tail(&visible(&place), 26)).font(k.ty.small).color(k.c.text_muted).shrink().truncate());
    if let Some((count, open, first)) = more {
        let label = if open { "Fewer".to_string() } else { format!("+{} on this line", count - 1) };
        top = top.child(
            button(label, move |s, tx| s.toggle_group(first, tx))
                .variant(rune_kit::ButtonVariant::Ghost)
                .build(k)
                .key(format!("group-{first}")),
        );
    }
    let mut out = col()
        .key(format!("step-{i}"))
        .w_full()
        .px(8.0)
        .py(4.0)
        .pl(if inset { 20.0 } else { 8.0 })
        .gap(2.0)
        .radius(k.radius.md)
        .role("option")
        .a11y_selected(chosen)
        .label(format!("Step {}, {kind}, {}, {code_line}", i + 1, visible(&place)))
        .on_press(move |s: &mut State, tx: &mut Tx| s.choose_step(i, tx))
        .hover_fill(k.c.hover)
        .child(top)
        .child(text(code_line).font(k.ty.mono).color(k.c.text_base).pl(30.0).w_full().truncate());
    if !step.method.is_empty() {
        out = out.help(visible(&step.method));
    }
    if chosen {
        out = out.fill(k.selection());
    }
    out
}

fn steps(s: &State, k: &Kit, shown: &FlowsShown) -> El {
    let steps = shown.chosen().map(|f| f.steps.as_slice()).unwrap_or_default();
    let rows = shown.rows().into_iter().filter_map(|r| match r {
        StepRow::Step(i, inset) => steps.get(i).map(|s| step_row(k, i, s, i == shown.step && inset == in_group(shown, i), inset, None)),
        StepRow::Group { first, count, chosen, open } => steps.get(chosen).map(|s| {
            step_row(k, chosen, s, chosen == shown.step && !open, false, Some((count, open, first)))
                .key(format!("group-row-{first}"))
        }),
    });
    col()
        .key("explore-steps")
        .role("listbox")
        .label("Steps from the source to the sink")
        .w_full()
        .min_h(0.0)
        .gap(2.0)
        .scroll(ScrollSpec::default()).watched(&s.scrolls, "explore-steps")
        .children(rows)
}

/// Whether step `i` is listed under the row of its line.
fn in_group(shown: &FlowsShown, i: usize) -> bool {
    shown.chosen().is_some_and(|f| {
        f.steps.get(i).is_some_and(|s| shown.open.contains(&(s.file.clone(), s.line)))
    })
}

fn code_of_step(s: &State, k: &Kit, shown: &FlowsShown) -> El {
    let Some(spot) = &s.explore.spot else {
        return code::message(k, CODE, "This step names no file.");
    };
    let marks: Vec<Mark> = shown
        .chosen()
        .iter()
        .flat_map(|f| f.steps.iter().enumerate())
        .filter(|(_, step)| Some(step.file.as_str()) == shown.chosen_step().map(|s| s.file.as_str()))
        .filter_map(|(i, step)| {
            let line = u32::try_from(step.line).ok()?;
            let kind = if i == shown.step { MarkKind::Chosen } else { MarkKind::Other };
            Some(Mark { line, kind, role: Role::of(&step.kind), label: (i + 1).to_string() })
        })
        .collect();
    let place = visible(&format!("{}:{}", spot.file, spot.line.unwrap_or_default()));
    let body = match s.explore.doc.as_ref().filter(|d| d.file == spot.file) {
        Some(doc) => code::view(s, CODE, doc.clone(), marks),
        None => code::message(k, "code-reading", "Reading the file..."),
    };
    let head = row()
        .w_full()
        .gap(8.0)
        .items_center()
        .child(text(tail(&place, 60)).key("code-path").font(k.ty.small).color(k.c.text_muted).grow(1.0).min_w(0.0).truncate())
        .child(button("Open in Files  e", |s, _| open_in_files(s)).build(k).key("open-file"));
    col().grow(1.0).min_w(0.0).min_h(0.0).h_full().w_full().gap(6.0).child(head).child(body)
}

fn bar(s: &State, k: &Kit, shown: &FlowsShown) -> El {
    let all = shown.set.flows.len();
    let listed = shown.listed.len();
    let more = if shown.set.capped { "+" } else { "" };
    let count = match listed == all {
        true => format!("{all}{more} flow{}", if all == 1 { "" } else { "s" }),
        false => format!("{listed} of {all}{more} flows"),
    };
    let toggle = |id: &str, label: &str, on: bool, act: fn(&mut State, &mut Tx)| {
        let mut b = button(label, act);
        if on {
            b = b.variant(rune_kit::ButtonVariant::Contrast);
        }
        b.build(k).key(id.to_string())
    };
    let title = if shown.set.title.is_empty() { "Data flows" } else { &shown.set.title };
    // In a narrow window the buttons go on in a second line.
    let out = if s.window.get().0 < super::NARROW { row().flex_wrap() } else { row() };
    out.w_full()
        .gap(8.0)
        .items_center()
        .child(super::switch(s, k))
        .child(text(visible(title)).font(k.ty.body_medium).color(k.c.text_base).shrink().truncate())
        .child(text(count).key("flow-count").font(k.ty.small).color(k.c.text_muted).grow(1.0))
        .child(toggle("subflows", "Parts of longer flows  s", shown.show_subflows, State::toggle_subflows))
        .child(toggle("mitigated", "Hide checked  m", shown.hide_mitigated, State::toggle_mitigated))
        .child(explainer::switch(s, k))
        .child(button("Copy steps  c", State::copy_steps).disabled(listed == 0).build(k).key("copy-steps"))
        .child(crate::views::export::button(s, k))
}

pub fn view(s: &State, k: &Kit, shown: &FlowsShown, narrow: bool, height: f32) -> El {
    let hint = text("Up and Down choose a flow, Left and Right a step.").font(k.ty.small).color(k.c.text_faint);
    let out = col().key("flows-view").w_full().grow(1.0).min_h(0.0).gap(8.0).child(bar(s, k, shown).key("flows-bar")).child(flow_set::bar(s, k, shown));
    if shown.listed.is_empty() {
        return out.child(common::empty(k, "flows", "No flow is listed", "Every flow is hidden: by the switches above, or because it is set aside."));
    }
    // Beside the code where there is room, else in its place.
    let window = s.window.get().0;
    let code = match (s.explains(), window >= explainer::ROOMY) {
        (true, true) => {
            let panel = col().w(explainer::width(window)).h_full().min_h(0.0).child(explainer::view(s, k));
            row().grow(1.0).min_w(0.0).h_full().min_h(0.0).gap(12.0).child(code_of_step(s, k, shown)).child(panel)
        }
        (true, false) => explainer::view(s, k),
        (false, _) => code_of_step(s, k, shown),
    };
    let body = if narrow {
        let top = col().w_full().h((height * 0.2).max(92.0)).min_h(0.0).child(list(s, k, shown, 70));
        let chain = col().w(248.0).h_full().min_h(0.0).child(steps(s, k, shown).h_full());
        col().w_full().grow(1.0).min_h(0.0).gap(8.0).child(top).child(row().w_full().grow(1.0).min_h(0.0).gap(10.0).child(chain).child(code))
    } else {
        let left = col().w(330.0).h_full().min_h(0.0).gap(8.0).child(
            col().w_full().h((height * 0.42).max(160.0)).min_h(0.0).child(list(s, k, shown, 34)),
        );
        let left = left.child(steps(s, k, shown).grow(1.0));
        row().w_full().grow(1.0).min_h(0.0).gap(10.0).child(left).child(code)
    };
    out.child(body.key("flows-body")).child(hint.key("flows-hint"))
}
