//! The comparison of the report of a run with that of another: what is new, what changed, what is
//! no longer reported or not seen, and what stayed, which is folded.

use super::common;
use super::findings::severity_badge;
use crate::state::State;
use crate::state::comparison::Comparison;
use crate::state::scrolls::Watched;
use crate::state::workflows::Item;
use chennai::agent::diff::{Diff, Entry, NO_LONGER_REPORTED, NOT_SEEN};
use chennai::agent::finding::Severity;
use chennai::agent::markdown::visible;
use chennai::findings::plain_title;
use rune::{El, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Dialog, Kit};

/// The most findings of a section that are drawn. All of them are in the export.
const DRAWN: usize = 200;
/// The width of the column of the severities.
const BADGE: f32 = 64.0;

const SEVERITIES: [Severity; 5] =
    [Severity::Critical, Severity::High, Severity::Medium, Severity::Low, Severity::Info];

fn small(label: impl Into<String>) -> Button {
    Button::new(label.into()).variant(ButtonVariant::Outline).control_size(ControlSize::Small)
}

/// The line of a finished scan that says how many findings are new, which opens the comparison.
pub fn since(s: &State, k: &Kit, item: &Item) -> Option<El> {
    let (new, old) = s.since_of(item)?;
    let kind = if old.words.starts_with("Audit") { "audit" } else { "scan" };
    let said = match new {
        0 => format!("Nothing new since the last {kind}"),
        n => format!("{n} new since the last {kind}"),
    };
    let (item, old) = (item.clone(), old.clone());
    let color = if *new == 0 { k.c.text_muted } else { k.c.text_accent };
    Some(
        row()
            .key("since")
            .px(6.0)
            .py(2.0)
            .radius(k.radius.sm)
            .role("button")
            .label(said.clone())
            .focusable(true)
            .press_on_return()
            .hover_fill(k.c.hover)
            .fill(color.alpha(0.12))
            .self_start()
            .on_press(move |s: &mut State, tx: &mut Tx| s.open_since(item.clone(), old.clone(), tx))
            .child(text(said).font(k.ty.small_medium).color(color)),
    )
}

fn head(s: &State, k: &Kit, comparison: &Comparison) -> El {
    let old = comparison.old.as_ref().map_or_else(|| "another run".into(), |o| o.words.clone());
    let what = format!("{} compared with {old}", comparison.new.words);
    let exportable = matches!(comparison.result, Some(Ok(_)));
    row()
        .key("comparison-head")
        .w_full()
        .gap(10.0)
        .items_center()
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .child(text("Compare").font(k.ty.body_medium).color(k.c.text_base).role("heading"))
                .child(text(what).key("comparison-what").font(k.ty.small).color(k.c.text_muted).w_full().truncate()),
        )
        .child(small("Compare with...  d").on_press(|s: &mut State, _: &mut Tx| s.choose_other()).build(k).key("compare-other"))
        .children(exportable.then(|| super::export::button(s, k)))
        .child(small("Close  Esc").on_press(|s: &mut State, _: &mut Tx| s.close_comparison()).build(k).key("compare-back"))
}

/// A switch for each severity that the comparison has, with how many findings have it.
fn chips(k: &Kit, comparison: &Comparison, diff: &Diff) -> El {
    let chips = SEVERITIES.iter().filter_map(|severity| {
        let count = diff.sections().iter().flat_map(|(_, e)| e.iter()).filter(|e| e.severity == *severity).count();
        let on = comparison.severities.contains(severity);
        if count == 0 && !on {
            return None;
        }
        let tone = common::tone(k, severity);
        let wanted = severity.clone();
        let chip = row()
            .key(format!("compare-chip-{severity:?}"))
            .h(24.0)
            .px(8.0)
            .gap(5.0)
            .items_center()
            .radius(12.0)
            .border(1.0, if on { tone } else { k.c.border_weak })
            .role("button")
            .a11y_selected(on)
            .label(format!("Only {severity:?} findings, {count}"))
            .focusable(true)
            .press_on_return()
            .on_press(move |s: &mut State, _: &mut Tx| s.toggle_compared_severity(wanted.clone()))
            .child(text(format!("{severity:?}")).font(k.ty.small_medium).color(tone))
            .child(text(count.to_string()).font(k.ty.small).color(k.c.text_muted));
        Some(if on { chip.fill(tone.alpha(0.16)) } else { chip })
    });
    row().key("compare-chips").w_full().gap(6.0).flex_wrap().children(chips)
}

fn entry(k: &Kit, key: String, e: &Entry) -> El {
    let title = visible(&plain_title(&e.title));
    let line = e.line.map(|n| format!(":{n}")).unwrap_or_default();
    let place = chennai::views::one_line(&format!("{}{line}", e.file));
    let changes: Vec<String> = e.changes.iter().map(|c| chennai::views::one_line(c).replace(" -> ", " \u{2192} ")).collect();
    let unasserted = (!e.asserted).then_some("not asserted");
    let label = format!("{:?} {title}, {place}{}", e.severity, changes.iter().map(|c| format!(", {c}")).collect::<String>());
    let (fingerprint, file, number) = (e.fingerprint.clone(), e.file.clone(), e.line);
    let mut lines = col().grow(1.0).min_w(0.0).gap(2.0).child(
        row()
            .w_full()
            .gap(8.0)
            .items_center()
            .child(text(title).font(k.ty.ui_medium).color(k.c.text_base).shrink().truncate())
            .children(unasserted.map(|w| text(w).font(k.ty.small).color(k.c.text_muted)))
            .child(col().grow(1.0))
            .child(text(common::tail(&place, 48)).font(k.ty.small).color(k.c.text_muted)),
    );
    for change in changes {
        lines = lines.child(text(change).font(k.ty.small).color(k.c.text_muted).w_full().wrap());
    }
    row()
        .key(key)
        .w_full()
        .px(8.0)
        .py(5.0)
        .gap(10.0)
        .items_start()
        .radius(k.radius.md)
        .role("row")
        .label(label)
        .focusable(true)
        .press_on_return()
        .hover_fill(k.c.hover)
        .on_press(move |s: &mut State, tx: &mut Tx| s.open_compared(&fingerprint, &file, number, tx))
        .child(row().w(BADGE).child(severity_badge(k, &e.severity)))
        .child(lines)
}

/// One section: its name and count, what the name means where that needs saying, and its rows.
fn section(k: &Kit, comparison: &Comparison, at: usize, name: &str, entries: &[Entry]) -> El {
    let listed: Vec<&Entry> = entries.iter().filter(|e| comparison.listed(e)).collect();
    let count = match listed.len() == entries.len() {
        true => entries.len().to_string(),
        false => format!("{} of {}", listed.len(), entries.len()),
    };
    let folds = name == "Unchanged";
    let open = !folds || comparison.unchanged_open;
    let mut head = row()
        .key(format!("compare-section-{at}"))
        .gap(8.0)
        .px(8.0)
        .pt(10.0)
        .pb(2.0)
        .items_center()
        .radius(k.radius.sm)
        .label(format!("{name}, {count}"))
        .child(text(name.to_string()).font(k.ty.body_medium).color(k.c.text_base))
        .child(text(count).font(k.ty.ui).color(k.c.text_muted));
    head = match folds {
        true => head
            .role("button")
            .a11y_selected(open)
            .focusable(true)
            .press_on_return()
            .hover_fill(k.c.hover)
            .on_press(|s: &mut State, _: &mut Tx| s.toggle_unchanged())
            .child(text(if open { "Hide  u" } else { "Show  u" }).font(k.ty.small_medium).color(k.c.text_accent)),
        false => head.role("heading"),
    };
    let mut out = col().w_full().gap(1.0).child(row().w_full().child(head));
    let said = match name {
        "No longer reported" => Some(NO_LONGER_REPORTED),
        "Not seen" => Some(NOT_SEEN),
        _ => None,
    };
    if let Some(said) = said.filter(|_| !entries.is_empty()) {
        out = out.child(text(said).font(k.ty.small).color(k.c.text_muted).px(8.0).pb(2.0).w_full().wrap());
    }
    if !open {
        return out;
    }
    let rows = listed.iter().take(DRAWN).enumerate().map(|(i, e)| entry(k, format!("compared-{at}-{i}"), e));
    out = out.children(rows);
    if listed.len() > DRAWN {
        let more = format!("{} more are in the export.", listed.len() - DRAWN);
        out = out.child(text(more).font(k.ty.small).color(k.c.text_muted).px(8.0));
    }
    out
}

fn notes(k: &Kit, diff: &Diff) -> Option<El> {
    let notes = diff.notes.iter().map(|n| text(visible(n)).font(k.ty.small).color(k.c.text_base).w_full().wrap());
    (!diff.notes.is_empty()).then(|| {
        col()
            .key("compare-notes")
            .w_full()
            .padding(10.0)
            .gap(2.0)
            .radius(k.radius.md)
            .fill(k.c.warning.fg.alpha(0.12))
            .role("status")
            .label(visible(&diff.notes.join(" ")))
            .children(notes)
    })
}

pub fn view(s: &State, k: &Kit, comparison: &Comparison) -> El {
    let page = col().key("comparison").w_full().h_full().min_h(0.0).padding(12.0).gap(10.0).child(head(s, k, comparison));
    let diff = match &comparison.result {
        Some(Ok(diff)) => diff,
        Some(Err(why)) => {
            let why = format!("These reports cannot be compared. {}", visible(why));
            return page.child(text(why).key("compare-error").font(k.ty.ui).color(k.c.danger.fg).w_full().wrap().role("alert"));
        }
        None => {
            let why = match comparison.old {
                Some(_) => "Reading the reports",
                None => "Choose what to compare with.",
            };
            return page.child(text(why).font(k.ty.ui).color(k.c.text_muted));
        }
    };
    let both_gone_empty = diff.no_longer_reported.is_empty() && diff.not_seen.is_empty();
    let sections = diff.sections().into_iter().enumerate().filter(|(_, (name, entries))| {
        // Of the two words for a finding that is gone, only the one that applies is shown.
        match *name {
            "No longer reported" => !entries.is_empty() || both_gone_empty,
            "Not seen" => !entries.is_empty(),
            _ => true,
        }
    });
    let body = col()
        .key("compare-list")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .watched(&s.scrolls, "compare-list")
        .children(sections.map(|(at, (name, entries))| section(k, comparison, at, name, entries)));
    page.children(notes(k, diff)).child(chips(k, comparison, diff)).child(body)
}

pub fn picking(s: &State) -> bool {
    s.workflows.compare.as_ref().is_some_and(|c| c.picker.is_some())
}

/// What the shown run can be compared with.
pub fn picker(s: &State, k: &Kit, layer: &mut Vec<El>) {
    let Some(picker) = s.workflows.compare.as_ref().and_then(|c| c.picker.as_ref()) else { return };
    let rows = picker.sides.iter().flatten().enumerate().map(|(i, side)| {
        let chosen = side.clone();
        row()
            .key(format!("compare-side-{i}"))
            .w_full()
            .px(10.0)
            .py(6.0)
            .radius(k.radius.md)
            .role("button")
            .label(side.words.clone())
            .focusable(true)
            .press_on_return()
            .hover_fill(k.c.hover)
            .on_press(move |s: &mut State, _: &mut Tx| s.compare_with(chosen.clone()))
            .child(text(side.words.clone()).font(k.ty.ui).color(k.c.text_base).w_full().truncate())
    });
    let said = match &picker.sides {
        None => Some("Looking for reports"),
        Some(sides) if sides.is_empty() => Some("No other run left a report."),
        Some(_) => None,
    };
    let list = col()
        .key("compare-sides")
        .w_full()
        .max_h((s.window.get().1 - 260.0).clamp(120.0, 360.0))
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .children(rows)
        .children(said.map(|w| text(w).font(k.ty.ui).color(k.c.text_muted).px(10.0)));
    Dialog::new("compare-picker", "Compare with")
        .open(true)
        .width(440.0)
        .fit()
        .body_padded(true)
        .on_close(|s: &mut State| {
            if let Some(c) = &mut s.workflows.compare {
                c.picker = None;
            }
        })
        .child(list)
        .child(
            row().w_full().pt(12.0).justify_end().child(
                small("Choose a report file...").on_press(|s: &mut State, tx: &mut Tx| s.choose_report_file(tx)).build(k).key("compare-file"),
            ),
        )
        .build(k, layer);
}
