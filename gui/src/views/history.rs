//! The findings over time, on the Overview page: one column for each kept run, made of a part for
//! each severity. Each kind and scope of run has a chart of its own. A column opens the comparison
//! of its run with the one before.

use super::common;
use crate::state::State;
use chennai::agent::finding::Severity;
use chennai::findings::per_file::SEVERITIES;
use chennai::trend::{Point, Series};
use rune::{El, Tx, col, row, text};
use rune_kit::Kit;

/// The room of one column with the space beside it.
const STEP: f32 = 66.0;
const COLUMN: f32 = 58.0;
/// The height of the tallest column.
const TALL: f32 = 88.0;
/// The lowest part of a column, and the lowest that has its letter in it.
const LEAST: f32 = 3.0;
const LETTER: f32 = 13.0;
/// The most series that are drawn.
const MOST: usize = 3;

/// What a run has, in words.
fn said(point: &Point) -> String {
    let parts: Vec<String> = SEVERITIES
        .iter()
        .zip(point.counts)
        .filter(|(_, n)| *n > 0)
        .map(|(severity, n)| format!("{n} {}", format!("{severity:?}").to_lowercase()))
        .collect();
    let counts = match parts.is_empty() {
        true => "no open findings".to_string(),
        false => parts.join(", "),
    };
    let not = if point.complete { "" } else { ", not complete" };
    format!("{}: {counts}{not}", point.when)
}

/// The counts of a run in letters, two severities to a line, such as `2 C  5 H`.
fn letters(point: &Point) -> Vec<String> {
    let parts: Vec<String> = SEVERITIES
        .iter()
        .zip(point.counts)
        .filter(|(_, n)| *n > 0)
        .map(|(severity, n)| format!("{n}{}", letter(severity)))
        .collect();
    parts.chunks(2).map(|pair| pair.join(" ")).collect()
}

fn letter(severity: &Severity) -> char {
    format!("{severity:?}").chars().next().unwrap_or(' ')
}

/// The column of one run. With a run before it, it is pressed to compare the two.
fn column(k: &Kit, series: &Series, at: usize, most: usize) -> El {
    let point = &series.points[at];
    let mut stack = col().w(36.0).gap(1.0).justify_end();
    for (severity, n) in SEVERITIES.iter().zip(point.counts).filter(|(_, n)| *n > 0) {
        let tone = common::tone(k, severity);
        let height = (TALL * n as f32 / most as f32).max(LEAST);
        let mut part = col().w_full().h(height).radius(2.0).fill(tone.alpha(0.38)).border(1.0, tone).items_center().justify_center();
        // The letter tells the severities apart without their colors.
        if height >= LETTER {
            part = part.child(text(letter(severity).to_string()).font(k.ty.small_medium).color(k.c.text_base));
        }
        stack = stack.child(part);
    }
    // A run with nothing open has a line, so that it is not taken for a gap.
    if point.total() == 0 {
        stack = stack.child(col().w_full().h(2.0).fill(k.c.border_base));
    }
    let (day, time) = point.when.rsplit_once(' ').unwrap_or((point.when.as_str(), ""));
    let total = match point.complete {
        true => point.total().to_string(),
        false => format!("{}*", point.total()),
    };
    let mut out = col()
        .key(format!("run-{}-{at}", series.title()))
        .w(COLUMN)
        .items_center()
        .gap(2.0)
        .py(4.0)
        .radius(k.radius.sm)
        .label(said(point))
        .help(said(point))
        .child(text(total).font(k.ty.small_medium).color(k.c.text_base))
        .child(col().h(TALL + 8.0).justify_end().child(stack))
        .child(text(day.to_string()).font(k.ty.small).color(k.c.text_muted).truncate())
        .child(text(time.to_string()).font(k.ty.small).color(k.c.text_faint))
        // A low part has no room for its letter, so the counts are written out too.
        .children(letters(point).into_iter().map(|line| text(line).font(k.ty.small).color(k.c.text_base)));
    if at > 0 {
        let (kind, folder, before) = (series.kind, point.folder.clone(), series.points[at - 1].folder.clone());
        out = out
            .role("button")
            .hover_fill(k.c.hover)
            .focusable(true)
            .press_on_return()
            .on_press(move |s: &mut State, tx: &mut Tx| s.compare_kept(kind, folder.clone(), before.clone(), tx));
    }
    out
}

/// One series: its name and its columns, or a sentence when there is only one run.
fn chart(k: &Kit, series: &Series, width: f32) -> El {
    let title = series.title();
    let mut out = col().key(format!("series-{title}")).w_full().gap(2.0).child(
        text(chennai::agent::markdown::visible(&title)).font(k.ty.ui_medium).color(k.c.text_base).truncate(),
    );
    if let [only] = series.points.as_slice() {
        let words = format!("One run so far, {}. A second one shows how the count moves.", said(only));
        return out.child(text(words).font(k.ty.ui).color(k.c.text_muted).wrap().w_full());
    }
    // The newest ones that fit.
    let fit = ((width / STEP) as usize).max(2);
    let from = series.points.len().saturating_sub(fit);
    let most = series.points[from..].iter().map(Point::total).max().unwrap_or(0).max(1);
    let columns = (from..series.points.len()).map(|at| column(k, series, at, most));
    out = out.child(row().w_full().gap(STEP - COLUMN).items_end().children(columns));
    out
}

/// The card of the findings over time, in `width`.
pub fn card(s: &State, k: &Kit, width: f32) -> El {
    let trend = s.app().map(|a| a.trend.clone()).unwrap_or_default();
    let mut out = col()
        .key("over-time")
        .w_full()
        .gap(8.0)
        .padding(12.0)
        .radius(k.radius.md)
        .border(1.0, k.c.border_weak)
        .role("group")
        .label("Findings over time")
        .child(text("Findings over time").font(k.ty.body_medium).color(k.c.text_base).role("heading"));
    if trend.series.is_empty() {
        let words = "No finished scan or audit is kept for this project. Those that are run in Workflows are shown here.";
        return out.child(text(words).font(k.ty.ui).color(k.c.text_muted).wrap().w_full());
    }
    let room = width - 26.0;
    let drawn = &trend.series[..trend.series.len().min(MOST)];
    out = out.children(drawn.iter().map(|series| chart(k, series, room)));
    // Without a chart there is nothing to explain.
    if drawn.iter().all(|s| s.points.len() < 2) {
        return out;
    }
    let names: Vec<String> = SEVERITIES.iter().map(|s| format!("{} {}", letter(s), format!("{s:?}").to_lowercase())).collect();
    let mut notes = format!("From the top: {}.", names.join(", "));
    if drawn.iter().any(|s| s.points.iter().any(|p| !p.complete)) {
        notes.push_str(" * A run that did not look at everything.");
    }
    notes.push_str(" Choose a run to compare it with the one before.");
    out.child(text(notes).font(k.ty.small).color(k.c.text_muted).wrap().w_full())
}
