//! The Findings section: the list on the left, the chosen finding on the right.

use super::{common, detail};
use crate::state::scrolls::Watched;
use crate::state::State;
use crate::state::findings::{GROUPINGS, Row, SEVERITIES};
use chennai::agent::finding::{Finding, Severity};
use chennai::agent::markdown::visible;
use chennai::agent::triage::Triage;
use chennai::findings::{Choice, Grouping, Progress, found_by_audit, plain_title, set_aside};
use rune::{Cx, El, GrowthSpec, Key, KeyEvent, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, Checkbox, ControlSize, Kit, TextInput};
use std::borrow::Cow;

const ROW: f32 = 52.0;
/// The window below which the list gets narrower.
const NARROW: f32 = 1320.0;
const SMALL: f32 = 1000.0;
const HEADING: f32 = 30.0;
/// The width of the finding below which its path goes above its code.
const SIDE_BY_SIDE: f32 = 760.0;
/// What frames the page beside the sidebar.
pub const FRAME: f32 = 9.0;

/// A severity as a word on its colour, so that the colour is never the only sign.
pub fn severity_badge(k: &Kit, severity: &Severity) -> El {
    let tone = common::tone(k, severity);
    text(format!("{severity:?}"))
        .font(k.ty.small_medium)
        .color(tone)
        .px(6.0)
        .radius(k.radius.sm)
        .fill(tone.alpha(0.14))
}

fn short_place(finding: &Finding) -> String {
    let mut parts: Vec<&str> = finding.sink.file.rsplit(['/', '\\']).take(2).collect();
    parts.reverse();
    let line = finding.sink.line.map(|l| format!(":{l}")).unwrap_or_default();
    visible(&format!("{}{line}", parts.join("/")))
}

fn entry(s: &State, k: &Kit, row_: &Row) -> El {
    match row_ {
        Row::Heading { key, title, count } => row()
            .w_full()
            // The first heading has nothing to stand apart from.
            .h(if key.starts_with("g-0-") { HEADING - 8.0 } else { HEADING })
            .px(10.0)
            .pb(4.0)
            .gap(6.0)
            .items_end()
            .role("heading")
            .label(format!("{}, {count}", visible(title)))
            .child(text(common::tail(&visible(title), 40)).font(k.ty.small_medium).color(k.c.text_muted).shrink().truncate())
            .child(text(count.to_string()).font(k.ty.small).color(k.c.text_faint)),
        Row::Note { text: note, .. } => col()
            .w_full()
            .h(ROW)
            .px(10.0)
            .justify_center()
            .label(visible(note))
            .help(visible(note))
            .child(text(visible(note)).font(k.ty.small).color(k.c.text_muted).wrap().max_lines(3)),
        Row::Finding { at, id } => finding_row(s, k, *at, id),
    }
}

/// What the list does not cover: the parts that are still looked at, and those that could not be
/// analyzed.
pub fn unfinished(s: &State) -> Option<String> {
    let findings = &s.app()?.findings;
    let looking = findings.looking.as_ref().map(|part| format!("Still looking at {part}."));
    let missed = (!findings.missed.is_empty()).then(|| format!("Not analyzed: {}.", findings.missed.join(", ")));
    let said: Vec<String> = looking.into_iter().chain(missed).collect();
    (!said.is_empty()).then(|| visible(&said.join(" ")))
}

fn finding_row(s: &State, k: &Kit, at: usize, id: &str) -> El {
    let Some(finding) = s.app().and_then(|a| a.findings.all.get(at)) else { return col().h(ROW) };
    let chosen = s.app().and_then(|a| a.selected_finding()).is_some_and(|f| f.id == finding.id);
    let ticked = s.findings.ticked.contains(id);
    let title = visible(&plain_title(&finding.title));
    let by_severity = s.app().is_some_and(|a| a.findings.grouping == Grouping::Severity);
    let mut what = short_place(finding);
    if let Some(cwe) = &finding.cwe {
        what = format!("{what}  \u{b7}  {}", visible(cwe));
    }
    let audit = || found_by_audit(finding).then(|| "audit".to_string());
    let state = finding.triage.as_ref().map(Triage::words).map(|w| visible(&w)).or_else(audit);
    let label = format!(
        "{:?} {title} {what}{}",
        finding.severity,
        state.as_ref().map(|w| format!(", {w}")).unwrap_or_default()
    );
    let (tick, choose) = (id.to_string(), id.to_string());
    let dim = if set_aside(finding) { k.c.text_muted } else { k.c.text_base };
    let mut lines = col()
        .grow(1.0)
        .min_w(0.0)
        .gap(3.0)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .items_center()
                .children((!by_severity).then(|| severity_badge(k, &finding.severity)))
                .child(text(title).font(k.ty.ui_medium).color(dim).shrink().truncate()),
        );
    let mut under = row().w_full().gap(8.0).child(text(what).font(k.ty.small).color(k.c.text_muted).shrink().truncate());
    if let Some(state) = state {
        under = under.child(text(state).font(k.ty.small_medium).color(k.c.text_muted).truncate());
    }
    lines = lines.child(under);
    let mut out = row()
        .w_full()
        .h(ROW - 2.0)
        .pl(8.0)
        .pr(10.0)
        .gap(8.0)
        .items_center()
        .radius(k.radius.md)
        .role("row")
        .a11y_selected(chosen)
        .label(label)
        .focusable(true)
        .on_press(move |s: &mut State, tx: &mut Tx| s.select_finding(&choose, tx))
        .child(
            Checkbox::new(ticked)
                .label(format!("Tick {}", visible(&finding.title)))
                .hide_label()
                .on_toggle(move |s: &mut State| s.tick_finding(&tick))
                .build(k)
                .key(format!("tick-{id}")),
        )
        .child(lines);
    if chosen {
        out = out.fill(k.selection());
    }
    col().w_full().h(ROW).justify_center().child(out.key(format!("row-{id}")))
}

/// A switch for one severity, with how many open findings have it.
fn chip(s: &State, k: &Kit, severity: &Severity, count: usize) -> El {
    let on = s.app().is_some_and(|a| a.findings.severities.contains(severity));
    let tone = common::tone(k, severity);
    let wanted = severity.clone();
    let mut out = row()
        .key(format!("chip-{severity:?}"))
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
        .on_press(move |s: &mut State, tx: &mut Tx| s.toggle_severity(wanted.clone(), tx))
        .child(text(format!("{severity:?}")).font(k.ty.small_medium).color(tone))
        .child(text(count.to_string()).font(k.ty.small).color(k.c.text_muted));
    if on {
        out = out.fill(tone.alpha(0.16));
    }
    out
}

/// How many findings are ticked, and how many of those the filter keeps out of sight.
fn ticked_words(s: &State) -> String {
    let count = s.findings.ticked.len();
    let ticked: Vec<String> = s.findings.ticked.iter().cloned().collect();
    match s.app().map_or(0, |a| s.findings.hidden(a, &ticked)) {
        0 => format!("{count} ticked"),
        hidden => format!("{count} ticked, {hidden} hidden by the filter"),
    }
}

/// What can be done with the ticked findings.
fn ticked_bar(s: &State, k: &Kit) -> El {
    let small = |label: &str| Button::new(label).variant(ButtonVariant::Outline).control_size(ControlSize::Small);
    row()
        .key("ticked")
        .w_full()
        .gap(6.0)
        .items_center()
        .flex_wrap()
        .child(text(ticked_words(s)).key("ticked-count").font(k.ty.small_medium).color(k.c.text_base))
        .child(small("Accept  a").on_press(|s: &mut State, tx: &mut Tx| s.decide(Choice::Accept, tx)).build(k).key("ticked-accept"))
        .child(small("Dismiss  x").on_press(|s: &mut State, tx: &mut Tx| s.ask_reason(tx)).build(k).key("ticked-dismiss"))
        .child(small("Postpone  z").on_press(|s: &mut State, tx: &mut Tx| s.decide(Choice::Postpone, tx)).build(k).key("ticked-postpone"))
        .children((s.findings.ticked.len() > 1).then(|| {
            small("Compare  v").on_press(|s: &mut State, _: &mut Tx| s.compare = true).build(k).key("ticked-compare")
        }))
        .child(small("Patch  p").on_press(|s: &mut State, tx: &mut Tx| s.patch_findings(tx)).build(k).key("ticked-patch"))
        .child(small("Clear  Esc").on_press(|s: &mut State, _: &mut Tx| s.findings.ticked.clear()).build(k).key("ticked-clear"))
}

/// What the list says in the place of rows.
fn nothing(s: &State, k: &Kit) -> El {
    let Some(app) = s.app() else { return col() };
    if let (true, Some(said)) = (app.findings.all.is_empty(), unfinished(s)) {
        return common::empty(k, "findings", "No findings yet", &said);
    }
    let findings = &app.findings;
    let (title, what) = match &findings.progress {
        Progress::Waiting => ("Waiting for the analysis", "The rules start when the analysis of the code is there.".to_string()),
        Progress::Running => ("Applying the rules", "The other sections can be used meanwhile.".to_string()),
        Progress::Failed(why) => ("The rules were not applied", format!("{}. So nothing is known about findings.", visible(why))),
        Progress::Done if !findings.all.is_empty() => ("Nothing matches", "No finding has all of these words and severities.".to_string()),
        Progress::Done if !findings.complete => ("No findings, but the scan is not complete", "That does not show that the code is safe.".to_string()),
        Progress::Done => ("No findings", "The rules reported nothing. That does not show that the code is safe.".to_string()),
    };
    let out = common::empty(k, "findings", title, &what);
    match findings.progress {
        Progress::Failed(_) => out.child(common::analyze_again(k, "analyze-again")),
        _ => out,
    }
}

fn list(s: &State, k: &Kit, width: f32) -> El {
    let filter = TextInput::new(&s.findings.filter)
        .label("Filter findings")
        .placeholder("Filter by words  ( / )")
        .leading_icon(k.glyph.search)
        .clear_button()
        .on_edit(|s: &mut State| &mut s.findings.filter)
        .on_change(|s: &mut State, tx| s.filter_findings(tx))
        .build(k)
        .key("filter")
        .w_full();
    let grouping = s.app().map(|a| a.findings.grouping).unwrap_or_default();
    let chosen = GROUPINGS.iter().position(|g| *g == grouping).unwrap_or(0);
    let grouping = common::tabs(k, "grouping", "Group by", &["Severity", "File", "CWE", "Call"], chosen, |s, i, tx| {
        s.group_findings(GROUPINGS[i], tx)
    });
    let chips = SEVERITIES
        .iter()
        .zip(s.findings.counts)
        .filter(|(severity, count)| {
            *count > 0 || s.app().is_some_and(|a| a.findings.severities.contains(severity))
        })
        .map(|(severity, count)| chip(s, k, severity, count));
    let rows = s.findings.rows.clone();
    let (keys, built) = (rows.clone(), rows.clone());
    let kit = k.clone();
    let body = if rows.is_empty() {
        nothing(s, k)
    } else {
        col().key("finding-rows").w_full().growth(GrowthSpec::default()).virtual_rows(
            rows.len(),
            ROW,
            move |_: &State, i| match &keys[i] {
                Row::Heading { key, .. } | Row::Note { key, .. } => Cow::Owned(key.clone()),
                Row::Finding { id, .. } => Cow::Owned(id.clone()),
            },
            move |s: &State, i| entry(s, &kit, &built[i]),
        )
    };
    let shown = s.app().map_or(0, |a| a.findings.visible.len());
    let all = s.app().map_or(0, |a| a.findings.all.len());
    let mut out = col()
        .key("list-pane")
        .w(width)
        .h_full()
        .min_h(0.0)
        .padding(8.0)
        .gap(8.0)
        .children(common::older_analysis(s, k))
        .child(filter)
        .child(row().w_full().gap(6.0).flex_wrap().children(chips))
        .child({
            // The smallest list has room for the four groupings only.
            let word = (width > 248.0).then(|| text("Group").font(k.ty.small).color(k.c.text_muted));
            row().w_full().gap(8.0).items_center().children(word).child(grouping)
        })
        .child(
            col()
                .key("findings")
                .role("grid")
                .label("Findings")
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default()).watched(&s.scrolls, "findings")
                .child(body),
        );
    if !s.findings.ticked.is_empty() {
        out = out.child(ticked_bar(s, k));
    }
    let count = text(format!("{shown} of {all} findings")).key("count").font(k.ty.small).color(k.c.text_muted);
    let export = (all > 0).then(|| super::export::button(s, k));
    let undecided = s.app().is_some_and(|a| a.findings.all.iter().any(|f| f.triage.is_none()));
    let triage = undecided.then(|| {
        Button::new("Triage  T")
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .help("Go through the undecided findings one at a time")
            .on_press(|s: &mut State, tx: &mut Tx| s.start_triage(tx))
            .build(k)
            .key("start-triage")
    });
    out.child(row().w_full().gap(8.0).items_center().child(count.grow(1.0).min_w(0.0)).children(triage).children(export))
        .children(unfinished(s).map(|said| {
            text(said).key("unfinished").font(k.ty.small).color(k.c.text_muted).w_full().wrap().max_lines(3)
        }))
}

pub fn view(s: &State, k: &Kit, cx: &mut Cx<State>) -> El {
    let (window, height) = cx.window_size();
    let width = if window < SMALL { 248.0 } else if window < NARROW { 320.0 } else { 380.0 };
    let sidebar = if s.sidebar.is_open() { s.sidebar.width() } else { 0.0 };
    let detail_width = window - width - sidebar - FRAME;
    if let Some(round) = s.app().and_then(|a| a.round.as_deref()) {
        return super::arrives(s, super::triage::view(s, k, round, window - sidebar - FRAME, height));
    }
    let page = row()
        .key("findings-page")
        .w_full()
        .h_full()
        .min_h(0.0)
        .child(list(s, k, width))
        .child(col().w(1.0).h_full().fill(k.c.border_weak))
        .child(detail::view(s, k, detail::Room { width: detail_width, height, stacked: detail_width < SIDE_BY_SIDE }));
    super::arrives(s, page)
}

/// The keys of the findings, which are those of the terminal.
pub fn key(s: &mut State, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if s.in_triage() {
        return super::triage::key(s, ev, tx);
    }
    if ev.mods.cmd || ev.mods.ctrl || ev.mods.alt {
        return false;
    }
    match &ev.key {
        Key::Up => s.move_finding(-1, tx),
        Key::Down => s.move_finding(1, tx),
        Key::Left => s.move_step(-1, tx),
        Key::Right => s.move_step(1, tx),
        Key::Escape if !s.findings.ticked.is_empty() => s.findings.ticked.clear(),
        Key::Text(t) => match t.as_str() {
            "k" => s.move_finding(-1, tx),
            "j" => s.move_finding(1, tx),
            "a" => s.decide(Choice::Accept, tx),
            "x" => s.ask_reason(tx),
            "z" => s.decide(Choice::Postpone, tx),
            "u" => s.undo(tx),
            "e" => s.open_editor(tx),
            "i" => s.ask_agent(tx),
            "T" => s.start_triage(tx),
            "c" => s.copy_path(tx),
            "m" => s.copy_markdown(tx),
            "p" => s.patch_findings(tx),
            "v" if s.findings.ticked.len() > 1 => s.compare = true,
            "v" => s.toast("Tick two findings or more to compare them", tx),
            "g" => {
                let next = s.app().map(|a| a.findings.grouping.next()).unwrap_or_default();
                s.group_findings(next, tx);
            }
            "/" => s.focus_filter(tx),
            " " => {
                let Some(id) = s.app().and_then(|a| a.selected_finding()).map(|f| f.id.clone()) else { return true };
                s.tick_finding(&id);
            }
            _ => return false,
        },
        _ => return false,
    }
    true
}
