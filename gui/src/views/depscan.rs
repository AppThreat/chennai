//! What dep-scan found, beside the packages in the Components section: the vulnerabilities, the memory
//! safety and the transition to post-quantum cryptography.

use super::{common, components};
use crate::state::State;
use crate::state::scrolls::Watched;
use chennai::depscan::{Assessment, INSTALL, NETWORK, NETWORK_SHORT, Part, PartKind, Row, State as Looked, assess};
use rune::{Cx, El, GrowthSpec, Key, KeyEvent, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit};
use std::borrow::Cow;

const LINE: f32 = 46.0;
/// The room of the page from which the details are beside the list.
const BESIDE: f32 = 820.0;
const DETAIL: f32 = 340.0;
/// The most places that are listed of one row.
const MOST_PLACES: usize = 30;

/// The section with the switch between the list of the components, their tree and what dep-scan found.
pub fn page(s: &State, k: &Kit, cx: &mut Cx<State>) -> El {
    let open = s.components.security.open;
    let at = if open { 2 } else { usize::from(s.components.tree.shown) };
    let switch = common::tabs(k, "components-as", "Show the components as", &["List", "Tree", "Security"], at, |s, i, tx| {
        s.show_security(i == 2);
        if i < 2 {
            s.show_as_tree(i == 1, tx);
        }
    });
    let shown = if open { view(s, k, cx) } else { components::view(s, k, cx) };
    col()
        .key("components-section")
        .w_full()
        .h_full()
        .min_h(0.0)
        .child(row().w_full().px(8.0).pt(8.0).child(switch))
        .child(col().w_full().grow(1.0).min_h(0.0).child(shown))
}

fn muted(k: &Kit, words: impl Into<String>) -> El {
    text(words.into()).font(k.ty.ui).color(k.c.text_muted).wrap().w_full().selectable(true)
}

fn small(k: &Kit, words: impl Into<String>) -> El {
    text(words.into()).font(k.ty.small).color(k.c.text_muted).wrap().w_full().selectable(true)
}

fn button(k: &Kit, key: &'static str, words: &str, press: impl Fn(&mut State, &mut Tx) + 'static) -> El {
    Button::new(words).variant(ButtonVariant::Outline).control_size(ControlSize::Small).on_press(press).build(k).key(key)
}

/// The buttons that start it, or what it does now with the one that stops it.
pub fn controls(s: &State, k: &Kit) -> El {
    let out = row().key("depscan-controls").gap(8.0).items_center();
    match s.app().and_then(|a| a.depscan.progress()) {
        Some(progress) => out
            .role("status")
            .child(super::running(k))
            .child(text(progress.text()).font(k.ty.ui).color(k.c.text_base))
            .child(button(k, "depscan-stop", "Stop", |s, _| s.stop_depscan())),
        None => out
            .child(button(k, "depscan-scan", "Scan with dep-scan", |s, tx| s.start_depscan(false, false, tx)))
            .child(button(k, "depscan-offline", "Scan offline", |s, tx| s.start_depscan(true, false, tx))),
    }
}

/// A box about something that is to be noticed.
fn notice(k: &Kit, key: &str, title: &str, lines: Vec<String>) -> El {
    col()
        .key(key.to_string())
        .w_full()
        .padding(10.0)
        .gap(2.0)
        .radius(k.radius.md)
        .fill(k.c.warning.fg.alpha(0.12))
        .role("status")
        .label(format!("{title} {}", lines.join(" ")))
        .child(text(title.to_string()).font(k.ty.ui_medium).color(k.c.text_base).wrap().w_full())
        .children(lines.into_iter().map(|l| text(l).font(k.ty.small).color(k.c.text_base).wrap().w_full().selectable(true)))
}

/// What is wrong with the run or with its results.
fn notices(s: &State, k: &Kit) -> Vec<El> {
    let Some(app) = s.app() else { return Vec::new() };
    let mut out = Vec::new();
    if let Some(failure) = &app.depscan.failed {
        let mut lines = vec![failure.why.clone()];
        lines.extend(failure.said.iter().cloned());
        let title = match s.components.security.found.is_some() {
            true => "The last scan failed. What is shown is from the one before.",
            false => "The scan failed, so nothing is known.",
        };
        out.push(notice(k, "depscan-failed", title, lines));
    }
    if let Some(outdated) = s.components.security.found.as_ref().and_then(|f| f.outdated()) {
        out.push(notice(k, "depscan-outdated", outdated, Vec::new()));
    }
    if let Some(about) = s.components.security.found.as_ref().and_then(|f| f.about_sbom()) {
        let mut told = row()
            .key("depscan-own-sbom")
            .w_full()
            .px(10.0)
            .py(6.0)
            .gap(8.0)
            .items_center()
            .radius(k.radius.md)
            .fill(k.c.warning.fg.alpha(0.12))
            .role("status")
            .label(about)
            .child(text(about).font(k.ty.small).color(k.c.text_base).wrap().grow(1.0).min_w(0.0).selectable(true));
        if app.depscan.can_renew && !app.depscan.is_running() {
            told = told.child(button(k, "depscan-fresh", "Scan with a fresh SBOM", |s, tx| s.start_depscan(false, true, tx)));
        }
        out.push(told);
    }
    out
}

fn line_of(s: &State, k: &Kit, at: usize) -> El {
    let Some(entry) = s.components.security.shown().and_then(|p| p.rows.get(at)) else { return col().h(LINE) };
    let chosen = s.components.security.chosen == at;
    let name = if entry.purl.is_empty() { entry.title.clone() } else { format!("{}  {}", entry.subject, entry.rule) };
    let tone = entry.severity.as_ref().map_or(k.c.text_accent, |severity| common::tone(k, severity));
    let beside = if entry.purl.is_empty() { entry.whereabouts() } else { entry.advice.clone() };
    let below = match entry.reach.as_str() {
        "" | "not assessed" => beside,
        reach => format!("reach {reach}  \u{b7}  {beside}"),
    };
    let out = col()
        .key(format!("result-{at}"))
        .w_full()
        .h(LINE - 2.0)
        .px(8.0)
        .py(4.0)
        .gap(2.0)
        .radius(k.radius.sm)
        .role("option")
        .a11y_selected(chosen)
        .label(format!("{}, {name}, {below}", entry.label()))
        .focusable(true)
        .press_on_return()
        .on_press(move |s: &mut State, tx: &mut Tx| s.choose_result(at, tx))
        .child(
            row()
                .w_full()
                .min_w(0.0)
                .gap(8.0)
                .items_center()
                .child(text(entry.label()).font(k.ty.small_medium).color(tone).w(58.0))
                .child(text(name).font(k.ty.ui).color(k.c.text_base).grow(1.0).min_w(0.0).truncate()),
        )
        .child(row().w_full().min_w(0.0).pl(66.0).child(text(below).font(k.ty.small).color(k.c.text_muted).min_w(0.0).truncate()));
    let out = if chosen { out.fill(k.selection()) } else { out.hover_fill(k.c.hover) };
    col().w_full().h(LINE).child(out)
}

fn rows(s: &State, k: &Kit, part: &Part) -> El {
    match &part.state {
        Looked::NotAssessed { why, remedy } => {
            common::empty(k, "not-assessed", "Not assessed", &format!("{why} {remedy} So nothing is known about it.").replace("  ", " "))
        }
        Looked::Assessed if part.rows.is_empty() => common::empty(k, "none-found", if part.in_part { "Nothing found, checked in part" } else { "Nothing found" }, &part.nothing())
            // Its first line stays in sight where there is little room.
            .justify_start()
            .min_h(0.0)
            .scroll(ScrollSpec::default())
            .faded(&s.scrolls),
        Looked::Assessed => {
            let kit = k.clone();
            col()
                .key("security-rows")
                .role("listbox")
                .label(part.kind.title())
                .w_full()
                .h_full()
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .watched(&s.scrolls, "security-rows")
                .child(col().key(format!("results-{}", part.kind.command())).w_full().growth(GrowthSpec::default()).virtual_rows(
                    part.rows.len(),
                    LINE,
                    |_: &State, i| Cow::Owned(format!("result-line-{i}")),
                    move |s: &State, i| line_of(s, &kit, i),
                ))
        }
    }
}

fn title(k: &Kit, words: &str) -> El {
    text(words.to_string()).font(k.ty.ui_medium).color(k.c.text_base).role("heading").pt(8.0)
}

fn place(k: &Kit, i: usize, entry: &Row) -> El {
    let place = entry.places[i].clone();
    let shown = assess::at(&place);
    row()
        .key(format!("result-place-{i}"))
        .w_full()
        .min_w(0.0)
        .px(4.0)
        .py(2.0)
        .radius(k.radius.sm)
        .role("button")
        .label(format!("Open {shown}"))
        .focusable(true)
        .press_on_return()
        .hover_fill(k.c.hover)
        .on_press(move |s: &mut State, _: &mut Tx| s.open_code(&place.file, place.line))
        .child(text(common::tail(&shown, 44)).font(k.ty.ui).color(k.c.text_accent).truncate())
}

/// All about the chosen row, and what limits the part.
fn detail(s: &State, k: &Kit, part: &Part) -> El {
    let mut body = Vec::new();
    if let Some(entry) = part.rows.get(s.components.security.chosen) {
        body.push(text(entry.title.clone()).font(k.ty.body_medium).color(k.c.text_base).wrap().w_full().selectable(true));
        let below: Vec<String> = [entry.label(), entry.rule.clone(), entry.subject.clone()].into_iter().filter(|w| !w.is_empty()).collect();
        body.push(muted(k, below.join("  \u{b7}  ")));
        body.push(title(k, "What to do"));
        body.push(muted(k, if entry.advice.is_empty() { "dep-scan gives no advice for it." } else { &entry.advice }));
        if !entry.reach.is_empty() {
            body.push(title(k, "Whether the code reaches it"));
            body.push(muted(k, entry.reach.clone()));
        }
        if !entry.places.is_empty() {
            body.push(title(k, "Where"));
            body.extend((0..entry.places.len().min(MOST_PLACES)).map(|i| place(k, i, entry)));
            if entry.places.len() > MOST_PLACES {
                body.push(muted(k, format!("and {} more", entry.places.len() - MOST_PLACES)));
            }
        }
        for (name, value) in &entry.facts {
            body.push(title(k, name));
            body.push(muted(k, value.clone()));
        }
    }
    if !part.notes.is_empty() {
        body.push(title(k, "What limits this"));
        body.extend(part.notes.iter().map(|n| small(k, n.clone())));
    }
    if body.is_empty() {
        body.push(muted(k, "Nothing is chosen."));
    }
    col()
        .key("security-detail")
        .w_full()
        .h_full()
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .watched(&s.scrolls, "security-detail")
        .role("region")
        .label("Details")
        .child(col().w_full().padding(12.0).gap(4.0).children(body))
}

/// The page before the first run.
fn nothing(s: &State, k: &Kit) -> El {
    let refused = s.app().and_then(|a| a.depscan.refused.clone());
    let title = if refused.is_some() { "The results are not shown" } else { "dep-scan has not looked at this project" };
    let what = refused.unwrap_or_else(|| {
        "It tells which packages have known vulnerabilities and whether the code reaches them, where native code \
         handles memory unsafely, and what has to change for post-quantum cryptography."
            .into()
    });
    let install = format!("It is a program of its own, which `{INSTALL}` installs.");
    let words = |words: String| text(words).font(k.ty.ui).color(k.c.text_muted).wrap().max_w(480.0).w_full();
    col().key("security-empty").w_full().h_full().min_h(0.0).scroll(ScrollSpec::default()).faded(&s.scrolls).child(
        col()
            .w_full()
            .items_center()
            .gap(8.0)
            .padding(24.0)
            .child(text(title.to_string()).font(k.ty.body_medium).color(k.c.text_base).role("heading"))
            .child(words(what))
            .child(words(NETWORK.into()))
            .child(words(install))
            .child(controls(s, k))
            .children(notices(s, k).into_iter().map(|n| n.max_w(560.0))),
    )
}

fn top(s: &State, k: &Kit, found: &Assessment, width: f32) -> El {
    let names: Vec<String> = found.parts.iter().map(|p| format!("{}  {}", p.kind.title(), p.count())).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut said = vec![found.origin()];
    said.extend(found.remarks.iter().cloned());
    col()
        .w_full()
        .px(8.0)
        .py(8.0)
        .gap(6.0)
        .child(
            row()
                .w_full()
                .gap(12.0)
                .items_center()
                .flex_wrap()
                .child(controls(s, k))
                .child(text(format!("{NETWORK_SHORT}.")).font(k.ty.small).color(k.c.text_faint).min_w(0.0)),
        )
        .child(small(k, said.join(" ")).key("depscan-origin"))
        .children(notices(s, k))
        .child(row().w_full().min_w(0.0).child(common::tabs(k, "security-part", "Part", &names, s.components.security.part, State::show_part).flex_wrap().max_w(width - 24.0)))
}

fn view(s: &State, k: &Kit, cx: &mut Cx<State>) -> El {
    let security = &s.components.security;
    let (Some(found), Some(part)) = (&security.found, security.shown()) else { return nothing(s, k) };
    let (window, height) = cx.window_size();
    let width = window - if s.sidebar.is_open() { 256.0 } else { 16.0 };
    let list = rows(s, k, part);
    let body = if width >= BESIDE {
        row()
            .child(col().grow(1.0).min_w(0.0).h_full().min_h(0.0).px(8.0).child(list))
            .child(col().w(1.0).h_full().fill(k.c.border_weak))
            .child(col().w(DETAIL).h_full().min_h(0.0).child(detail(s, k, part)))
    } else {
        col()
            .child(col().w_full().grow(1.0).min_h(0.0).px(8.0).child(list))
            .child(col().w_full().h(1.0).fill(k.c.border_weak))
            // What is said above the list takes room, and the list keeps some.
            .child(col().w_full().h((height * if notices(s, k).len() > 1 || part.rows.is_empty() { 0.24 } else { 0.34 }).round()).min_h(0.0).child(detail(s, k, part)))
    };
    col()
        .key("security-page")
        .w_full()
        .h_full()
        .min_h(0.0)
        .child(top(s, k, found, width))
        .child(body.w_full().grow(1.0).min_h(0.0))
}

/// The counts in Overview, which lead to the page.
pub fn summary(s: &State, k: &Kit) -> Vec<El> {
    let Some(app) = s.app() else { return Vec::new() };
    let mut out = Vec::new();
    match &app.depscan.found {
        Some(found) => {
            for (i, part) in found.parts.iter().enumerate() {
                let count = part.count();
                out.push(
                    row()
                        .key(format!("depscan-part-{i}"))
                        .w_full()
                        .min_w(0.0)
                        .py(3.0)
                        .px(6.0)
                        .gap(8.0)
                        .items_center()
                        .radius(k.radius.sm)
                        .role("button")
                        .label(format!("{}: {count}", part.kind.title()))
                        .hover_fill(k.c.hover)
                        .focusable(true)
                        .press_on_return()
                        .on_press(move |s: &mut State, tx: &mut Tx| {
                            s.show_security(true);
                            s.show_part(i, tx);
                            s.go(crate::state::Section::Components);
                        })
                        .child(text(part.kind.title()).font(k.ty.ui).color(k.c.text_base).grow(1.0).min_w(0.0).truncate())
                        .child(text(count).font(k.ty.ui_medium).color(k.c.text_base)),
                );
            }
            out.push(small(k, found.origin()));
            out.extend(found.outdated().map(|o| small(k, o)));
            out.extend(found.about_sbom().map(|o| small(k, o)));
        }
        None => out.push(muted(k, app.depscan.nothing())),
    }
    out.push(controls(s, k));
    if let Some(failure) = &app.depscan.failed {
        out.push(small(k, format!("The last scan failed: {}", failure.why)));
    }
    out
}

/// A key that nothing else took while the section is open. Returns whether it was used.
pub fn key(s: &mut State, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if ev.mods.cmd || ev.mods.ctrl || ev.mods.alt {
        return false;
    }
    let open = s.components.security.open;
    if ev.key == Key::Text("a".into()) {
        s.show_security(!open);
        return true;
    }
    if !open {
        return components::key(s, ev, tx);
    }
    let part = s.components.security.part;
    let by = |i: usize| i % PartKind::ALL.len();
    match &ev.key {
        Key::Up => s.move_result(-1, tx),
        Key::Down => s.move_result(1, tx),
        Key::Left => s.show_part(by(part + PartKind::ALL.len() - 1), tx),
        Key::Right => s.show_part(by(part + 1), tx),
        Key::Enter => s.open_security_row(tx),
        // A row that has the focus takes Enter for itself.
        Key::Text(t) if t == "o" => s.open_security_row(tx),
        Key::Text(t) if t == "t" => {
            s.show_security(false);
            s.show_as_tree(true, tx);
        }
        Key::Text(t) if t == "k" => s.move_result(-1, tx),
        Key::Text(t) if t == "j" => s.move_result(1, tx),
        _ => return false,
    }
    true
}
