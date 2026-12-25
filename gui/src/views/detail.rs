//! The chosen finding: what can be done with it, its path beside its code, the finding in words
//! and what it rests on.

use super::code::{self, Mark, MarkKind};
use super::common;
use super::findings::severity_badge;
use crate::state::State;
use crate::state::findings::Tab;
use chennai::agent::finding::Finding;
use chennai::agent::markdown::{review_words, visible};
use chennai::findings::{Choice, Place};
use rune::{El, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit};

/// The room for the finding.
#[derive(Debug, Clone, Copy)]
pub struct Room {
    pub width: f32,
    /// Of the window.
    pub height: f32,
    /// In a narrow room the path goes above the code.
    pub stacked: bool,
}

impl Room {
    fn short_names(self) -> bool {
        self.width < 460.0
    }
}

fn file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

fn line_of(line: Option<u32>) -> String {
    line.map(|l| format!(":{l}")).unwrap_or_default()
}

/// The buttons, each with the key that does the same.
fn actions(k: &Kit, can_undo: bool, short: bool) -> El {
    let button = |label: &str, key: &str, act: fn(&mut State, &mut Tx), id: &str| {
        Button::new(format!("{label}  {key}"))
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut State, tx: &mut Tx| act(s, tx))
            .build(k)
            .key(id.to_string())
    };
    let mut out = row()
        .key("actions")
        .w_full()
        .gap(6.0)
        .flex_wrap()
        .child(button("Accept", "a", |s, tx| s.decide(Choice::Accept, tx), "accept"))
        .child(button("Dismiss", "x", State::ask_reason, "dismiss"))
        .child(button("Postpone", "z", |s, tx| s.decide(Choice::Postpone, tx), "postpone"));
    if can_undo {
        out = out.child(button("Undo", "u", State::undo, "undo"));
    }
    out.child(button(if short { "Ask agent" } else { "Ask the agent" }, "i", State::ask_agent, "ask"))
        .child(button(if short { "Editor" } else { "Open in editor" }, "e", State::open_editor, "editor"))
        .child(button("Copy path", "c", State::copy_path, "copy-path"))
        .child(button(if short { "Markdown" } else { "Copy as Markdown" }, "m", State::copy_markdown, "copy-markdown"))
}

fn header(s: &State, k: &Kit, finding: &Finding, short: bool) -> El {
    let cwe = finding.cwe.as_deref().map(|c| format!("{}  \u{b7}  ", visible(c))).unwrap_or_default();
    let state = finding.triage.as_ref().map(|t| format!("  \u{b7}  {}", visible(&t.words()))).unwrap_or_default();
    let meta = format!(
        "{cwe}{}  \u{b7}  {:?} confidence{state}",
        visible(&finding.id),
        finding.confidence
    );
    let can_undo = s.app().is_some_and(|a| a.findings.undo_steps() > 0);
    col()
        .w_full()
        .gap(8.0)
        .child(
            row()
                .w_full()
                .gap(10.0)
                .items_center()
                .child(severity_badge(k, &finding.severity))
                .child(
                    text(visible(&finding.title))
                        .key("title")
                        .font(k.ty.body_medium)
                        .color(k.c.text_base)
                        .shrink()
                        .wrap()
                        .selectable(true),
                ),
        )
        .child(text(meta).font(k.ty.small).color(k.c.text_muted).selectable(true).wrap())
        .child(actions(k, can_undo, short))
}

fn step(k: &Kit, i: usize, place: &Place, chosen: bool) -> El {
    let file = visible(file_name(&place.file));
    let line = line_of(place.line);
    let method = visible(&place.method);
    let snippet = visible(place.code.lines().next().unwrap_or_default().trim());
    let tone = if place.role == "sink" || place.role == "place" { k.c.danger.fg } else { k.c.text_muted };
    let mut out = col()
        .key(format!("step-{i}"))
        .w_full()
        .px(8.0)
        .py(6.0)
        .gap(3.0)
        .radius(k.radius.md)
        .role("option")
        .a11y_selected(chosen)
        .label(format!("Step {}, {}, {file}{line}, {snippet}", i + 1, place.role))
        .focusable(true)
        .press_on_return()
        .on_press(move |s: &mut State, tx: &mut Tx| s.select_step(i, tx))
        .child(
            row()
                .w_full()
                .gap(8.0)
                .items_center()
                .child(text((i + 1).to_string()).font(k.ty.small_medium).color(k.c.text_faint).w(14.0))
                .child(text(place.role).font(k.ty.small_medium).color(tone))
                .child(text(common::tail(&format!("{file}{line}"), 22)).font(k.ty.small).color(k.c.text_muted).shrink().truncate()),
        )
        .child(text(snippet).font(k.ty.mono).color(k.c.text_base).pl(22.0).w_full().truncate());
    if !method.is_empty() {
        out = out.help(method);
    }
    if chosen {
        out = out.fill(k.selection());
    }
    out
}

fn path_and_code(s: &State, k: &Kit, space: Room) -> El {
    let Room { width, height, stacked } = space;
    let beside = if stacked { 28.0 } else { 270.0 };
    let room = ((width - beside) / 6.5).max(20.0) as usize;
    let Some(app) = s.app() else { return col() };
    let places = app.findings.places_of_selected();
    let chosen = app.findings.places.selected.min(places.len().saturating_sub(1));
    let Some(place) = places.get(chosen) else { return col() };
    let marks: Vec<Mark> = places
        .iter()
        .enumerate()
        .filter(|(_, p)| p.file == place.file)
        .filter_map(|(i, p)| {
            let kind = if i == chosen { MarkKind::Chosen } else { MarkKind::Other };
            p.line.map(|line| Mark { line, kind, label: (i + 1).to_string() })
        })
        .collect();
    let steps = places.iter().enumerate().map(|(i, p)| step(k, i, p, i == chosen));
    let code = match &s.findings.doc {
        Some(doc) if doc.file == place.file => code::view(k, code::KEY, doc.clone(), marks),
        _ => code::message(k, "code-reading", "Reading the file..."),
    };
    let mut path = col()
        .key("path")
        .role("listbox")
        .label("Path from the source to the sink")
        .min_h(0.0)
        .gap(2.0)
        .scroll(ScrollSpec::default())
        .children(steps);
    path = if stacked { path.w_full().max_h((height * 0.34 - 110.0).clamp(84.0, 168.0)) } else { path.w(232.0).h_full() };
    let shown = col()
        .grow(1.0)
        .min_w(0.0)
        .min_h(0.0)
        .gap(6.0)
        .child(
            text(common::tail(&visible(&format!("{}{}", place.file, line_of(place.line))), room))
                .key("code-path")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .w_full()
                .truncate(),
        )
        .child(code);
    let out = if stacked { col() } else { row() };
    let shown = if stacked { shown.w_full() } else { shown.h_full() };
    out.w_full().grow(1.0).min_h(0.0).gap(10.0).child(path).child(shown)
}

fn prose(k: &Kit, key: &str, parts: Vec<El>) -> El {
    col()
        .key(key.to_string())
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .gap(2.0)
        .scroll(ScrollSpec::default())
        .children(parts)
        .label(key.to_string())
        .role("document")
        .fill(k.c.bg_base.alpha(0.0))
}

fn explanation(s: &State, k: &Kit, finding: &Finding) -> El {
    let Some((_, words)) = s.findings.explanation.as_ref().filter(|(id, _)| *id == finding.id) else {
        return common::empty(k, "explanation", "Reading the code...", "The finding is being put into words.");
    };
    let lines = words.lines().enumerate().map(|(i, line)| {
        let line = visible(line);
        let indent = line.len() - line.trim_start().len();
        let heading = indent == 0 && !line.is_empty() && i > 0;
        let shown = if line.trim().is_empty() { " ".to_string() } else { line.trim_start().to_string() };
        text(shown)
            .font(if heading { k.ty.ui_medium } else { k.ty.ui })
            .color(if heading { k.c.text_base } else { k.c.text_muted.mix(k.c.text_base, 0.5) })
            .pl(indent as f32 * 7.0)
            .w_full()
            .max_w(760.0)
            .wrap()
    });
    prose(k, "Explanation", lines.collect())
}

fn fact(k: &Kit, name: &str, value: String) -> El {
    row()
        .w_full()
        .gap(12.0)
        .py(3.0)
        .child(text(name.to_string()).font(k.ty.ui).color(k.c.text_muted).w(128.0))
        .child(text(visible(&value)).font(k.ty.ui).color(k.c.text_base).grow(1.0).min_w(0.0).wrap())
}

fn evidence(k: &Kit, finding: &Finding) -> El {
    let proof = &finding.proof;
    let mut facts = vec![
        fact(k, "Proof", format!("{:?} ({:?})", proof.state, proof.kind)),
        fact(k, "Why", proof.reason.clone()),
        fact(k, "Looked up with", proof.reference.clone()),
        fact(k, "Paths returned", proof.path_count.to_string()),
        fact(k, "Reported", if finding.asserted { "yes".into() } else { "no, only listed".into() }),
        fact(k, "Review", review_words(finding)),
    ];
    if let Some(by) = &finding.grounded_by {
        facts.push(fact(k, "From", by.clone()));
    }
    if !finding.sanitizers_checked.is_empty() {
        facts.push(fact(k, "Checks looked for", finding.sanitizers_checked.join(", ")));
    }
    for other in &finding.other_sources {
        facts.push(fact(k, "Also from", format!("{}{}", other.file, line_of(other.line))));
    }
    for other in &finding.other_sinks {
        facts.push(fact(k, "Also at", format!("{}{}", other.file, line_of(other.line))));
    }
    if let Some(remediation) = &finding.remediation {
        facts.push(fact(k, "How to fix", remediation.clone()));
    }
    facts.push(fact(k, "Fingerprint", finding.fingerprint.clone()));
    prose(k, "Evidence", facts)
}

pub fn view(s: &State, k: &Kit, space: Room) -> El {
    let Some(finding) = s.app().and_then(|a| a.selected_finding()) else {
        return col()
            .key("detail")
            .grow(1.0)
            .min_w(0.0)
            .h_full()
            .child(if s.app().is_some_and(|a| !a.findings.visible.is_empty()) {
                common::empty(k, "detail", "No finding is chosen", "Choose one in the list to see its path and code.")
            } else {
                col()
            });
    };
    const TABS: [Tab; 3] = [Tab::Path, Tab::Explanation, Tab::Evidence];
    let chosen = TABS.iter().position(|t| *t == s.findings.tab).unwrap_or(0);
    let switch = common::tabs(k, "tabs", "About the finding", &["Path and code", "Explanation", "Evidence"], chosen, |s, i, tx| {
        s.show_tab(TABS[i], tx)
    });
    let body = match s.findings.tab {
        Tab::Path => path_and_code(s, k, space),
        Tab::Explanation => explanation(s, k, finding),
        Tab::Evidence => evidence(k, finding),
    };
    col()
        .key("detail")
        .grow(1.0)
        .min_w(0.0)
        .h_full()
        .min_h(0.0)
        .padding(12.0)
        .gap(8.0)
        .child(header(s, k, finding, space.short_names()))
        .child(row().child(switch))
        .child(body)
}
