//! The chosen finding: what can be done with it, its path beside its code, the finding in words
//! and what it rests on.

use super::code::{self, Mark, MarkKind};
use super::marks;
use super::common;
use super::findings::severity_badge;
use super::rich as views;
use crate::state::rich;
use crate::state::scrolls::Watched;
use crate::state::State;
use crate::state::findings::Tab;
use chennai::agent::explain::Kind;
use chennai::agent::finding::Finding;
use chennai::agent::markdown::{reproduction_words, review_words, visible};
use chennai::findings::{Choice, Place, found_by_words};
use chennai::marks::Role;
use rune::{El, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit, Markdown, Menu, MenuItem};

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
    /// Whether the names of the actions are shortened, for them to fit in one row.
    fn short_names(self) -> bool {
        self.width < 500.0
    }

    /// Whether each step of the path takes one line, in a low window.
    fn compact(self) -> bool {
        self.height < 680.0
    }
}

fn file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

fn line_of(line: Option<u32>) -> String {
    line.map(|l| format!(":{l}")).unwrap_or_default()
}

/// What the "More" button holds. The trigger is drawn with the actions, the menu above the page.
pub fn more_menu(s: &State) -> Menu {
    let item = |label: &str, key: &str, act: fn(&mut State, &mut Tx)| {
        MenuItem::new(label).shortcut(key).on_select_tx(move |s: &mut State, tx: &mut Tx| {
            s.findings.more = false;
            act(s, tx);
        })
    };
    let mut menu = Menu::new("more")
        .open(s.findings.more)
        .on_toggle(|s: &mut State| s.findings.more = !s.findings.more)
        .on_close(|s: &mut State| s.findings.more = false);
    if s.app().is_some_and(|a| a.findings.undo_steps() > 0) {
        menu = menu.item(item("Undo the decision", "u", State::undo)).separator();
    }
    menu.item(item("Copy path", "c", State::copy_path)).item(item("Copy as Markdown", "m", State::copy_markdown))
}

/// The buttons in one row. Each says its key when the pointer rests on it.
fn actions(s: &State, k: &Kit, short: bool) -> El {
    let button = |label: &str| Button::new(label).variant(ButtonVariant::Outline).control_size(ControlSize::Small);
    let act = |label: &str, key: &str, act: fn(&mut State, &mut Tx), id: &str| {
        button(label)
            .help(format!("Key {key}"))
            .on_press(move |s: &mut State, tx: &mut Tx| act(s, tx))
            .build(k)
            .key(id.to_string())
    };
    row()
        .key("actions")
        .w_full()
        .gap(if short { 4.0 } else { 6.0 })
        .child(act("Accept", "a", |s, tx| s.decide(Choice::Accept, tx), "accept"))
        .child(act("Dismiss", "x", State::ask_reason, "dismiss"))
        .child(act("Postpone", "z", |s, tx| s.decide(Choice::Postpone, tx), "postpone"))
        .child(act(if short { "Ask agent" } else { "Ask the agent" }, "i", State::ask_agent, "ask"))
        .child(act(if short { "Editor" } else { "Open in editor" }, "e", State::open_editor, "editor"))
        .child(more_menu(s).trigger(button("More").build(k).key("more-button")).build_trigger(k))
}

fn header(s: &State, k: &Kit, finding: &Finding, short: bool) -> El {
    let cwe = finding.cwe.as_deref().map(|c| format!("{}  \u{b7}  ", visible(c))).unwrap_or_default();
    let state = finding.triage.as_ref().map(|t| format!("  \u{b7}  {}", visible(&t.words()))).unwrap_or_default();
    let audit = found_by_words(finding).map(|w| format!("  \u{b7}  {w}")).unwrap_or_default();
    let meta = format!(
        "{cwe}{}  \u{b7}  {:?} confidence{audit}{state}",
        visible(&finding.id),
        finding.confidence
    );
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
        .child(actions(s, k, short))
}

fn step(k: &Kit, i: usize, place: &Place, chosen: bool, compact: bool) -> El {
    let file = visible(file_name(&place.file));
    let line = line_of(place.line);
    let method = visible(&place.method);
    let snippet = visible(place.code.lines().next().unwrap_or_default().trim());
    let which = Role::of(place.role);
    let tone = match which {
        Role::Other if place.role != "place" => k.c.text_muted,
        Role::Other => k.c.danger.fg,
        role => marks::color(k, role),
    };
    let number = text((i + 1).to_string()).font(k.ty.small_medium).color(k.c.text_faint).w(14.0);
    let role = text(place.role).font(k.ty.small_medium).color(tone);
    let at = text(common::tail(&format!("{file}{line}"), if compact { 24 } else { 22 }))
        .font(k.ty.small)
        .color(k.c.text_muted)
        .shrink()
        .truncate();
    let code = text(snippet.clone()).font(k.ty.mono).color(k.c.text_base);
    let lines = if compact {
        row().w_full().gap(8.0).items_center().child(number).child(marks::mark(k, which)).child(role).child(at).child(code.grow(1.0).min_w(0.0).truncate())
    } else {
        col()
            .w_full()
            .gap(3.0)
            .child(row().w_full().gap(8.0).items_center().child(number).child(marks::mark(k, which)).child(role).child(at))
            .child(code.pl(22.0).w_full().truncate())
    };
    let mut out = col()
        .key(format!("step-{i}"))
        .w_full()
        .px(8.0)
        .py(if compact { 2.0 } else { 6.0 })
        .radius(k.radius.md)
        .role("option")
        .a11y_selected(chosen)
        .label(format!("Step {}, {}, {file}{line}, {snippet}", i + 1, place.role))
        .focusable(true)
        .press_on_return()
        .on_press(move |s: &mut State, tx: &mut Tx| s.select_step(i, tx))
        .child(lines);
    if !method.is_empty() {
        out = out.help(method);
    }
    if chosen {
        out = out.fill(k.selection());
    }
    out
}

pub fn path_and_code(s: &State, k: &Kit, space: Room) -> El {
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
            p.line.map(|line| Mark { line, kind, role: Role::of(p.role), label: (i + 1).to_string() })
        })
        .collect();
    let steps = places.iter().enumerate().map(|(i, p)| step(k, i, p, i == chosen, space.compact()));
    let code = match s.findings.doc.as_ref() {
        Some(doc) if doc.file == place.file => {
            // A narrow view does not spend its width on the indentation that the lines share.
            let shift = if space.compact() { doc.indentation_around(place.line) } else { 0 };
            code::view_shifted(s, code::KEY, doc.clone(), marks, shift)
        }
        _ => code::message(k, "code-reading", "Reading the file..."),
    };
    let mut path = col()
        .key("path")
        .role("listbox")
        .label("Path from the source to the sink")
        .min_h(0.0)
        .gap(2.0)
        .scroll(ScrollSpec::default()).watched(&s.scrolls, "path")
        .children(steps);
    // Never more than a third of the window's height.
    let tall = if space.compact() { (height / 5.0).max(72.0) } else { (height * 0.22).max(120.0) };
    path = if stacked { path.w_full().max_h(tall.min(height / 3.0)) } else { path.w(232.0).h_full() };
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
    out.key("path-and-code").w_full().grow(1.0).min_h(0.0).gap(10.0).child(path).child(shown)
}

fn prose(s: &State, k: &Kit, key: &str, parts: Vec<El>) -> El {
    col()
        .key(key.to_string())
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .gap(2.0)
        .scroll(ScrollSpec::default()).watched(&s.scrolls, key)
        .children(parts)
        .label(key.to_string())
        .role("document")
        .fill(k.c.bg_base.alpha(0.0))
}

fn explanation(s: &State, k: &Kit, finding: &Finding) -> El {
    let Some((_, words)) = s.findings.explanation.as_ref().filter(|(id, _)| *id == finding.id) else {
        return common::empty(k, "explanation", "Reading the code...", "The finding is being put into words.");
    };
    // The title and the severity are above the tabs.
    let below = words.iter().skip_while(|l| matches!(l.kind, Kind::Title | Kind::Summary | Kind::Blank));
    let look = s.look.last();
    let words = rich::explanation(below, &finding.sink.file);
    let md = views::reading(Markdown::new(words));
    let md = views::framed(&look, md, "explanation", true).key("explanation-text").render(&look.prose);
    prose(s, k, "Explanation", vec![md.w_full()])
}

/// One line of what a finding rests on, when there is something to say.
fn fact(k: &Kit, name: &str, value: String) -> Option<El> {
    if value.is_empty() {
        return None;
    }
    let words = row()
        .w_full()
        .gap(12.0)
        .py(7.0)
        .child(text(name.to_string()).font(k.ty.ui).color(k.c.text_muted).w(128.0))
        .child(text(visible(&value)).font(k.ty.ui).color(k.c.text_base).grow(1.0).min_w(0.0).wrap().selectable(true));
    Some(col().w_full().max_w(760.0).child(words).child(col().w_full().h(1.0).fill(k.c.border_weak)))
}

fn evidence(s: &State, k: &Kit, finding: &Finding) -> El {
    let proof = &finding.proof;
    let mut facts = vec![
        fact(k, "Proof", format!("{} ({:?})", proof.state.words(), proof.kind)),
        fact(k, "Why", proof.reason.clone()),
        fact(k, "Looked up with", proof.reference.clone()),
        fact(k, "Paths returned", proof.path_count.to_string()),
        fact(k, "Reported", if finding.asserted { "yes".into() } else { "no, only listed".into() }),
        fact(k, "Review", review_words(finding)),
    ];
    if let Some(reproduction) = &finding.reproduction {
        facts.push(fact(k, "Reproduction", reproduction_words(finding).to_string()));
        if let Some(method) = reproduction.method {
            facts.push(fact(k, "Method", method.words().to_string()));
        }
        facts.push(fact(k, "What it showed", reproduction.reason.clone()));
        for run in &reproduction.runs {
            facts.push(fact(k, "Run", run.words()));
        }
    }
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
    prose(s, k, "Evidence", facts.into_iter().flatten().collect())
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
        Tab::Evidence => evidence(s, k, finding),
    };
    col()
        .key("detail")
        .grow(1.0)
        .min_w(0.0)
        .h_full()
        .min_h(0.0)
        .padding(12.0)
        .gap(8.0)
        .child(header(s, k, finding, space.short_names()).key("finding-header"))
        .child(row().key("finding-tabs").child(switch))
        .child(body)
}
