//! The Explore section: the command line with completion and history, the quick views and the
//! result, with what failed and what is still running.

mod explainer;
mod flow_set;
mod flows;
mod graph;
mod table;

use super::common;
use crate::state::State;
use crate::state::explore::Data;
use crate::state::command_key;
use chennai::agent::markdown::visible;
use chennai::commands::COMMANDS;
use chennai::views::View;
use rune::{Cx, El, Key, KeyEvent, ScrollSpec, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit, TextInput};

pub use flow_set::reason as flow_reason;
pub use graph::GRAPH;

/// The key of the code beside a row or a step.
pub const CODE: &str = "explore-code";
const INPUT: &str = "explore-line";
/// In a narrower window the details go under the result.
pub const NARROW: f32 = 1040.0;
/// From this width on a graph has both its code and the explanation beside it. In a narrower
/// window the explanation takes the place of the code.
pub const BOTH: f32 = 1700.0;

/// A small button with its key.
pub(super) fn button(label: impl Into<String>, act: impl Fn(&mut State, &mut Tx) + 'static) -> Button {
    Button::new(label.into())
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press(move |s: &mut State, tx: &mut Tx| act(s, tx))
}

fn line_keys(s: &mut State, ev: &KeyEvent, tx: &mut Tx) -> bool {
    let open = s.explore.suggestions.as_ref().map(|o| (o.at, o.items.len()));
    match (&ev.key, open) {
        (Key::Enter, _) => s.submit_line(tx),
        (Key::Down, Some((at, count))) => s.pick_suggestion((at + 1).min(count - 1), tx),
        (Key::Up, Some((at, _))) if at > 0 => s.pick_suggestion(at - 1, tx),
        (Key::Up, _) => s.recall_line(true),
        (Key::Down, None) => s.recall_line(false),
        (Key::Tab, Some((at, _))) if !ev.mods.shift => s.accept_suggestion(at),
        (Key::Tab, None) if !ev.mods.shift && !s.explore.line.text.trim().is_empty() => s.complete_line(tx),
        (Key::Escape, Some(_)) => s.explore.suggestions = None,
        (Key::Escape, None) if s.app().is_some_and(|a| a.pending.is_some()) => s.cancel_running(tx),
        _ => return false,
    }
    true
}

fn command_line(s: &State, k: &Kit) -> El {
    let engine = s.app().is_some_and(|a| a.engine.is_some());
    let placeholder = match (engine, s.app().is_some_and(|a| a.agent_enabled)) {
        (true, true) => "A command such as dataflows or atom.method, or a question for the agent",
        (true, false) => "A command, such as dataflows, atom.method or atom.tag.name(\"pkg.*\")",
        (false, true) => "A command such as callgraph or bom, or a question for the agent",
        (false, false) => "A command, such as dataflows, callgraph, packages or bom",
    };
    let input = TextInput::new(&s.explore.line)
        .label("Command")
        .placeholder(placeholder)
        .on_edit(|s: &mut State| &mut s.explore.line)
        .on_change(|s: &mut State, _| s.line_changed())
        .on_key_preview(line_keys)
        .build(k)
        .key(INPUT)
        .w_full();
    let results = s.explore.results.len();
    let travel = |id: &str, label: &str, forward: bool, can: bool| {
        button(label, move |s, tx| s.explore_go(forward, tx))
            .disabled(!can)
            .help(if forward { "Next result  ]" } else { "Previous result  [" })
            .build(k)
            .key(id.to_string())
    };
    let mut out = row()
        .key("command-row")
        .w_full()
        .gap(6.0)
        .items_center()
        .child(col().grow(1.0).min_w(0.0).child(input))
        .child(button("Run  \u{21b5}", State::submit_line).build(k).key("run"))
        .child(travel("result-back", "Back  [", false, s.explore.at > 0))
        .child(travel("result-forward", "Forward  ]", true, s.explore.at + 1 < results));
    if results > 0 {
        let place = format!("{} of {results}", s.explore.at + 1);
        out = out.child(text(place).key("result-place").font(k.ty.small).color(k.c.text_muted));
    }
    out
}

/// The list under the command line of what can be put into it.
fn suggestions(s: &State, k: &Kit) -> Option<El> {
    let open = s.explore.suggestions.as_ref()?;
    let rows = open.items.iter().enumerate().map(|(i, item)| {
        let mut out = row()
            .key(format!("suggestion-{i}"))
            .w_full()
            .h(24.0)
            .px(10.0)
            .items_center()
            .radius(k.radius.sm)
            .role("option")
            .a11y_selected(i == open.at)
            .label(visible(item))
            .hover_fill(k.c.hover)
            .on_press(move |s: &mut State, tx: &mut Tx| {
                s.accept_suggestion(i);
                tx.focus(INPUT, false);
            })
            .child(text(visible(item)).font(k.ty.mono).color(k.c.text_base).truncate());
        if i == open.at {
            out = out.fill(k.selection());
        }
        out
    });
    let height = (open.items.len() as f32 * 25.0 + 8.0).min(208.0);
    Some(
        col()
            .key("explore-suggestions")
            .role("listbox")
            .label("Completions")
            .w_full()
            .h(height)
            .padding(4.0)
            .gap(1.0)
            .radius(k.radius.md)
            .border(1.0, k.c.border_base)
            .fill(k.c.layer_01)
            .scroll(ScrollSpec::default())
            .children(rows),
    )
}

fn quick_views(s: &State, k: &Kit) -> El {
    let shown = s.explore.shown_result();
    let current = shown.and_then(|r| r.view);
    let mut out = row().key("quick-views").w_full().gap(6.0).flex_wrap().role("toolbar").label("Views");
    for view in View::ALL.into_iter().skip(1) {
        let chosen = current == Some(view);
        let mut b = button(view.title(), move |s, tx| s.quick_view(view, tx)).help(view.what());
        if chosen {
            b = b.variant(ButtonVariant::Contrast);
        }
        out = out.child(b.build(k).key(format!("view-{}", view.command())));
    }
    if s.app().is_some_and(|a| a.engine.is_some()) {
        // The counts of an atom that a developer asks for first.
        for command in COMMANDS.iter().filter(|c| ["Files", "Methods", "Calls", "Imports", "Literals"].contains(&c.label)) {
            let line = command.repl;
            let b = button(command.label, move |s, tx| {
                s.explore_command(tx, |app| app.execute(line))
            });
            out = out.child(b.help(line).build(k).key(format!("query-{}", command.kind)));
        }
    }
    out
}

/// What is being waited for, or what the last command said when it did not work out.
fn status(s: &State, k: &Kit) -> Option<El> {
    let app = s.app()?;
    if app.pending.is_some() {
        return Some(
            row()
                .key("running")
                .w_full()
                .gap(10.0)
                .items_center()
                .role("status")
                .label(visible(&app.status))
                .child(crate::views::running(k))
                .child(text(visible(&app.status)).font(k.ty.ui).color(k.c.text_muted).shrink().truncate())
                .child(button("Cancel  Esc", State::cancel_running).build(k).key("cancel")),
        );
    }
    let last = app.repl.entries.last().filter(|e| !e.ok && app.failure.is_none())?;
    let words = visible(&format!("{}: {}", last.input, last.status));
    Some(row().w_full().child(text(words).key("said").font(k.ty.ui).color(k.c.warning.fg).w_full().wrap().selectable(true)))
}

fn failure(s: &State, k: &Kit) -> Option<El> {
    let failure = s.app()?.failure.as_ref()?;
    let message = visible(&failure.message);
    let what = visible(&failure.what);
    let copy = format!("{what}\n{message}");
    let lines = message.lines().take(400).map(|l| {
        let shown = if l.is_empty() { " " } else { l };
        text(shown.to_string()).font(k.ty.mono).color(k.c.text_base).w_full().wrap().selectable(true)
    });
    Some(
        col()
            .key("failure")
            .role("alert")
            .label(format!("Failed: {what}"))
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .padding(12.0)
            .gap(8.0)
            .radius(k.radius.md)
            .border(1.0, k.c.danger.fg)
            .child(
                row()
                    .w_full()
                    .gap(10.0)
                    .items_center()
                    .child(text("Failed").font(k.ty.body_medium).color(k.c.danger.fg))
                    .child(text(what).font(k.ty.mono).color(k.c.text_base).grow(1.0).min_w(0.0).truncate())
                    .child(
                        button("Copy  c", move |s, tx| {
                            tx.copy(copy.clone());
                            s.toast("Copied the message", tx);
                        })
                        .build(k)
                        .key("copy-error"),
                    )
                    .child(
                        button("Close  Esc", |s, _| {
                            if let Some(app) = s.app_mut() {
                                app.failure = None;
                            }
                        })
                        .build(k)
                        .key("close-error"),
                    ),
            )
            .child(col().key("failure-text").w_full().grow(1.0).min_h(0.0).scroll(ScrollSpec::default()).children(lines)),
    )
}

fn intro(k: &Kit) -> El {
    common::empty(
        k,
        "explore",
        "Ask the analysis",
        "Open a view above or type a command. Tab completes it, Up and Down bring back earlier ones, \
         and every result stays reachable with Back and Forward. help lists all commands.",
    )
}

/// A tab of the last time, whose result was not kept.
fn earlier(k: &Kit, asked: &str) -> El {
    col()
        .key("restored")
        .w_full()
        .gap(8.0)
        .pt(24.0)
        .items_center()
        .child(text("This tab showed the result of").font(k.ty.ui).color(k.c.text_muted))
        .child(text(visible(asked)).font(k.ty.mono).color(k.c.text_base).max_w(600.0).wrap().selectable(true))
        .child(text("Nothing was run when the window opened.").font(k.ty.small).color(k.c.text_muted))
        .child(row().child(button("Run again", State::query_again).build(k).key("run-again")))
}

/// The switch between the list of a result, its graph and the call tree of the chosen method.
fn switch(s: &State, k: &Kit) -> El {
    let tree = s.graph().is_some_and(|g| g.tree);
    let chosen = match s.graph() {
        Some(_) if tree => 1 + usize::from(s.has_graph_of_result()),
        Some(_) => 1,
        None => 0,
    };
    let names: &[&str] = match (s.has_graph_of_result(), s.has_call_tree() || tree) {
        (true, true) => &["List", "Graph  g", "Call tree  t"],
        (false, true) => &["List", "Call tree  t"],
        _ => &["List", "Graph  g"],
    };
    common::tabs(k, "as", "Show the result as", names, chosen, |s, i, tx| match i {
        0 => s.show_as_graph(false, tx),
        1 if s.has_graph_of_result() => s.show_as_graph(true, tx),
        _ => s.show_call_tree(tx),
    })
}

/// The section's page.
pub fn view(s: &State, k: &Kit, cx: &mut Cx<State>) -> El {
    let (width, height) = s.window.get();
    let narrow = width < NARROW;
    let body = failure(s, k).unwrap_or_else(|| match s.explore.shown_result() {
        None => s.explore.restored.as_ref().map_or_else(|| intro(k), |r| earlier(k, &r.asked)),
        Some(shown) => match (s.graph(), &shown.data) {
            (Some(g), _) => graph::view(s, k, cx, g, narrow, height),
            (None, Data::Table(t)) => {
                let table = table::view(s, k, t, shown.number, narrow, height);
                match s.has_graph() || s.has_call_tree() {
                    true => col().w_full().grow(1.0).min_h(0.0).gap(8.0).child(row().child(switch(s, k))).child(table),
                    false => table,
                }
            }
            (None, Data::Flows(f)) => flows::view(s, k, f, narrow, height),
        },
    });
    let mut page = col()
        .key("explore")
        .w_full()
        .h_full()
        .min_h(0.0)
        .padding(12.0)
        .gap(8.0)
        .child(super::tabs::view(s, k, cx))
        .child(command_line(s, k));
    if let Some(list) = suggestions(s, k) {
        page = page.child(list);
    }
    page = page.child(quick_views(s, k));
    if let Some(status) = status(s, k) {
        page = page.child(status);
    }
    let number = s.explore.shown_result().map_or(0, |r| r.number);
    let shown = format!("result-{}-{number}-{}", s.explore.tabs.list[s.explore.tabs.at].id, s.graph().is_some());
    page.child(super::arrives(s, col().key(shown).w_full().grow(1.0).min_h(0.0).child(body)))
}

/// A key that nothing else took while this section is open. Returns whether it was used.
pub fn key(s: &mut State, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if s.graph().is_some() && s.app().is_none_or(|a| a.failure.is_none()) && graph_key(s, ev, tx) {
        return true;
    }
    match &ev.key {
        Key::Text(t) if t == "g" && s.has_graph() => s.show_as_graph(s.graph().is_none(), tx),
        Key::Text(t) if t == "t" && s.has_call_tree() => s.show_call_tree(tx),
        Key::Text(t) if t == "/" => {
            s.explore.line.focused = true;
            tx.focus(INPUT, false);
        }
        Key::Text(t) if t == "[" || t == "]" => s.explore_go(t == "]", tx),
        Key::Text(t) if t == "c" => {
            let failed = s.app().and_then(|a| a.failure.as_ref()).map(|f| visible(&format!("{}\n{}", f.what, f.message)));
            match failed {
                Some(message) => {
                    tx.copy(message);
                    s.toast("Copied the message", tx);
                }
                None if s.explore.flows().is_some() => s.copy_steps(tx),
                None => s.copy_row(tx),
            }
        }
        Key::Text(t) if t == "C" => s.copy_table(tx),
        Key::Text(t) if t == "E" && s.can_explain() => s.toggle_explainer(tx),
        Key::Text(t) if t == "r" && s.can_explain() => s.ask_explainer(tx),
        Key::Text(t) if t == "b" && s.can_explain() => s.explained_before(tx),
        Key::Text(t) if t == "s" && s.explore.flows().is_some() => s.toggle_subflows(tx),
        Key::Text(t) if t == "m" && s.explore.flows().is_some() => s.toggle_mitigated(tx),
        Key::Text(t) if t == "x" && s.explore.flows().is_some() => s.ask_flow_reason(tx),
        Key::Text(t) if t == "u" && s.explore.flows().is_some() => s.restore_flows(tx),
        Key::Text(t) if t == "i" && s.explore.flows().is_some() => s.investigate_flows(tx),
        // The boxes and what is set aside are seen in the list only.
        Key::Text(t) if t == " " && s.lists_flows() => s.tick_chosen_flow(),
        Key::Text(t) if t == "A" && s.lists_flows() => s.tick_all_flows(),
        Key::Text(t) if t == "H" && s.lists_flows() => s.toggle_aside(tx),
        Key::Text(t) if t == "e" => open_in_files(s),
        Key::Text(t) if t == "p" && !s.explore.results.is_empty() => s.pin_result(),
        Key::Text(t) if t == "o" && !s.explore.results.is_empty() => s.result_in_new_tab(tx),
        Key::Up | Key::Down if s.explore.flows().is_some() => s.move_flow(if ev.key == Key::Up { -1 } else { 1 }, tx),
        Key::Left | Key::Right if s.explore.flows().is_some() => {
            s.move_flow_step(if ev.key == Key::Left { -1 } else { 1 }, tx)
        }
        Key::Escape if s.app().is_some_and(|a| a.failure.is_some()) => {
            if let Some(app) = s.app_mut() {
                app.failure = None;
            }
        }
        Key::Escape if s.app().is_some_and(|a| a.pending.is_some()) => s.cancel_running(tx),
        Key::Escape if s.lists_flows() && s.untick_flows() => {}
        Key::Escape => match s.explore.table_mut().filter(|t| t.chosen.is_some()) {
            Some(table) => {
                table.chosen = None;
                table.detail = None;
                table.grid.reset_selection();
            }
            None => return false,
        },
        _ => return false,
    }
    true
}

/// The keys of a graph, before those of the section. Returns whether the key was one of them.
fn graph_key(s: &mut State, ev: &KeyEvent, tx: &mut Tx) -> bool {
    let Some(shown) = s.graph() else { return false };
    let down = shown.view.as_ref().is_none_or(|v| v.down);
    let chosen = shown.chosen_item();
    let group = chosen.is_some_and(|i| shown.view.as_ref().is_some_and(|v| v.items[i].members > 0));
    match &ev.key {
        Key::Up | Key::Down | Key::Left | Key::Right if ev.mods.shift => {
            let by = match ev.key {
                Key::Up => [0.0, 60.0],
                Key::Down => [0.0, -60.0],
                Key::Left => [60.0, 0.0],
                _ => [-60.0, 0.0],
            };
            s.pan_graph(by, tx);
        }
        Key::Up | Key::Down | Key::Left | Key::Right => {
            let forward = matches!(ev.key, Key::Down | Key::Right);
            // The arrows that point the way the edges go follow them; the others step across.
            if matches!(ev.key, Key::Up | Key::Down) == down {
                s.follow_edge(forward, tx);
            } else {
                s.step_across(if forward { 1 } else { -1 }, tx);
            }
        }
        Key::Text(t) if t == "+" || t == "=" => s.zoom_graph(std::f32::consts::SQRT_2, tx),
        Key::Text(t) if t == "-" => s.zoom_graph(std::f32::consts::FRAC_1_SQRT_2, tx),
        Key::Text(t) if t == "0" => s.fit_graph(tx),
        Key::Text(t) if t == "g" => s.show_as_graph(false, tx),
        Key::Text(t) if t == "v" => s.toggle_graph_code(tx),
        Key::Text(t) if t == "a" && s.explore.flows().is_some() => s.toggle_flow_scope(tx),
        Key::Text(t) if t == "n" && s.explore.flows().is_some() => s.move_flow(1, tx),
        Key::Text(t) if t == "N" && s.explore.flows().is_some() => s.move_flow(-1, tx),
        Key::Text(t) if t == "f" => {
            if let Some(shown) = s.graph_shown_mut() {
                shown.find.focused = true;
                tx.focus("graph-find", false);
            }
        }
        Key::Text(t) if t == "o" => {
            if let Some(at) = chosen {
                s.toggle_node_group(at, tx);
            }
        }
        Key::Enter if group => {
            if let Some(at) = chosen {
                s.toggle_node_group(at, tx);
            }
        }
        Key::Enter if chosen.is_some() => open_in_files(s),
        Key::Escape if chosen.is_some() => s.choose_node(None, tx),
        _ => return false,
    }
    true
}

/// Show the file of the chosen row or step in the Files section.
pub(super) fn open_in_files(s: &mut State) {
    if let Some(spot) = s.explore.spot.clone() {
        s.open_code(&spot.file, spot.line);
    }
}

/// The hint of the keys that copy and travel.
pub(super) fn keys_of_table() -> String {
    format!("c copies the row, C all rows, [ ] go through results, {} opens the palette", command_key("K"))
}
