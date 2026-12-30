//! The panel that explains the chosen flow or node: what a model wrote about it, what can be said
//! without one, and links to related flows or neighbours.

use super::button;
use crate::state::State;
use crate::state::explore::Explained;
use crate::views::{marks, rich};
use chennai::agent::explain_flow::{Answer, Subject};
use chennai::agent::markdown::visible;
use chennai::flow_related::place_name;
use rune::{El, ScrollSpec, Tx, col, row, text};
use rune_kit::Kit;

pub use crate::state::explore::ROOMY;

/// Below this height of the window the panel is too low for two parts.
const LOW: f32 = 680.0;

/// The button that opens and closes the panel.
pub fn switch(s: &State, k: &Kit) -> El {
    let mut b = button("Explain  E", State::toggle_explainer);
    if s.explains() {
        b = b.variant(rune_kit::ButtonVariant::Contrast);
    }
    b.help("What happens here in words, and what is related to it").build(k).key("explain")
}

/// How wide the panel is beside something else.
pub fn width(window: f32) -> f32 {
    (window * 0.32).clamp(340.0, 520.0)
}

fn head(s: &State, k: &Kit, of: &Explained) -> El {
    let title = match &of.subject {
        Subject::Flow(flow) => marks::ends(k, &visible(&flow.source), &visible(&flow.sink), true),
        Subject::Method(method) => text(visible(&method.name)).font(k.ty.body_medium).color(k.c.text_base),
    };
    let mut out = row()
        .w_full()
        .gap(6.0)
        .items_center()
        .child(title.key("explain-title").grow(1.0).min_w(0.0).truncate());
    if s.has_explained_before() {
        out = out.child(button("Back  b", State::explained_before).help("To what you came from").build(k).key("explain-back"));
    }
    let (label, key) = match s.explanation(of) {
        _ if !s.app().is_some_and(|a| a.agent_enabled) => return out,
        Some(Answer::Waiting | Answer::Writing(_)) => {
            let stop = button("Stop", |s, _| s.stop_explainer());
            return out.child(crate::views::running(k)).child(stop.build(k).key("explain-stop"));
        }
        Some(Answer::Failed(_)) => ("Try again  r", "explain-ask"),
        Some(Answer::Done { .. }) => ("Ask again  r", "explain-ask"),
        None => ("Ask the model  r", "explain-ask"),
    };
    out.child(button(label, State::ask_explainer).build(k).key(key))
}

/// What the model wrote, or why there is nothing of it.
fn answer(s: &State, k: &Kit, of: &Explained) -> El {
    let quiet = |words: String| text(words).font(k.ty.small).color(k.c.text_muted).w_full().wrap();
    let out = col().key("explain-answer").w_full().gap(8.0);
    let Some(app) = s.app().filter(|a| a.agent_enabled) else {
        let words = "An explanation in prose needs a model, and the agent has none. What is below needs no model.";
        let set = button("Set up a model", State::open_model_settings).build(k).key("explain-settings");
        return out.child(quiet(words.into())).child(row().child(set));
    };
    let model = match app.explanations.model.as_str() {
        "" => "the model".to_string(),
        name => visible(name),
    };
    match s.explanation(of) {
        None => out.child(quiet(format!(
            "{model} can explain this in prose. Asking sends the steps or calls and a few lines of code around them. \
             Nothing is sent before you ask."
        ))),
        Some(Answer::Waiting) => out.child(quiet(format!("Asking {model}..."))),
        Some(Answer::Writing(words)) => out.child(crate::views::agent::prose(s, "explanation", words, true)),
        Some(Answer::Failed(why)) => {
            let words = text(format!("There is no explanation: {why}")).key("explain-failed").font(k.ty.ui).color(k.c.danger.fg);
            out.child(words.w_full().wrap().selectable(true))
        }
        Some(Answer::Done { text: words, note, tokens }) => {
            let used = tokens.map_or_else(String::new, |(input, output)| format!(" with {input} tokens in and {output} out"));
            out.child(crate::views::agent::prose(s, "explanation", words, false))
                .children(note.as_ref().map(|n| text(n.clone()).font(k.ty.small).color(k.c.warning.fg).w_full().wrap()))
                .child(quiet(format!("Written by {model}{used}. It can be wrong and is no verdict.")).key("explain-by"))
        }
    }
}

/// The diagram that needs no model.
fn diagram(k: &Kit, of: &Explained) -> El {
    // A line of a diagram keeps its spaces and is not wrapped.
    let lines = of.diagram.lines().map(|l| {
        let shown = if l.is_empty() { " " } else { l };
        text(shown.to_string()).font(k.ty.mono).color(k.c.text_base).selectable(true)
    });
    col()
        .key("explain-diagram")
        .role("group")
        .label("Diagram")
        .w_full()
        .padding(10.0)
        .radius(k.radius.md)
        .border(1.0, k.c.border_weak)
        .fill(rich::card_fill(k))
        .clip_rounded(k.radius.md)
        .children(lines)
}

/// A line that leads to a flow or a node. `label` says what `second` shows.
fn link(
    k: &Kit,
    key: String,
    first: String,
    second: El,
    label: &str,
    go: impl Fn(&mut State, &mut Tx) + 'static,
) -> El {
    col()
        .key(key)
        .w_full()
        .px(8.0)
        .py(4.0)
        .gap(1.0)
        .radius(k.radius.md)
        .role("link")
        .label(format!("{first}, {label}"))
        .focusable(true)
        .press_on_return()
        .on_press(move |s: &mut State, tx: &mut Tx| go(s, tx))
        .hover_fill(k.c.hover)
        .child(text(first).font(k.ty.ui).color(k.c.text_accent).w_full().truncate())
        .child(second)
}

/// The related flows, or the neighbours of a node, with a title that says how many there are.
fn links(s: &State, k: &Kit, of: &Explained) -> (String, Vec<El>) {
    match &of.subject {
        Subject::Flow(_) => {
            let flows = s.explore.flows().map(|f| f.set.flows.as_slice()).unwrap_or_default();
            let rows: Vec<El> = of
                .related
                .list
                .iter()
                .enumerate()
                .filter_map(|(i, related)| {
                    let (to, flow) = (related.flow, flows.get(related.flow)?);
                    let ends = [flow.steps.first(), flow.steps.last()].map(|s| s.map_or_else(String::new, place_name));
                    let (source, sink) = (visible(&flow.source), visible(&flow.sink));
                    let aside = s.explore.flows().is_some_and(|f| f.work.aside(to).is_some());
                    let ends = format!("{} to {}{}", ends[0], ends[1], if aside { ", set aside" } else { "" });
                    let label = visible(&format!("from source {source} to sink {sink}, {ends}"));
                    let line = row()
                        .w_full()
                        .gap(8.0)
                        .child(marks::ends(k, &source, &sink, false).font(k.ty.small).min_w(0.0).shrink().truncate())
                        .child(text(visible(&ends)).font(k.ty.small).color(k.c.text_muted).min_w(0.0).shrink().truncate());
                    Some(link(k, format!("related-{i}"), related.reason.clone(), line, &label, move |s, tx| s.go_to_flow(to, tx)))
                })
                .collect();
            let title = match (rows.len(), of.related.left_out) {
                (0, _) => "No related flow in this result".to_string(),
                (n, 0) => format!("Related flows, {n}"),
                (n, more) => format!("Related flows, {n} of {}", n + more),
            };
            (title, rows)
        }
        Subject::Method(method) => {
            let (before, after) = method.words();
            let all = method.before.iter().map(|n| (before, n)).chain(method.after.iter().map(|n| (after, n)));
            let rows: Vec<El> = all
                .enumerate()
                .map(|(i, (words, near))| {
                    let id = near.id.clone();
                    let place = near.place();
                    let about = if place.is_empty() { words.to_string() } else { format!("{words}, {place}") };
                    let line = text(about.clone()).font(k.ty.small).color(k.c.text_muted).w_full().truncate();
                    link(k, format!("related-{i}"), visible(&near.name), line, &about, move |s, tx| s.go_to_node(&id, tx))
                })
                .collect();
            let all = method.counts.0 + method.counts.1;
            let title = match rows.len() {
                0 => "Nothing is next to it in this graph".to_string(),
                n if n < all => format!("Next to it, {n} of {all}"),
                n => format!("Next to it, {n}"),
            };
            (title, rows)
        }
    }
}

/// The panel, which fills the place that it is given.
pub fn view(s: &State, k: &Kit) -> El {
    let panel = col()
        .key("explainer")
        .role("complementary")
        .label("Explanation")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .grow(1.0)
        .gap(8.0);
    let Some(of) = s.explained() else {
        let what = "Choose a node, and what it calls and what calls it is explained here.";
        return panel.child(crate::views::common::empty(k, "explain-none", "Nothing is chosen", what));
    };
    let mut body = col().w_full().gap(12.0).pr(8.0).child(answer(s, k, &of));
    // An answer has a diagram of its own.
    if !matches!(s.explanation(&of), Some(Answer::Writing(_) | Answer::Done { .. })) {
        body = body.child(diagram(k, &of));
    }
    let told = of.told.iter().map(|t| {
        col()
            .w_full()
            .gap(2.0)
            .child(text(t.heading).font(k.ty.ui_medium).color(k.c.text_base))
            .child(text(t.text.clone()).font(k.ty.ui).color(k.c.text_base).w_full().wrap().selectable(true))
    });
    let told = col()
        .key("explain-told")
        .w_full()
        .gap(8.0)
        .child(text("Without a model").font(k.ty.small_medium).color(k.c.text_muted))
        .children(told);
    let (title, links) = links(s, k, &of);
    // In a low window the links scroll with the rest, which would have no room above them.
    let low = s.window.get().1 < LOW;
    let room = (links.len() as f32 * 44.0).min((s.window.get().1 * 0.2).max(92.0));
    let related = col()
        .key("explain-related")
        .w_full()
        .gap(4.0)
        .child(text(title).key("related-title").font(k.ty.small_medium).color(k.c.text_muted))
        .child(match low {
            true => col().key("related-list").w_full().children(links),
            false => col().key("related-list").w_full().h(room).min_h(0.0).scroll(ScrollSpec::default()).children(links),
        });
    let scrolled = |body: El| col().key("explain-body").w_full().grow(1.0).min_h(0.0).scroll(ScrollSpec::default()).child(body);
    let panel = panel.child(head(s, k, &of));
    match low {
        true => panel.child(scrolled(body.child(told).child(related))),
        false => panel
            .child(scrolled(body.child(told)))
            .child(col().w_full().h(1.0).fill(k.c.border_weak))
            .child(related),
    }
}
