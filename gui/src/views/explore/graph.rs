//! A result as a graph beside the code of the chosen node: nodes that say what they are, edges
//! drawn on the GPU, a small map when not all of it is in view, and the same nodes and edges in
//! words for a screen reader.

use super::{BOTH, CODE, button, explainer, open_in_files};
use crate::state::State;
use crate::state::graph::{GraphShown, Item, NODE, Over, Role, View};
use crate::views::code::{self, Mark, MarkKind};
use crate::views::common::{self, tail};
use crate::views::marks;
use chennai::agent::markdown::visible;
use chennai::flows::scope::{self, Listed, Scope};
use rune::{
    Cursor, Cx, Drag, El, MagnifyEvent, Phase, PointerEvent, Shape, Tx, WheelEvent, canvas, col, el, row, text,
};
use rune_kit::{Kit, TextInput, WheelMode};
use std::collections::HashSet;
use std::sync::Arc;

/// The key of the place of the graph, which takes the focus when it is shown.
pub const GRAPH: &str = "graph";
/// Below this scale the nodes are boxes without words, which could not be read.
const WORDS_FROM: f32 = 0.42;
const MIN_SCALE: f32 = 0.04;
const MAX_SCALE: f32 = 2.0;
/// The size of the small map.
const MAP: [f32; 2] = [156.0, 108.0];
/// The straight pieces that each part of an edge is drawn with.
const PIECES: usize = 10;

/// The points that an edge passes from one node to the other, in the places of the graph. It
/// leaves and enters along the direction of the layers, as a curve.
fn route(view: &View, at: usize) -> Vec<[f32; 2]> {
    let link = &view.links[at];
    let (from, to) = (&view.items[link.from], &view.items[link.to]);
    let along = usize::from(view.down);
    let across = 1 - along;
    let [w, h] = NODE;
    if link.from == link.to {
        // Round the right side, back into the node.
        let [x, y] = from.at;
        let mut out = vec![[x + w, y + h * 0.3]];
        curve(&mut out, [x + w + 34.0, y - 8.0], [x + w + 34.0, y + h + 8.0], [x + w, y + h * 0.7]);
        return out;
    }
    let forward = to.at[along] >= from.at[along];
    let end = |item: &Item, leaving: bool| {
        let mut p = [item.at[0] + w / 2.0, item.at[1] + h / 2.0];
        p[along] += if leaving == forward { 0.5 } else { -0.5 } * NODE[along];
        p
    };
    let mut through = vec![end(from, true)];
    through.extend(&link.bends);
    through.push(end(to, false));
    let mut out = vec![through[0]];
    for pair in through.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        let mut half = [0.0; 2];
        half[along] = (b[along] - a[along]) / 2.0;
        // Nodes of one layer, joined by a cycle, are reached around.
        if half[along].abs() < 1.0 {
            half[across] = 0.0;
            half[along] = 30.0;
        }
        curve(&mut out, [a[0] + half[0], a[1] + half[1]], [b[0] - half[0], b[1] - half[1]], b);
    }
    out
}

/// Add the points of a cubic curve from the last point of `out`.
fn curve(out: &mut Vec<[f32; 2]>, one: [f32; 2], two: [f32; 2], end: [f32; 2]) {
    let start = out[out.len() - 1];
    for step in 1..=PIECES {
        let t = step as f32 / PIECES as f32;
        let u = 1.0 - t;
        let weights = [u * u * u, 3.0 * u * u * t, 3.0 * u * t * t, t * t * t];
        out.push([0, 1].map(|a| {
            weights[0] * start[a] + weights[1] * one[a] + weights[2] * two[a] + weights[3] * end[a]
        }));
    }
}

fn distance(p: [f32; 2], a: [f32; 2], b: [f32; 2]) -> f32 {
    let d = [b[0] - a[0], b[1] - a[1]];
    let length = d[0] * d[0] + d[1] * d[1];
    let t = if length > 0.0 { (((p[0] - a[0]) * d[0] + (p[1] - a[1]) * d[1]) / length).clamp(0.0, 1.0) } else { 0.0 };
    (p[0] - a[0] - d[0] * t).hypot(p[1] - a[1] - d[1] * t)
}

/// What is at `at` of the place of the graph.
fn hit(shown: &GraphShown, at: [f32; 2]) -> Option<Over> {
    let view = shown.view.as_ref()?;
    let p = shown.camera.screen_to_world(at);
    let inside = |i: &Item| (0..2).all(|a| p[a] >= i.at[a] && p[a] <= i.at[a] + NODE[a]);
    if let Some(node) = view.items.iter().position(inside) {
        return Some(Over::Item(node));
    }
    let near = 6.0 / shown.camera.scale().max(MIN_SCALE);
    let close = |i: usize| route(view, i).windows(2).any(|s| distance(p, s[0], s[1]) <= near);
    (0..view.links.len()).find(|&i| close(i)).map(Over::Link)
}

/// The nodes and edges that stay bright while something is pointed at.
fn lit(view: &View, over: Option<Over>) -> Option<(HashSet<usize>, HashSet<usize>)> {
    let over = over?;
    let links: HashSet<usize> = match over {
        Over::Item(n) => (0..view.links.len()).filter(|&i| view.links[i].from == n || view.links[i].to == n).collect(),
        Over::Link(l) => HashSet::from([l]),
    };
    let mut nodes: HashSet<usize> = links.iter().filter_map(|&i| view.links.get(i)).flat_map(|l| [l.from, l.to]).collect();
    if let Over::Item(n) = over {
        nodes.insert(n);
    }
    Some((nodes, links))
}

/// The edges, and at small scales the nodes, as one drawing in the points of the place.
fn drawing(k: &Kit, shown: &GraphShown, view: &View, size: [f32; 2], boxes: bool) -> Shape {
    let camera = &shown.camera;
    let scale = camera.scale();
    let chosen = shown.chosen_item();
    let lit = lit(view, shown.over);
    let seen = |p: &[[f32; 2]]| {
        let low = p.iter().fold([f32::MAX; 2], |m, p| [m[0].min(p[0]), m[1].min(p[1])]);
        let high = p.iter().fold([f32::MIN; 2], |m, p| [m[0].max(p[0]), m[1].max(p[1])]);
        (0..2).all(|a| high[a] >= 0.0 && low[a] <= size[a])
    };
    let mut out = Shape::new();
    for i in 0..view.links.len() {
        let points: Vec<[f32; 2]> = route(view, i).into_iter().map(|p| camera.world_to_screen(p)).collect();
        if !seen(&points) {
            continue;
        }
        let link = &view.links[i];
        let strong = chosen.is_some_and(|c| link.from == c || link.to == c)
            || lit.as_ref().is_some_and(|(_, links)| links.contains(&i));
        let mut color = if strong { k.c.text_accent } else { k.c.icon_muted };
        if lit.as_ref().is_some_and(|(_, links)| !links.contains(&i)) {
            color = color.alpha(0.18);
        }
        let width = if strong { 2.0 } else { 1.25 };
        let end = points[points.len() - 1];
        let before = points[points.len() - 3];
        let d = [end[0] - before[0], end[1] - before[1]];
        let length = d[0].hypot(d[1]).max(0.001);
        let (u, long) = ([d[0] / length, d[1] / length], (9.0 * scale).clamp(5.0, 11.0));
        let back = [end[0] - u[0] * long, end[1] - u[1] * long];
        let side = [-u[1] * long * 0.5, u[0] * long * 0.5];
        out = out.stroke(points, width, color).fill(
            vec![end, [back[0] + side[0], back[1] + side[1]], [back[0] - side[0], back[1] - side[1]]],
            color,
        );
    }
    if boxes {
        for (i, item) in view.items.iter().enumerate() {
            let at = camera.world_to_screen(item.at);
            let rect = [at[0], at[1], NODE[0] * scale, NODE[1] * scale];
            if !seen(&[at, [at[0] + rect[2], at[1] + rect[3]]]) {
                continue;
            }
            let mut color = marks::color(k, item.role);
            if chosen == Some(i) {
                color = k.c.text_base;
            }
            if lit.as_ref().is_some_and(|(nodes, _)| !nodes.contains(&i)) {
                color = color.alpha(0.25);
            }
            out = out.rounded_rect(rect, 6.0 * scale, color);
        }
    }
    out
}

/// A node in words: what it is, where, and what it is joined to.
fn words(view: &View, at: usize, chosen: Option<usize>) -> String {
    let item = &view.items[at];
    let names = |list: &[usize]| {
        let mut names: Vec<&str> = list.iter().take(8).map(|&i| view.items[i].title.as_str()).collect();
        let more = list.len().saturating_sub(names.len());
        let more = format!("{more} more");
        if list.len() > 8 {
            names.push(&more);
        }
        names.join(", ")
    };
    let kind = match (item.members, item.role.word()) {
        (0, word) => word.unwrap_or("node").to_string(),
        (_, _) => "closed group".to_string(),
    };
    let detail = match item.members {
        0 => item.place(),
        _ => item.under.clone(),
    };
    let mut out = format!("{kind} {}, {detail}", item.title);
    if !item.before.is_empty() {
        out.push_str(&format!(". Comes from {}", names(&item.before)));
    }
    if !item.next.is_empty() {
        out.push_str(&format!(". Leads to {}", names(&item.next)));
    }
    if chosen.is_some_and(|c| item.next.contains(&c) || item.before.contains(&c)) {
        out.push_str(". Next to the chosen node");
    }
    out
}

fn node(k: &Kit, view: &View, at: usize, chosen: Option<usize>, dim: bool) -> El {
    let item = &view.items[at];
    let is_chosen = chosen == Some(at);
    let near = chosen.is_some_and(|c| c != at && (item.next.contains(&c) || item.before.contains(&c)));
    let role = marks::color(k, item.role);
    let (border, color) = match (is_chosen, near) {
        (true, _) => (3.0, k.c.text_base),
        (false, true) => (2.0, k.c.text_accent),
        (false, false) if item.role == Role::Sink => (2.5, role),
        (false, false) => (1.0, if item.role == Role::Other { k.c.border_base } else { role }),
    };
    let fill = match item.role {
        Role::Other => k.c.layer_01,
        _ => rune_kit::over(role.alpha(0.13), k.c.layer_01),
    };
    let inset = if item.role == Role::Source { 22.0 } else { 12.0 };
    let title = text(item.title.clone()).font(k.ty.mono).color(k.c.text_base).w_full().truncate();
    let under_color = if item.role == Role::Other { k.c.text_muted } else { role };
    let under = match item.role {
        Role::Other => item.under.clone(),
        role => format!("{} {}", role.glyph(), item.under),
    };
    let under = text(under).font(k.ty.small).color(under_color).w_full().truncate();
    let mut out = col()
        .key(format!("gn-{at}"))
        .absolute(item.at[0], item.at[1])
        .size(NODE[0], NODE[1])
        .px(inset)
        .justify_center()
        .gap(1.0)
        .radius(marks::radius(item.role))
        .fill(fill)
        .border(border, color)
        .role("option")
        .a11y_selected(is_chosen)
        .label(words(view, at, chosen))
        .cursor(Cursor::Pointer)
        .child(title)
        .child(under);
    if item.members > 0 {
        // A second card behind says that there is more in it.
        out = out.shadow(5.0, 0.0, k.c.border_base);
    }
    if dim {
        out = out.opacity(0.28);
    }
    out
}

/// Press on a node or the background: a click chooses, and a drag pans.
fn drag(s: &mut State, d: &mut Drag, tx: &mut Tx) {
    if d.phase == Phase::Down {
        tx.focus(GRAPH, false);
    }
    let click = d.phase == Phase::Up && !d.cancelled() && d.dx.hypot(d.dy) < 4.0;
    let at = [d.start_x, d.start_y];
    let Some(shown) = s.graph_shown_mut() else { return };
    shown.camera.handle_drag(d, tx);
    if click {
        match hit(shown, at) {
            Some(Over::Item(node)) => s.press_node(node, tx),
            Some(Over::Link(_)) => {}
            None => s.choose_node(None, tx),
        }
    }
}

fn wheel(s: &mut State, ev: WheelEvent, tx: &mut Tx) -> bool {
    let Some(shown) = s.graph_shown_mut() else { return false };
    // The wheel zooms as well as two fingers do, which pan.
    shown.camera.handle_wheel_with_mode(ev, WheelMode::Zoom, tx)
}

fn pinch(s: &mut State, ev: MagnifyEvent, tx: &mut Tx) -> bool {
    let Some(shown) = s.graph_shown_mut() else { return false };
    shown.camera.handle_magnify_with_mode(ev, WheelMode::Zoom, tx)
}

fn moved(s: &mut State, ev: PointerEvent, tx: &mut Tx) {
    let over = match s.graph_shown_mut() {
        Some(shown) if !ev.pressing => hit(shown, [ev.x, ev.y]),
        _ => return,
    };
    if !s.over_graph(over) {
        tx.live_only();
    }
}

/// The small map: where all nodes are and which part is in view. A press goes there.
fn map(k: &Kit, shown: &GraphShown, view: &View, size: [f32; 2]) -> El {
    // A small place has a small map.
    let of = [MAP[0].min(size[0] * 0.25), MAP[1].min(size[1] * 0.32)];
    let fit = (of[0] / view.size[0].max(1.0)).min(of[1] / view.size[1].max(1.0)) * 0.92;
    let origin = [0, 1].map(|a| (of[a] - view.size[a] * fit) / 2.0);
    let mut shape = Shape::new();
    for item in &view.items {
        let at = [0, 1].map(|a| origin[a] + item.at[a] * fit);
        let rect = [at[0], at[1], (NODE[0] * fit).max(2.0), (NODE[1] * fit).max(2.0)];
        shape = shape.rect(rect, marks::color(k, item.role));
    }
    // The part of the graph that the place shows, kept inside the map.
    let from = shown.camera.screen_to_world([0.0, 0.0]);
    let to = shown.camera.screen_to_world(size);
    let low = [0, 1].map(|a| (origin[a] + from[a] * fit).clamp(1.0, of[a] - 1.0));
    let high = [0, 1].map(|a| (origin[a] + to[a] * fit).clamp(1.0, of[a] - 1.0));
    let frame = vec![low, [high[0], low[1]], high, [low[0], high[1]], low];
    shape = shape.stroke(frame, 1.5, k.c.text_base);
    // The corner that covers the fewest nodes, the lower right one when none covers any.
    let right = [size[0] - of[0] - 8.0, size[1] - of[1] - 8.0];
    let corners = [right, [8.0, right[1]], [right[0], 8.0], [8.0, 8.0]];
    let covered = |corner: &[f32; 2]| {
        let under = view.items.iter().filter(|item| {
            let from = shown.camera.world_to_screen(item.at);
            let to = shown.camera.world_to_screen([item.at[0] + NODE[0], item.at[1] + NODE[1]]);
            (0..2).all(|a| from[a] < corner[a] + of[a] && to[a] > corner[a])
        });
        under.count()
    };
    let corner = corners.into_iter().min_by_key(covered).unwrap_or(right);
    el().key("graph-map")
        .absolute(corner[0], corner[1])
        .size(of[0], of[1])
        .radius(k.radius.md)
        .border(1.0, k.c.border_strong)
        // Nothing behind the map shows through it.
        .fill(rune_kit::over(k.c.layer_01, k.c.bg_base.alpha(1.0)))
        .role("button")
        .label("Map of the graph. Press a place to go there.")
        .on_drag(move |s: &mut State, d: &mut Drag, tx: &mut Tx| {
            let to = [0, 1].map(|a| ([d.x, d.y][a] - origin[a]) / fit);
            if let Some(shown) = s.graph_shown_mut() {
                let here = shown.camera.screen_to_world([size[0] / 2.0, size[1] / 2.0]);
                let scale = shown.camera.scale();
                shown.camera.pan_by([(here[0] - to[0]) * scale, (here[1] - to[1]) * scale], tx);
            }
        })
        .child(canvas(shape).size(of[0], of[1]).a11y_hidden())
}

/// The place where the graph is drawn.
fn pane(k: &Kit, cx: &mut Cx<State>, shown: &GraphShown, view: Arc<View>, fallback: [f32; 2]) -> El {
    let size = cx.layout_size(GRAPH).unwrap_or(fallback);
    let size = size.map(|v| v.max(40.0));
    let mut geometry = shown.camera.geom();
    (geometry.content, geometry.viewport) = (view.size.map(|v| v.max(1.0)), size);
    (geometry.padding, geometry.min_scale, geometry.max_scale) = (20.0, MIN_SCALE, MAX_SCALE);
    shown.camera.measure(geometry);
    let scale = shown.camera.scale();
    // A screen reader is told about every node; otherwise only those in view are built.
    let all = cx.a11y_active();
    let boxes = scale < WORDS_FROM && !all;
    let chosen = shown.chosen_item();
    let lit = lit(&view, shown.over);
    let origin = shown.camera.world_to_screen([0.0, 0.0]);
    let low = shown.camera.screen_to_world([0.0, 0.0]);
    let high = shown.camera.screen_to_world(size);
    let mut nodes = Vec::new();
    if !boxes {
        for (i, item) in view.items.iter().enumerate() {
            let near = (0..2).all(|a| item.at[a] <= high[a] && item.at[a] + NODE[a] >= low[a]);
            if near || all || chosen == Some(i) {
                let dim = lit.as_ref().is_some_and(|(nodes, _)| !nodes.contains(&i));
                // For a screen reader; a click of the pointer is taken by the place around it.
                nodes.push(node(k, &view, i, chosen, dim).on_press(move |s: &mut State, tx: &mut Tx| s.press_node(i, tx)));
            }
        }
    }
    let label = format!(
        "Graph of {} nodes and {} edges. The arrow keys go along the edges, Enter opens a node.",
        view.items.len(),
        view.links.len()
    );
    let world = el()
        .key("graph-nodes")
        .role("listbox")
        .label("Nodes of the graph")
        .absolute(origin[0], origin[1])
        .size(1.0, 1.0)
        .origin(0.0, 0.0)
        .scale(scale)
        .instant_changes()
        .children(nodes);
    let fits = shown.camera.content_rect();
    let whole = fits[0] >= -1.0 && fits[1] >= -1.0 && fits[0] + fits[2] <= size[0] + 1.0 && fits[1] + fits[3] <= size[1] + 1.0;
    let mut out = el()
        .key(GRAPH)
        .role("group")
        .label(label)
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .radius(k.radius.md)
        .border(1.0, k.c.border_weak)
        .fill(k.c.bg_base)
        .clip_rounded(k.radius.md)
        .focusable(true)
        .cursor(if shown.over.is_some() { Cursor::Pointer } else { Cursor::Grab })
        .on_drag(drag)
        .on_wheel(wheel)
        .on_magnify(pinch)
        .on_pointer_move_local(moved)
        .on_layout_tx(|s: &mut State, [_, _, w, h], tx| s.place_graph([w, h], tx))
        .on_hover_change(|s: &mut State, on: bool, _: &mut Tx| {
            if !on {
                s.over_graph(None);
            }
        })
        .child(canvas(drawing(k, shown, &view, size, boxes)).key("graph-edges").absolute(0.0, 0.0).size(size[0], size[1]).a11y_hidden())
        .child(world);
    if !whole {
        out = out.child(map(k, shown, &view, size));
    }
    out
}

/// What the graph leaves out, in words.
fn note(view: &View) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(by) = view.grouped {
        let closed = view.items.iter().filter(|i| i.members > 0).count();
        if closed > 0 {
            parts.push(format!("Grouped by {by}. Click a group or press o to open it."));
        }
    }
    if view.left_out > 0 {
        parts.push(format!("{} of {} nodes are not drawn; the list has all of them.", view.left_out, view.nodes));
    }
    if view.cut {
        parts.push("The result was cut off at a limit, so there may be more.".into());
    }
    (!parts.is_empty()).then(|| parts.join(" "))
}

/// What a graph covers that is not one of flows.
fn scope_of(s: &State, shown: &GraphShown) -> Option<String> {
    let table = s.explore.table()?;
    if shown.tree {
        return Some(scope::of_call_tree(&table.detail.as_ref()?.call_tree));
    }
    if shown.view.as_ref().is_some_and(|v| v.cut) {
        return Some("Part of the result, cut off at a limit".into());
    }
    let filtered = !table.filter.text.trim().is_empty();
    Some(if filtered { "The whole result, without the filter of the list" } else { "The whole result" }.into())
}

/// What the graph covers. For flows this has the switch between one and all of them, and the way
/// to the flows beside the chosen one.
fn scope_bar(s: &State, k: &Kit, graph: &GraphShown, narrow: bool) -> Option<El> {
    let Some(shown) = s.explore.flows() else {
        let words = text(scope_of(s, graph)?).key("graph-scope").font(k.ty.ui).color(k.c.text_muted);
        return Some(row().key("scope-bar").w_full().child(words.role("status").w_full().truncate()));
    };
    let counts = shown.counts();
    let one = s.explore.flow_scope == Scope::One;
    let which = match shown.chosen().filter(|_| one) {
        Some(flow) => row()
            .gap(8.0)
            .items_center()
            .label(counts.one(flow))
            .child(text(format!("{}:", counts.place())).font(k.ty.ui_medium).color(k.c.text_base))
            .child(marks::ends(k, &visible(&flow.source), &visible(&flow.sink), true).shrink().min_w(0.0).truncate()),
        None => row().child(text(counts.all()).font(k.ty.ui_medium).color(k.c.text_base)),
    };
    let left_out = counts.left_out().map(|words| text(words).key("scope-left-out").font(k.ty.small).color(k.c.text_muted).shrink().truncate());
    let step = |id: &str, label: &str, by: isize, end: bool| {
        button(label, move |s, tx| s.move_flow(by, tx)).disabled(end).build(k).key(id.to_string())
    };
    let names = if narrow { ["This flow", "All  a"] } else { ["This flow", "All flows  a"] };
    let pick = |s: &mut State, i: usize, tx: &mut Tx| s.set_flow_scope(if i == 0 { Scope::One } else { Scope::All }, tx);
    let through = s.flows_through_node().len();
    // In a graph of several flows only words can tell which of them the commands are about.
    let chosen = shown.chosen().filter(|_| !one && shown.listed.len() > 1).map(|flow| {
        row()
            .key("chosen-flow")
            .role("status")
            .label(counts.chosen(flow, through))
            .w_full()
            .gap(8.0)
            .items_center()
            .child(text(format!("Chosen: {}:", counts.place())).font(k.ty.small_medium).color(k.c.text_base))
            .child(marks::ends(k, &visible(&flow.source), &visible(&flow.sink), true).shrink().min_w(0.0).truncate())
            .children(Listed::through(through).map(|words| text(words).font(k.ty.small).color(k.c.text_muted)))
    });
    let bar =
        row()
            .w_full()
            .gap(8.0)
            .items_center()
            .child(common::tabs(k, "scope", "Flows in the graph", &names, usize::from(!one), pick))
            .child(which.key("graph-scope").role("status").shrink().min_w(0.0))
            .children(left_out)
            .child(col().grow(1.0))
            .child(step("flow-before", "Previous flow  N", -1, shown.flow == 0))
            .child(step("flow-after", "Next flow  n", 1, shown.flow + 1 >= shown.listed.len()));
    Some(col().key("graph-covers").w_full().gap(4.0).child(bar).children(chosen))
}

fn bar(s: &State, k: &Kit, shown: &GraphShown, narrow: bool) -> El {
    let view = shown.view.as_deref();
    let title = view.map_or("", |v| v.title.as_str());
    let title = if title.is_empty() { "Graph" } else { title };
    let counts = view.map_or_else(String::new, |v| {
        let group = v.items.iter().filter(|i| i.members > 0).count();
        let groups = if group > 0 { format!(", {group} groups") } else { String::new() };
        format!("{} nodes, {} edges{groups}", v.nodes, v.links.len())
    });
    let matches = shown.matches();
    let find = TextInput::new(&shown.find)
        .label("Find a node")
        .placeholder("Find a node  f")
        .on_edit(|s: &mut State| {
            // The field is only drawn while a graph is shown.
            if s.graph().is_none() {
                return &mut s.explore.line;
            }
            &mut s.graph_shown_mut().expect("a graph is shown").find
        })
        .on_key_preview(|s: &mut State, ev, tx| match ev.key {
            rune::Key::Enter => {
                s.find_node(tx);
                true
            }
            rune::Key::Escape => {
                if let Some(shown) = s.graph_shown_mut() {
                    shown.find = Default::default();
                }
                tx.focus(GRAPH, false);
                true
            }
            _ => false,
        })
        .build(k)
        .key("graph-find")
        .w(if narrow { 126.0 } else { 200.0 });
    let mut out = row()
        .key("graph-bar")
        .w_full()
        .gap(8.0)
        .items_center()
        .child(super::switch(s, k))
        .child(text(title.to_string()).font(k.ty.body_medium).color(k.c.text_base).shrink().truncate())
        .child(text(counts).key("graph-count").font(k.ty.small).color(k.c.text_muted).grow(1.0).min_w(0.0).truncate())
        .child(find);
    if !shown.find.text.trim().is_empty() {
        let found = format!("{} found", matches.len());
        out = out.child(text(found).key("graph-found").font(k.ty.small).color(k.c.text_muted));
    }
    out.child(explainer::switch(s, k))
        .child(button("Code  v", State::toggle_graph_code).build(k).key("graph-code"))
        .child(button("Fit  0", State::fit_graph).build(k).key("graph-fit"))
        .child(button("\u{2212}", |s, tx| s.zoom_graph(std::f32::consts::FRAC_1_SQRT_2, tx)).help("Zoom out  -").build(k).key("graph-out"))
        .child(button("+", |s, tx| s.zoom_graph(std::f32::consts::SQRT_2, tx)).help("Zoom in  +").build(k).key("graph-in"))
        .child(crate::views::export::button(s, k))
}

/// The code of the chosen node, with the other nodes of its file marked.
fn code_of_node(s: &State, k: &Kit, shown: &GraphShown) -> El {
    let chosen = shown.view.as_ref().zip(shown.chosen_item());
    // Without the places there is no node to check the code against yet.
    let known = shown.view.is_none() || chosen.is_some_and(|(v, i)| v.items[i].members == 0);
    let Some(spot) = s.explore.spot.as_ref().filter(|_| known) else {
        return code::message(k, CODE, "Choose a node to see its code.");
    };
    let marks: Vec<Mark> = chosen
        .iter()
        .flat_map(|(view, at)| view.items.iter().enumerate().map(move |(i, item)| (i == *at, item)))
        .filter(|(_, item)| item.members == 0 && item.line > 0 && spot.file.ends_with(item.file.as_str()))
        .map(|(chosen, item)| Mark {
            line: item.line,
            kind: if chosen { MarkKind::Chosen } else { MarkKind::Other },
            role: item.role,
            label: String::new(),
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
        .child(text(tail(&place, 34)).key("code-path").font(k.ty.small).color(k.c.text_muted).grow(1.0).min_w(0.0).truncate())
        .child(button("Open  e", |s, _| open_in_files(s)).build(k).key("open-file"));
    col().grow(1.0).min_w(0.0).min_h(0.0).h_full().w_full().gap(6.0).child(head).child(body)
}

pub fn view(s: &State, k: &Kit, cx: &mut Cx<State>, shown: &GraphShown, narrow: bool, height: f32) -> El {
    let out = col().key("graph-view").w_full().grow(1.0).min_h(0.0).gap(8.0).child(bar(s, k, shown, narrow)).children(scope_bar(s, k, shown, narrow));
    let Some(view) = shown.view.clone() else {
        let working = common::empty(k, "graph-working", "Drawing the graph", "The nodes are being read and placed.");
        return out.child(row().w_full().justify_center().child(crate::views::running(k))).child(working);
    };
    if view.items.is_empty() {
        return out.child(common::empty(k, "graph-none", "Nothing to draw", "The result has no node."));
    }
    let (width, _) = s.window.get();
    // A small window starts with the graph alone, a wide one with the code beside it.
    let explained = s.explains();
    let coded = narrow == s.explore.code_flipped && (!explained || width >= BOTH);
    let side = match (narrow, coded) {
        (false, true) => width - 640.0,
        _ => width - 240.0,
    };
    let below = if narrow { height * if coded { 0.3 } else { 0.55 } } else { height - 260.0 };
    let side = if explained && !narrow { side.min(width - 240.0) - explainer::width(width) } else { side };
    let below = if explained && narrow { height * 0.26 } else { below };
    let note = note(&view);
    let graph = pane(k, cx, shown, view, [side.max(240.0), below.max(160.0)]);
    let graph = col().grow(1.0).min_w(0.0).min_h(0.0).w_full().h_full().child(graph);
    let body = match narrow {
        true => {
            let code = coded.then(|| col().w_full().h((height * 0.24).max(100.0)).min_h(0.0).child(code_of_node(s, k, shown)));
            let panel = explained.then(|| col().w_full().h((height * 0.38).max(180.0)).min_h(0.0).child(explainer::view(s, k)));
            col().w_full().grow(1.0).min_h(0.0).gap(8.0).child(graph).children(code).children(panel)
        }
        false => {
            let code = coded.then(|| {
                col().w((width * 0.28).clamp(300.0, 460.0)).h_full().min_h(0.0).child(code_of_node(s, k, shown))
            });
            let panel = explained.then(|| col().w(explainer::width(width)).h_full().min_h(0.0).child(explainer::view(s, k)));
            row().w_full().grow(1.0).min_h(0.0).gap(10.0).child(graph).children(code).children(panel)
        }
    };
    let mut out = out;
    if let Some(note) = note {
        out = out.child(text(note).key("graph-note").font(k.ty.small).color(k.c.text_muted).w_full().wrap());
    }
    let hint = text("Arrows follow edges and step across a layer, Shift+arrows pan, + and - zoom, g shows the list.")
        .font(k.ty.small)
        .color(k.c.text_faint)
        .w_full()
        .truncate();
    out.child(body.key("graph-body")).children((!narrow).then(|| hint.key("graph-hint")))
}
