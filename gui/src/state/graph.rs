//! A result shown as a graph: which of its nodes are shown, where they are, and where the user is
//! in it. Large graphs show their nodes grouped by file or method, and a group opens on request.
//! The places are worked out on a thread.

use super::State;
use super::explore::{Data, FlowsShown};
use super::export::Job;
use chennai::layout::{self, Input};
use chennai::agent::markdown::visible;
use chennai::graph::{Graph, Node};
use chennai::model::{Flow, FlowSet};
use chennai::present::Spot;
use rune::{TextEdit, Tx};
use rune_kit::ZoomPan;
use rune_kit::zoom_pan::ZoomPanView;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The size of every node, and the room between them.
pub const NODE: [f32; 2] = [208.0, 50.0];
pub const GAP: [f32; 2] = [14.0, 54.0];
/// Above this many nodes, those of a file or method start as one.
pub const GROUP_ABOVE: usize = 150;
/// The most that are drawn at once. The rest is said to be left out, and the list has all.
pub const MOST_SHOWN: usize = 800;
/// A graph that fits only below this scale is shown at it, from its start, since its words would
/// not be read. `0` shows all of it.
const READABLE: f32 = 0.75;
/// The most characters of a label.
const LABEL: usize = 120;

pub use chennai::marks::Role;

/// Where the graph of a result comes from.
#[derive(Clone)]
pub enum Source {
    Flows(Arc<FlowSet>, Vec<usize>),
    Given(Arc<Graph>),
    /// Made as for a file of the result, which may ask the engine.
    Asked(Box<Job>),
}

/// The graph of the listed flows.
fn of_listed(set: &FlowSet, listed: &[usize]) -> Graph {
    let flows = listed.iter().filter_map(|&i| set.flows.get(i)).cloned().collect();
    let mut graph = Graph::of_flows(&FlowSet { title: set.title.clone(), flows, ..set.clone() });
    // That the search stopped at a limit says nothing about a flow that it found.
    graph.cut = set.capped && listed.len() > 1;
    graph
}

/// The place of the chosen step, by which its node is found.
fn step_of(flows: &FlowsShown) -> Option<(String, u32, String)> {
    let step = flows.chosen_step()?;
    Some((step.file.clone(), u32::try_from(step.line).unwrap_or(0), step.code.clone()))
}

/// The node at this line of a graph of flows, the one with this code when the line has several.
fn node_at(graph: &Graph, (file, line, code): &(String, u32, String)) -> Option<String> {
    let mut here = graph.nodes.iter().filter(|n| n.file == *file && n.line == *line);
    let first = here.next()?;
    let same = std::iter::once(first).chain(here).find(|n| n.label == *code);
    Some(same.unwrap_or(first).id.clone())
}

/// The first step of a flow that is drawn as this node.
fn step_at(flow: &Flow, node: &Node) -> Option<usize> {
    flow.steps.iter().position(|s| s.file == node.file && s.line == i64::from(node.line) && s.code == node.label)
}

/// A node as it is drawn: one of the graph, or several as one.
#[derive(Debug, Clone, PartialEq)]
pub struct Item {
    pub id: String,
    pub title: String,
    pub under: String,
    pub role: Role,
    pub file: String,
    pub line: u32,
    /// How many nodes it stands for when it is a closed group, else 0.
    pub members: usize,
    /// The open group that it belongs to.
    pub group: Option<String>,
    pub at: [f32; 2],
    /// The items that edges lead to and come from, in their order across the layer.
    pub next: Vec<usize>,
    pub before: Vec<usize>,
}

impl Item {
    pub fn rect(&self) -> [f32; 4] {
        [self.at[0], self.at[1], NODE[0], NODE[1]]
    }

    /// Where it is, in words.
    pub fn place(&self) -> String {
        match (self.file.is_empty(), self.line) {
            (true, _) => String::new(),
            (false, 0) => visible(&self.file),
            (false, line) => visible(&format!("{}:{line}", self.file)),
        }
    }
}

/// An edge as it is drawn.
#[derive(Debug, Clone, PartialEq)]
pub struct Link {
    pub from: usize,
    pub to: usize,
    pub bends: Vec<[f32; 2]>,
}

/// The graph with its places.
#[derive(Debug, Default)]
pub struct View {
    pub title: String,
    pub items: Vec<Item>,
    pub links: Vec<Link>,
    pub size: [f32; 2],
    /// Whether edges go down; otherwise to the right.
    pub down: bool,
    /// The nodes of the graph, and how many of them are neither drawn nor part of a drawn group.
    pub nodes: usize,
    pub left_out: usize,
    pub cut: bool,
    /// What the groups are of, `file` or `method`, when there are any.
    pub grouped: Option<&'static str>,
}

fn name_of_file(file: &str) -> &str {
    file.rsplit(['/', '\\']).next().unwrap_or(file)
}

/// The last two parts of a path, for files of the same name.
fn name_with_folder(file: &str) -> &str {
    let from = file.rmatch_indices(['/', '\\']).nth(1).map_or(0, |(i, _)| i + 1);
    &file[from..]
}

/// The first line of a label, no longer than a node can use.
fn short(label: &str) -> String {
    let label = label.trim().lines().next().unwrap_or_default();
    let mut out: String = label.chars().take(LABEL).collect();
    if label.chars().count() > LABEL {
        out.push('\u{2026}');
    }
    visible(&out)
}

/// What a node is grouped by.
fn key_of<'a>(node: &'a Node, by: &str) -> &'a str {
    match by {
        "method" => node.more.iter().find(|(name, _)| name == "method").map_or("", |(_, v)| v.as_str()),
        _ => &node.file,
    }
}

/// The items of `graph` with the groups in `open` opened.
fn items_of(graph: &Graph, open: &BTreeSet<String>) -> (Vec<Item>, HashMap<usize, usize>, usize, Option<&'static str>) {
    let nodes = &graph.nodes;
    let grouped = (nodes.len() > GROUP_ABOVE).then(|| {
        let mut files = nodes.iter().map(|n| n.file.as_str()).filter(|f| !f.is_empty());
        let first = files.next();
        if files.any(|f| Some(f) != first) { "file" } else { "method" }
    });
    // The nodes of each group, in the order in which the graph first names it.
    let mut groups: Vec<(&str, Vec<usize>)> = Vec::new();
    let mut at: HashMap<&str, usize> = HashMap::new();
    for (i, node) in nodes.iter().enumerate() {
        let key = grouped.map_or("", |by| key_of(node, by));
        match at.get(key) {
            Some(&g) if !key.is_empty() => groups[g].1.push(i),
            _ => {
                at.insert(key, groups.len());
                groups.push((key, vec![i]));
            }
        }
    }
    let mut names: HashMap<&str, usize> = HashMap::new();
    if grouped == Some("file") {
        groups.iter().for_each(|(key, _)| *names.entry(name_of_file(key)).or_default() += 1);
    }
    let mut items = Vec::new();
    // Where each node is drawn.
    let mut place = HashMap::new();
    let mut left_out = 0;
    // What is drawn for the groups that are still to come.
    let mut waiting = groups.len();
    for (key, members) in groups {
        waiting -= 1;
        let id = format!("group:{key}");
        let closed = members.len() > 1 && !open.contains(&id);
        let room = MOST_SHOWN.saturating_sub(items.len());
        if room == 0 {
            left_out += members.len();
            continue;
        }
        if closed {
            // A file with a check in it is not one.
            let role = members.iter().map(|&i| Role::of(&nodes[i].kind)).max().filter(|r| *r >= Role::Source).unwrap_or_default();
            let sinks = members.iter().filter(|&&i| Role::of(&nodes[i].kind) == Role::Sink).count();
            let sources = members.iter().filter(|&&i| Role::of(&nodes[i].kind) == Role::Source).count();
            let mut under = format!("{} nodes", members.len());
            for (count, word) in [(sources, "source"), (sinks, "sink")] {
                if count > 0 {
                    under.push_str(&format!(", {count} {word}{}", if count == 1 { "" } else { "s" }));
                }
            }
            let file = &nodes[members[0]].file;
            let title = match names.get(name_of_file(key)) {
                Some(2..) => name_with_folder(key),
                Some(_) => name_of_file(key),
                None => key,
            };
            members.iter().for_each(|&i| {
                place.insert(i, items.len());
            });
            items.push(Item {
                id,
                title: short(title),
                under,
                role,
                file: file.clone(),
                line: 0,
                members: members.len(),
                group: None,
                at: [0.0; 2],
                next: Vec::new(),
                before: Vec::new(),
            });
            continue;
        }
        // Leave a place for each of the groups that follow.
        let room = room.saturating_sub(waiting.min(room - 1));
        left_out += members.len().saturating_sub(room);
        let group = (members.len() > 1).then_some(id);
        for &i in members.iter().take(room) {
            let node = &nodes[i];
            let role = Role::of(&node.kind);
            let kind = role.word().map_or_else(|| visible(&node.kind), String::from);
            let spot = match (node.file.is_empty(), node.line) {
                (true, _) => String::new(),
                (false, 0) => name_of_file(&node.file).to_string(),
                (false, line) => format!("{}:{line}", name_of_file(&node.file)),
            };
            let under = [kind, visible(&spot)].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join("  \u{b7}  ");
            place.insert(i, items.len());
            items.push(Item {
                id: node.id.clone(),
                title: short(&node.label),
                under,
                role,
                file: node.file.clone(),
                line: node.line,
                members: 0,
                group: group.clone(),
                at: [0.0; 2],
                next: Vec::new(),
                before: Vec::new(),
            });
        }
    }
    (items, place, left_out, grouped)
}

/// The view of `graph` with the groups in `open` opened, laid out for a place of this shape.
pub fn lay_out(graph: &Graph, open: &BTreeSet<String>, aspect: f32) -> View {
    let (mut items, place, left_out, grouped) = items_of(graph, open);
    let number: HashMap<&str, usize> = graph.nodes.iter().enumerate().map(|(i, n)| (n.id.as_str(), i)).collect();
    let mut seen = HashSet::new();
    let edges: Vec<(usize, usize)> = graph
        .edges
        .iter()
        .filter_map(|e| {
            let from = *place.get(number.get(e.from.as_str())?)?;
            let to = *place.get(number.get(e.to.as_str())?)?;
            // An edge inside a closed group is not drawn; one of a node to itself is.
            (from != to || items[from].members == 0).then_some((from, to))
        })
        .filter(|edge| seen.insert(*edge))
        .collect();
    let laid = layout::layered(&Input { nodes: items.len(), edges: &edges, node: NODE, gap: GAP, aspect });
    for (item, at) in items.iter_mut().zip(&laid.at) {
        item.at = *at;
    }
    for &(from, to) in &edges {
        items[from].next.push(to);
        items[to].before.push(from);
    }
    let across = usize::from(!laid.down);
    let places: Vec<f32> = items.iter().map(|i| i.at[across]).collect();
    for item in &mut items {
        item.next.sort_by(|&a, &b| places[a].total_cmp(&places[b]));
        item.before.sort_by(|&a, &b| places[a].total_cmp(&places[b]));
    }
    let links = edges.iter().zip(laid.bends).map(|(&(from, to), bends)| Link { from, to, bends }).collect();
    View {
        title: visible(&graph.title),
        items,
        links,
        size: laid.size,
        down: laid.down,
        nodes: graph.nodes.len(),
        left_out,
        cut: graph.cut,
        grouped,
    }
}

/// What the pointer is over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Over {
    Item(usize),
    Link(usize),
}

pub struct GraphShown {
    pub source: Source,
    /// The graph that the source gave.
    graph: Option<Arc<Graph>>,
    /// The groups that are open, by the id of their item.
    open: BTreeSet<String>,
    /// Without one the places are being worked out.
    pub view: Option<Arc<View>>,
    pub camera: ZoomPan,
    /// The size of the place that the graph was opened in and the view that this gave. While the
    /// user has not moved it, a place that turns out to have another size gives it anew.
    opened: Option<([f32; 2], ZoomPanView)>,
    /// The id of the chosen item.
    pub chosen: Option<String>,
    pub over: Option<Over>,
    pub find: TextEdit,
    /// Which of the nodes that fit the search was gone to last.
    found: usize,
    /// Counts the layouts asked for, so that a late one is told apart.
    asked: u64,
    /// Set once the user has said that an expression may be evaluated again for the graph.
    rerun: bool,
    /// The step of the list of flows that was chosen, until its node is known.
    at_step: Option<(String, u32, String)>,
    /// Whether this is the call tree of a method of the result, rather than its graph.
    pub tree: bool,
    /// How long the last layout took.
    pub took: Duration,
}

impl GraphShown {
    pub fn new(source: Source) -> Self {
        GraphShown {
            source,
            graph: None,
            open: BTreeSet::new(),
            view: None,
            camera: ZoomPan::new_unbounded(),
            opened: None,
            chosen: None,
            over: None,
            find: TextEdit::default(),
            found: 0,
            asked: 0,
            rerun: false,
            at_step: None,
            tree: false,
            took: Duration::ZERO,
        }
    }

    /// The graph, once its source gave it.
    pub fn graph(&self) -> Option<&Arc<Graph>> {
        self.graph.as_ref()
    }

    /// Whether no node is chosen whose code can be shown: none at all, or one in a closed group.
    fn code_hidden(&self) -> bool {
        let chosen = self.view.as_ref().zip(self.chosen_item());
        chosen.is_none_or(|(view, at)| view.items[at].members > 0)
    }

    pub fn chosen_item(&self) -> Option<usize> {
        let id = self.chosen.as_ref()?;
        self.view.as_ref()?.items.iter().position(|i| &i.id == id)
    }

    /// Show the whole graph in a place of this size, or its start when all of it would be too
    /// small to read.
    fn open_view(&mut self, place: [f32; 2], tx: &mut Tx) {
        self.move_to_start(place, tx);
        self.opened = Some((place, self.camera.view()));
    }

    fn move_to_start(&mut self, place: [f32; 2], tx: &mut Tx) {
        let Some(view) = self.view.clone() else { return };
        let fit = ((place[0] - 40.0) / view.size[0].max(1.0)).min((place[1] - 40.0) / view.size[1].max(1.0));
        if fit >= READABLE {
            return self.camera.fit(tx);
        }
        let start = first_node(&view);
        let Some(start) = start.map(|i| &view.items[i]) else { return self.camera.fit(tx) };
        let along = usize::from(view.down);
        let pan = [0, 1].map(|a| {
            let middle = (start.at[a] + NODE[a] / 2.0 - view.size[a] / 2.0) * READABLE;
            // Along the edges the start is near the edge of the place, across them in its middle,
            // and neither leaves more of the place empty than it has to.
            let room = (view.size[a] * READABLE - place[a]).max(0.0) / 2.0 + 20.0;
            let wanted = if a == along { view.size[a] * READABLE } else { -middle };
            wanted.clamp(-room, room)
        });
        self.camera.set_view(ZoomPanView::Held { scale: READABLE, pan }, tx);
    }

    /// The nodes of the graph whose label or place has all the words of the search.
    pub fn matches(&self) -> Vec<usize> {
        let words: Vec<String> = self.find.text.to_lowercase().split_whitespace().map(String::from).collect();
        let Some(graph) = self.graph.as_ref().filter(|_| !words.is_empty()) else { return Vec::new() };
        let fits = |n: &Node| {
            let text = format!("{} {}:{} {}", n.label, n.file, n.line, n.kind).to_lowercase();
            words.iter().all(|w| text.contains(w))
        };
        graph.nodes.iter().enumerate().filter(|(_, n)| fits(n)).map(|(i, _)| i).collect()
    }
}

impl State {
    pub fn graph(&self) -> Option<&GraphShown> {
        let outcome = self.explore.shown_result()?;
        outcome.graph.as_deref().filter(|_| outcome.as_graph)
    }

    pub fn graph_shown_mut(&mut self) -> Option<&mut GraphShown> {
        let outcome = self.explore.results.get_mut(self.explore.at)?;
        let as_graph = outcome.as_graph;
        outcome.graph.as_deref_mut().filter(|_| as_graph)
    }

    /// Show the result as a graph, or as its list again.
    pub fn show_as_graph(&mut self, as_graph: bool, tx: &mut Tx) {
        let at = self.explore.at;
        if !as_graph {
            if let Some(outcome) = self.explore.results.get_mut(at) {
                outcome.as_graph = false;
            }
            self.follow_explained();
            return;
        }
        if !self.has_graph() || self.graph().is_some_and(|g| !g.tree) {
            return;
        }
        // The call tree of a method gives way to the graph of the result.
        let kept = self.explore.results.get(at).and_then(|o| o.graph.as_deref()).is_some_and(|g| !g.tree);
        let scope = self.explore.flow_scope;
        let source = match self.explore.flows() {
            _ if kept => None,
            Some(f) => Some(Source::Flows(f.set.clone(), f.in_scope(scope))),
            None => self.graph_job().map(|job| Source::Asked(Box::new(job))),
        };
        let at_step = self.explore.flows().and_then(step_of);
        let Some(outcome) = self.explore.results.get_mut(at) else { return };
        if !kept {
            let Some(source) = source else { return };
            outcome.graph = Some(Box::new(GraphShown::new(source)));
        }
        outcome.as_graph = true;
        if let Some(shown) = outcome.graph.as_deref_mut() {
            // The step of the list is the node of the graph of the flows.
            if matches!(shown.source, Source::Flows(..)) && shown.chosen.is_none() {
                shown.at_step = at_step;
                shown.chosen = shown.graph.as_ref().zip(shown.at_step.as_ref()).and_then(|(g, at)| node_at(g, at));
            }
            if shown.view.is_none() {
                self.lay_out_graph();
            }
        }
        self.follow_node(tx);
        tx.focus(crate::views::explore::GRAPH, false);
    }

    /// Whether the chosen method of the table has a call tree to show.
    pub fn has_call_tree(&self) -> bool {
        self.explore.table().and_then(|t| t.detail.as_ref()).is_some_and(|d| d.call_tree.len() > 1)
    }

    /// Show the call tree of the chosen method as a graph.
    pub fn show_call_tree(&mut self, tx: &mut Tx) {
        let Some(tree) = self.explore.table().and_then(|t| t.detail.as_ref()).map(|d| &d.call_tree) else { return };
        let Some(first) = tree.first().filter(|_| tree.len() > 1) else { return };
        let graph = Graph::of_call_tree(&format!("Call tree of {}", first.label), tree);
        self.set_graph(graph, tx);
        if let Some(shown) = self.graph_shown_mut() {
            shown.tree = true;
        }
    }

    /// Show or hide the code beside the graph.
    pub fn toggle_graph_code(&mut self, _: &mut Tx) {
        // The explanation gives its place to the code.
        let (width, _) = self.window.get();
        let covered = self.explains() && width < crate::views::explore::BOTH;
        if covered {
            self.explaining = Some(false);
            self.explore.code_flipped = width < crate::views::explore::NARROW;
            self.follow_explained();
            return;
        }
        self.explore.code_flipped = !self.explore.code_flipped;
    }

    /// What the palette does: the other way of showing the result, in Explore.
    pub fn palette_graph(&mut self, tx: &mut Tx) {
        if !self.has_graph() {
            self.toast("The result that Explore shows has no graph.", tx);
            return;
        }
        let show = self.graph().is_none() || self.section != super::Section::Explore;
        self.go(super::Section::Explore);
        self.show_as_graph(show, tx);
    }

    /// Give the shown result a graph, and show it.
    pub fn set_graph(&mut self, graph: Graph, tx: &mut Tx) {
        let Some(outcome) = self.explore.results.get_mut(self.explore.at) else { return };
        outcome.graph = Some(Box::new(GraphShown::new(Source::Given(Arc::new(graph)))));
        outcome.as_graph = true;
        self.lay_out_graph();
        tx.focus(crate::views::explore::GRAPH, false);
    }

    /// The user has said that the expression may be evaluated again for the graph.
    pub(super) fn evaluate_for_graph(&mut self) {
        if let Some(shown) = self.graph_shown_mut() {
            shown.rerun = true;
            self.lay_out_graph();
        }
    }

    /// Go back to the list, and make the graph anew when it is asked for again.
    pub(super) fn drop_graph(&mut self) {
        if let Some(outcome) = self.explore.results.get_mut(self.explore.at) {
            (outcome.graph, outcome.as_graph) = (None, false);
        }
    }

    /// The listed flows changed, and so did their graph.
    pub(super) fn follow_flows(&mut self, tx: &mut Tx) {
        let Some(outcome) = self.explore.results.get_mut(self.explore.at) else { return };
        let (Data::Flows(f), Some(graph)) = (&outcome.data, outcome.graph.as_deref_mut()) else { return };
        if matches!(graph.source, Source::Flows(..)) {
            graph.source = Source::Flows(f.set.clone(), f.in_scope(self.explore.flow_scope));
            // The nodes are numbered anew, so the chosen one is found again by its step.
            (graph.graph, graph.view, graph.chosen, graph.at_step) = (None, None, None, step_of(f));
            if outcome.as_graph {
                self.lay_out_graph();
                // A decision that was made on another page leaves the focus there.
                if self.section == super::Section::Explore {
                    tx.focus(crate::views::explore::GRAPH, false);
                }
            }
        }
    }

    /// Another flow was chosen: a graph of one flow shows that one, and in a graph of all flows its
    /// step is chosen.
    pub(super) fn follow_choice(&mut self, tx: &mut Tx) {
        let Some(outcome) = self.explore.results.get_mut(self.explore.at) else { return };
        let (Data::Flows(f), Some(graph)) = (&outcome.data, outcome.graph.as_deref_mut()) else { return };
        let Source::Flows(_, shown) = &graph.source else { return };
        if *shown != f.in_scope(self.explore.flow_scope) {
            return self.follow_flows(tx);
        }
        graph.at_step = step_of(f);
        graph.chosen = graph.graph.as_ref().zip(graph.at_step.as_ref()).and_then(|(g, at)| node_at(g, at));
        if outcome.as_graph {
            self.reveal_chosen(tx);
        }
    }

    /// Work out the places of the shown graph on a thread.
    fn lay_out_graph(&mut self) {
        let (width, height) = self.window.get();
        let aspect = if height > 0.0 { (width / height).clamp(0.6, 2.4) } else { 1.4 };
        let Some(number) = self.explore.shown_result().map(|o| o.number) else { return };
        let Some(shown) = self.graph_shown_mut() else { return };
        // The place of the graph before it has been drawn once.
        let size = match width < crate::views::explore::NARROW {
            true => [(width - 240.0).max(240.0), (height * 0.6).max(160.0)],
            false => [(width - 600.0).max(240.0), (height - 200.0).max(160.0)],
        };
        shown.asked += 1;
        shown.over = None;
        let (asked, source, open) = (shown.asked, shown.source.clone(), shown.open.clone());
        let (read, rerun) = (shown.graph.clone(), shown.rerun);
        self.jobs.run(
            move || {
                let started = Instant::now();
                let graph = match (read, source) {
                    (Some(graph), _) | (None, Source::Given(graph)) => Ok(Some(graph)),
                    (None, Source::Flows(set, listed)) => Ok(Some(Arc::new(of_listed(&set, &listed)))),
                    (None, Source::Asked(job)) => job.graph(rerun).map(|g| g.map(Arc::new)),
                };
                let made = graph.map(|g| g.map(|graph| (lay_out(&graph, &open, aspect), graph)));
                (made, started.elapsed())
            },
            move |s, (made, took), tx| {
                let shows = s.explore.shown_result().is_some_and(|o| o.number == number);
                let Some(outcome) = s.explore.results.iter_mut().find(|o| o.number == number) else { return };
                let Some(shown) = outcome.graph.as_deref_mut().filter(|g| g.asked == asked) else { return };
                let (view, graph) = match made {
                    Ok(Some(made)) => made,
                    // The engine no longer has the result, and only the user says to evaluate
                    // the expression again. Nothing is asked about a result that was left.
                    Ok(None) if shows && outcome.as_graph => {
                        if let Source::Asked(job) = &shown.source {
                            s.export.again = Some(((**job).clone(), None));
                        }
                        return;
                    }
                    failed => {
                        (outcome.graph, outcome.as_graph) = (None, false);
                        if let Err(why) = failed {
                            s.toast(format!("The graph was not made: {why}"), tx);
                        }
                        return;
                    }
                };
                let first = shown.view.is_none();
                let hid = shown.code_hidden();
                shown.graph = Some(graph);
                shown.took = took;
                let place = shown.camera.geom().viewport;
                let place = if place[0] > 0.0 { place } else { size };
                let fitted = first || shown.camera.fitted();
                // The camera is told the size of the new drawing before it is moved to a node.
                let mut geometry = shown.camera.geom();
                (geometry.content, geometry.viewport) = (view.size.map(|v| v.max(1.0)), place);
                shown.camera.measure(geometry);
                shown.view = Some(Arc::new(view));
                shown.opened = None;
                if fitted {
                    shown.open_view(place, tx);
                }
                // The step of the list that was chosen is found in the graph that has come.
                if shown.chosen.is_none() {
                    shown.chosen = shown.graph.as_ref().zip(shown.at_step.as_ref()).and_then(|(g, at)| node_at(g, at));
                    s.follow_node(tx);
                }
                // The code comes on screen with the node that a group had hidden.
                if hid && s.graph().is_some_and(|g| !g.code_hidden()) {
                    s.explore.doc.center(tx);
                }
                // A graph opens at its start, wherever the chosen node is. A later layout keeps
                // that node in sight.
                if !first && s.graph().is_some_and(|g| !g.camera.fitted()) {
                    s.reveal_chosen(tx);
                }
            },
        );
    }

    /// Show the code of the chosen node beside the graph.
    fn follow_node(&mut self, tx: &mut Tx) {
        self.follow_explained();
        let Some(shown) = self.graph() else { return };
        let item = shown.chosen_item().and_then(|i| shown.view.as_ref().map(|v| &v.items[i]));
        let spot = item.filter(|i| i.members == 0).map(|i| (i.file.clone(), i.line));
        let Some((file, line)) = spot.filter(|(file, _)| !file.is_empty()) else { return };
        let Some(project) = self.hub.project(self.shown) else { return };
        let spot = Spot { file, line: (line > 0).then_some(line) };
        self.explore.show(Some(spot), &project, &self.jobs);
        self.explore.doc.center(tx);
    }

    /// Where the chosen node is on each listed flow that passes it: the place of the flow in the list
    /// and that of the step in the flow. Empty when the graph is not one of flows.
    pub fn flows_through_node(&self) -> Vec<(usize, usize)> {
        let (Some(flows), Some(graph)) = (self.explore.flows(), self.graph()) else { return Vec::new() };
        let node = graph.chosen.as_ref().zip(graph.graph()).and_then(|(id, g)| g.nodes.iter().find(|n| n.id == *id));
        let Some(node) = node.filter(|_| matches!(graph.source, Source::Flows(..))) else { return Vec::new() };
        let step = |i: usize| step_at(flows.set.flows.get(i)?, node);
        flows.listed.iter().enumerate().filter_map(|(row, &i)| Some((row, step(i)?))).collect()
    }

    /// Choose a flow through the chosen node, so that what is explained and what the commands are about
    /// is on it. The chosen flow stays when it passes the node.
    fn flow_follows_node(&mut self) {
        let through = self.flows_through_node();
        let Some(shown) = self.explore.flows_mut() else { return };
        let own = through.iter().find(|(row, _)| *row == shown.flow);
        let Some(&(row, step)) = own.or(through.first()) else { return };
        if row != shown.flow {
            shown.open.clear();
        }
        (shown.flow, shown.step) = (row, step);
        let at = step_of(shown);
        if let Some(graph) = self.graph_shown_mut() {
            graph.at_step = at;
        }
    }

    /// Choose the item at `at`, or none. In a graph of flows this chooses a flow through it too.
    pub fn choose_node(&mut self, at: Option<usize>, tx: &mut Tx) {
        let Some(shown) = self.graph_shown_mut() else { return };
        let id = at.and_then(|at| shown.view.as_ref()?.items.get(at)).map(|i| i.id.clone());
        shown.chosen = id;
        self.flow_follows_node();
        self.follow_node(tx);
        self.reveal_chosen(tx);
    }

    /// The node at `at` was clicked: a closed group opens, anything else is chosen.
    pub fn press_node(&mut self, at: usize, tx: &mut Tx) {
        let group = self.graph().and_then(|g| g.view.as_ref()?.items.get(at)).is_some_and(|i| i.members > 0);
        match group {
            true => self.toggle_node_group(at, tx),
            false => self.choose_node(Some(at), tx),
        }
    }

    /// Pan by as little as it takes to have the chosen node in view.
    fn reveal_chosen(&mut self, tx: &mut Tx) {
        let Some(shown) = self.graph_shown_mut() else { return };
        let Some(at) = shown.chosen_item() else { return };
        let Some(view) = shown.view.clone() else { return };
        let [x, y, w, h] = view.items[at].rect();
        let from = shown.camera.world_to_screen([x, y]);
        let to = shown.camera.world_to_screen([x + w, y + h]);
        let size = shown.camera.geom().viewport;
        if size[0] <= 0.0 {
            return;
        }
        let by = [0, 1].map(|a| {
            let (low, high) = (16.0, size[a] - 16.0);
            match () {
                _ if from[a] < low => low - from[a],
                _ if to[a] > high => (high - to[a]).max(low - from[a]),
                _ => 0.0,
            }
        });
        if by != [0.0, 0.0] {
            shown.camera.pan_by(by, tx);
        }
    }

    /// Go along an edge from the chosen node, forward or back.
    pub fn follow_edge(&mut self, forward: bool, tx: &mut Tx) {
        let Some(shown) = self.graph() else { return };
        let Some(view) = &shown.view else { return };
        let next = match shown.chosen_item() {
            Some(at) => {
                let item = &view.items[at];
                let list = if forward { &item.next } else { &item.before };
                list.iter().copied().find(|&to| to != at)
            }
            None => first_node(view),
        };
        if next.is_some() {
            self.choose_node(next, tx);
        }
    }

    /// Choose the next or previous node of the same layer.
    pub fn step_across(&mut self, by: isize, tx: &mut Tx) {
        let Some(shown) = self.graph() else { return };
        let Some(view) = &shown.view else { return };
        let Some(at) = shown.chosen_item() else {
            let first = first_node(view);
            return self.choose_node(first, tx);
        };
        let (along, across) = if view.down { (1, 0) } else { (0, 1) };
        let layer = view.items[at].at[along];
        let mut same: Vec<usize> = (0..view.items.len()).filter(|&i| view.items[i].at[along] == layer).collect();
        same.sort_by(|&a, &b| view.items[a].at[across].total_cmp(&view.items[b].at[across]));
        let here = same.iter().position(|&i| i == at).unwrap_or(0);
        let next = here.saturating_add_signed(by).min(same.len() - 1);
        self.choose_node(Some(same[next]), tx);
    }

    /// Open the group at `at`, or close the group that the node at `at` belongs to.
    pub fn toggle_node_group(&mut self, at: usize, tx: &mut Tx) {
        let Some(shown) = self.graph_shown_mut() else { return };
        let Some(item) = shown.view.as_ref().and_then(|v| v.items.get(at)) else { return };
        match (&item.group, item.members) {
            (_, 0) if item.group.is_none() => return,
            (_, 0) => {
                let group = item.group.clone().unwrap_or_default();
                shown.open.remove(&group);
                shown.chosen = Some(group);
            }
            (_, members) => {
                let view = shown.view.as_ref().map_or(0, |v| v.items.len());
                if view + members > MOST_SHOWN {
                    let why = format!("Opening it would draw more than {MOST_SHOWN} nodes. The list has all of them.");
                    self.toast(why, tx);
                    return;
                }
                let id = item.id.clone();
                let first = shown.graph.as_ref().and_then(|g| {
                    let by = shown.view.as_ref()?.grouped?;
                    g.nodes.iter().find(|n| format!("group:{}", key_of(n, by)) == id).map(|n| n.id.clone())
                });
                shown.open.insert(id);
                shown.chosen = first;
            }
        }
        self.lay_out_graph();
    }

    /// The place of the graph was drawn with this size.
    pub fn place_graph(&mut self, place: [f32; 2], tx: &mut Tx) {
        let Some(shown) = self.graph_shown_mut() else { return };
        if shown.opened.is_some_and(|(size, view)| size != place && view == shown.camera.view()) {
            shown.open_view(place, tx);
        }
    }

    /// Fit the whole graph into its place.
    pub fn fit_graph(&mut self, tx: &mut Tx) {
        if let Some(shown) = self.graph_shown_mut() {
            shown.opened = None;
            shown.camera.fit(tx);
        }
    }

    pub fn zoom_graph(&mut self, factor: f32, tx: &mut Tx) {
        if let Some(shown) = self.graph_shown_mut() {
            // The chosen node stays where it is while it can be seen.
            let size = shown.camera.geom().viewport;
            let middle = shown.chosen_item().zip(shown.view.as_ref()).map(|(i, view)| {
                let at = view.items[i].at;
                shown.camera.world_to_screen([at[0] + NODE[0] / 2.0, at[1] + NODE[1] / 2.0])
            });
            match middle.filter(|m| (0..2).all(|a| m[a] >= 0.0 && m[a] <= size[a])) {
                Some(middle) => shown.camera.zoom_at(shown.camera.scale() * factor, middle, tx),
                None => shown.camera.zoom_by(factor, tx),
            }
        }
    }

    pub fn pan_graph(&mut self, by: [f32; 2], tx: &mut Tx) {
        if let Some(shown) = self.graph_shown_mut() {
            shown.camera.pan_by(by, tx);
        }
    }

    /// Go to the next node that fits the search, opening its group when it is in a closed one.
    pub fn find_node(&mut self, tx: &mut Tx) {
        let Some(shown) = self.graph_shown_mut() else { return };
        let matches = shown.matches();
        let Some(graph) = shown.graph.clone() else { return };
        if matches.is_empty() {
            return;
        }
        // The one after the chosen one, so that Enter goes through all of them.
        let after = shown.chosen.as_ref().and_then(|id| graph.nodes.iter().position(|n| &n.id == id));
        shown.found = match after.filter(|a| matches.contains(a)) {
            Some(a) => matches.iter().position(|&m| m > a).unwrap_or(0),
            None => 0,
        };
        let id = graph.nodes[matches[shown.found]].id.clone();
        self.show_node(&id, tx);
    }

    /// Choose the step of the list of flows in their graph.
    pub(super) fn show_step_in_graph(&mut self, tx: &mut Tx) {
        let step = self.explore.flows().and_then(|f| f.chosen_step());
        let at = step.map(|s| (s.file.clone(), u32::try_from(s.line).unwrap_or(0), s.code.clone()));
        let Some(shown) = self.graph_shown_mut() else { return };
        shown.at_step = at;
        // A graph that is still made finds it when it has come.
        let node = shown.graph.as_ref().zip(shown.at_step.as_ref()).and_then(|(g, at)| node_at(g, at));
        if let Some(id) = node {
            self.show_node(&id, tx);
        }
    }

    /// Choose the node with this id, opening its group when it is in a closed one.
    pub(super) fn show_node(&mut self, id: &str, tx: &mut Tx) {
        let Some(shown) = self.graph_shown_mut() else { return };
        let Some(graph) = shown.graph.clone() else { return };
        let Some(view) = shown.view.clone() else { return };
        let Some(node) = graph.nodes.iter().find(|n| n.id == id) else { return };
        if view.items.iter().any(|i| i.id == node.id) {
            shown.chosen = Some(node.id.clone());
            self.follow_node(tx);
            return self.reveal_chosen(tx);
        }
        let group = view.grouped.map(|by| format!("group:{}", key_of(node, by)));
        let closed = group.as_ref().is_some_and(|g| view.items.iter().any(|i| &i.id == g));
        if let Some(group) = group.filter(|_| closed) {
            shown.open.insert(group);
            shown.chosen = Some(node.id.clone());
            self.lay_out_graph();
            self.follow_node(tx);
        } else {
            self.toast("That node is one of those not drawn. The list has it.", tx);
        }
    }

    /// The pointer moved onto something of the graph, or off it. Returns whether that changed.
    pub fn over_graph(&mut self, over: Option<Over>) -> bool {
        match self.graph_shown_mut() {
            Some(shown) if shown.over != over => {
                shown.over = over;
                true
            }
            _ => false,
        }
    }
}

/// Where the keys start: the first source, else the first node.
fn first_node(view: &View) -> Option<usize> {
    let source = view.items.iter().position(|i| i.role == Role::Source);
    source.or_else(|| (!view.items.is_empty()).then_some(0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chennai::graph::Edge;
    use chennai::model::{Flow, FlowStep};

    fn step(kind: &str, file: &str, line: i64, code: &str) -> FlowStep {
        FlowStep { kind: kind.into(), file: file.into(), line, code: code.into(), method: "m".into(), ..Default::default() }
    }

    #[test]
    fn the_graph_of_flows_has_those_listed_and_finds_the_step_of_the_list() {
        let flow = |steps| Flow { steps, ..Flow::default() };
        let set = FlowSet {
            flows: vec![
                flow(vec![step("source", "a.go", 1, "q"), step("propagation", "a.go", 2, "x"), step("sink", "a.go", 9, "run(x)")]),
                flow(vec![step("source", "a.go", 1, "q"), step("sanitizer", "a.go", 3, "clean(q)"), step("sink", "a.go", 9, "run(x)")]),
            ],
            title: "t".into(),
            total: 2,
            shown: 2,
            offset: 0,
            limit: 0,
            capped: false,
            next_offset: None,
        };
        let graph = of_listed(&set, &[0, 1]);
        assert_eq!((graph.nodes.len(), graph.edges.len()), (4, 4));
        assert_eq!(of_listed(&set, &[1]).nodes.len(), 3);
        let found = node_at(&graph, &("a.go".into(), 3, "clean(q)".into()));
        assert_eq!(graph.nodes.iter().find(|n| Some(&n.id) == found.as_ref()).unwrap().label, "clean(q)");
        assert_eq!(node_at(&graph, &("a.go".into(), 4, String::new())), None);
    }

    /// `files` files of `each` methods, where each calls the next.
    fn calls(files: usize, each: usize) -> Graph {
        let nodes = (0..files * each)
            .map(|i| Node {
                id: format!("n{i}"),
                label: format!("method_{i}"),
                kind: if i == 0 { "source".into() } else { "method".into() },
                file: format!("src/file_{}.rs", i / each),
                line: i as u32 + 1,
                more: Vec::new(),
            })
            .collect();
        let edges = (1..files * each).map(|i| Edge { from: format!("n{}", i - 1), to: format!("n{i}"), kind: "call".into() });
        Graph { title: "calls".into(), nodes, edges: edges.collect(), cut: false }
    }

    #[test]
    fn a_large_graph_starts_with_a_node_for_each_file_and_opens_one_at_a_time() {
        let graph = calls(10, 30);
        let view = lay_out(&graph, &BTreeSet::new(), 1.4);
        assert_eq!((view.items.len(), view.links.len(), view.grouped), (10, 9, Some("file")));
        assert_eq!(view.items[0].members, 30);
        assert_eq!(view.items[0].role, Role::Source);
        assert_eq!(view.left_out, 0);
        let open = BTreeSet::from([view.items[1].id.clone()]);
        let view = lay_out(&graph, &open, 1.4);
        assert_eq!(view.items.len(), 39);
        assert_eq!(view.items.iter().filter(|i| i.group.is_some()).count(), 30);
    }

    #[test]
    fn past_the_limit_what_is_left_out_is_counted() {
        // A file for each node, so that grouping does not help.
        let graph = calls(MOST_SHOWN + 25, 1);
        let view = lay_out(&graph, &BTreeSet::new(), 1.4);
        assert_eq!((view.items.len(), view.left_out, view.nodes), (MOST_SHOWN, 25, MOST_SHOWN + 25));
        // An open group takes no more than the room that the others leave.
        let graph = calls(2, 2_000);
        let view = lay_out(&graph, &BTreeSet::from(["group:src/file_0.rs".to_string()]), 1.4);
        assert_eq!(view.items.len(), MOST_SHOWN);
        assert_eq!(view.left_out, 2_000 - (MOST_SHOWN - 1));
    }
}
