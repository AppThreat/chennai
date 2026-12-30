//! The panel that explains the chosen flow, or the chosen node of a graph: what it is about, the
//! related flows, and going to one of them and back.

use super::super::State;
use crate::state::graph::Source;
use chennai::agent::explain_flow::{Answer, Method, Subject, Told};
use chennai::flow_related::{Found, Index, hidden_by, revealed};
use chennai::model::FlowSet;
use rune::Tx;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

/// From this width on there is room for the panel beside the code of a flow, and it is open until
/// the user closes it.
pub const ROOMY: f32 = 1400.0;

/// What is explained, by its place in the result that is shown.
#[derive(Debug, Clone, PartialEq)]
enum Place {
    /// A flow of the set.
    Flow(usize),
    /// A node of the graph.
    Node(String),
}

/// What the panel says of a flow or a node, worked out once.
pub struct Explained {
    pub subject: Subject,
    pub told: Vec<Told>,
    pub diagram: String,
    /// The related flows of a flow. A node has its neighbours in the subject.
    pub related: Found,
}

/// What tells whether an [`Explained`] still holds: the result, the place in it, the graph and how
/// many findings there are.
type Of = (u64, Place, usize, usize);

#[derive(Default)]
pub struct Explainer {
    /// Where the user came from, each with the number of its result.
    came_from: Vec<(u64, Place)>,
    index: RefCell<Option<(Arc<FlowSet>, Index)>>,
    last: RefCell<Option<(Of, Rc<Explained>)>>,
}

impl State {
    /// Whether the panel is open. Until the user has said so, that depends on the room.
    pub fn explains(&self) -> bool {
        self.explaining.unwrap_or(self.window.get().0 >= ROOMY)
    }

    /// Whether Explore shows something that the panel is for.
    pub fn can_explain(&self) -> bool {
        self.explore.flows().is_some() || self.graph().is_some()
    }

    pub fn toggle_explainer(&mut self, _: &mut Tx) {
        self.explaining = Some(!self.explains());
        self.follow_explained();
    }

    /// The flow or the node that is chosen. In a graph of flows it is a flow through the node, the
    /// one of the list if that is one of them.
    fn explained_place(&self) -> Option<Place> {
        let flows = self.explore.flows();
        let listed = flows.and_then(|f| f.listed.get(f.flow)).copied();
        let Some(graph) = self.graph() else { return listed.map(Place::Flow) };
        let (Some(flows), Source::Flows(..)) = (flows, &graph.source) else {
            let id = graph.chosen.as_ref()?;
            return graph.graph()?.nodes.iter().any(|n| &n.id == id).then(|| Place::Node(id.clone()));
        };
        let node = graph.chosen.as_ref().zip(graph.graph()).and_then(|(id, g)| g.nodes.iter().find(|n| &n.id == id));
        let Some(node) = node else { return listed.map(Place::Flow) };
        let passes = |i: &usize| {
            let steps = flows.set.flows.get(*i).map(|f| f.steps.as_slice()).unwrap_or_default();
            steps.iter().any(|s| s.line == i64::from(node.line) && s.file == node.file)
        };
        listed.into_iter().chain(flows.listed.iter().copied()).find(passes).or(listed).map(Place::Flow)
    }

    /// What there is to say about what is chosen.
    pub fn explained(&self) -> Option<Rc<Explained>> {
        let place = self.explained_place()?;
        let number = self.explore.shown_result()?.number;
        let findings = self.app().map(|a| a.findings.all.as_slice()).unwrap_or_default();
        let graph = self.graph().and_then(|g| g.graph()).filter(|_| matches!(place, Place::Node(_)));
        let of = (number, place, graph.map_or(0, |g| Arc::as_ptr(g) as usize), findings.len());
        let mut last = self.explore.explainer.last.borrow_mut();
        if let Some((_, explained)) = last.as_ref().filter(|(o, _)| *o == of) {
            return Some(explained.clone());
        }
        let (subject, related) = match &of.1 {
            Place::Flow(at) => {
                let set = &self.explore.flows()?.set;
                let mut index = self.explore.explainer.index.borrow_mut();
                if index.as_ref().is_none_or(|(of, _)| !Arc::ptr_eq(of, set)) {
                    *index = Some((set.clone(), Index::new(set)));
                }
                let related = index.as_ref().map(|(_, index)| index.of(set, *at)).unwrap_or_default();
                (Subject::Flow(Box::new(set.flows.get(*at)?.clone())), related)
            }
            Place::Node(id) => (Subject::Method(Box::new(Method::of_graph(graph?, id)?)), Found::default()),
        };
        let (told, diagram) = (subject.told(findings), subject.diagram());
        let explained = Rc::new(Explained { subject, told, diagram, related });
        *last = Some((of, explained.clone()));
        Some(explained)
    }

    /// What the model has said about it.
    pub fn explanation(&self, of: &Explained) -> Option<&Answer> {
        self.app()?.explanations.answer(&of.subject)
    }

    /// Ask the model. A panel that is closed is only opened, so that no key sends anything before
    /// the user has seen what it is for.
    pub fn ask_explainer(&mut self, tx: &mut Tx) {
        if !self.explains() {
            return self.toggle_explainer(tx);
        }
        if !self.app().is_some_and(|a| a.agent_enabled) {
            return self.toast_model("An explanation in prose needs a model.".into(), tx);
        }
        if let Some(explained) = self.explained() {
            let subject = explained.subject.clone();
            self.command(tx, |app| app.explanations.ask(subject));
        }
    }

    pub fn stop_explainer(&mut self) {
        if let Some(app) = self.app_mut() {
            app.explanations.stop();
        }
    }

    /// Something else may be chosen now, or the panel closed. A request about what was chosen
    /// before is given up.
    pub(in crate::state) fn follow_explained(&mut self) {
        if !self.app().is_some_and(|a| a.explanations.is_busy()) {
            return;
        }
        let explained = if self.explains() { self.explained() } else { None };
        if let Some(app) = self.app_mut() {
            app.explanations.look_at(explained.as_ref().map(|e| &e.subject));
        }
    }

    fn remember_explained(&mut self) {
        if let (Some(place), Some(result)) = (self.explained_place(), self.explore.shown_result()) {
            let number = result.number;
            self.explore.explainer.came_from.push((number, place));
        }
    }

    /// Go to a related flow, by its place in the set.
    pub fn go_to_flow(&mut self, flow: usize, tx: &mut Tx) {
        self.remember_explained();
        self.show_flow(flow, tx);
    }

    /// Go to a neighbour of the chosen node.
    pub fn go_to_node(&mut self, id: &str, tx: &mut Tx) {
        self.remember_explained();
        self.show_node(id, tx);
    }

    /// Whether the panel led here from something of this result.
    pub fn has_explained_before(&self) -> bool {
        let number = self.explore.shown_result().map(|r| r.number);
        self.explore.explainer.came_from.last().is_some_and(|(of, _)| Some(*of) == number)
    }

    /// Go back to what the panel led away from.
    pub fn explained_before(&mut self, tx: &mut Tx) {
        if !self.has_explained_before() {
            return;
        }
        match self.explore.explainer.came_from.pop() {
            Some((_, Place::Flow(flow))) => self.show_flow(flow, tx),
            Some((_, Place::Node(id))) => self.show_node(&id, tx),
            None => {}
        }
    }

    /// Choose a flow by its place in the set. When a switch hides it, that is changed and said.
    fn show_flow(&mut self, flow: usize, tx: &mut Tx) {
        let Some(shown) = self.explore.flows_mut() else { return };
        let Some(hidden) = shown.set.flows.get(flow).map(|f| hidden_by(f, shown.show_subflows, shown.hide_mitigated, shown.work.hides(flow))) else {
            return;
        };
        if let Some(said) = revealed(hidden) {
            shown.show_subflows |= hidden.part;
            shown.hide_mitigated &= !hidden.checked;
            shown.work.show_aside |= hidden.aside;
            shown.relist();
            self.follow_flows(tx);
            self.toast(said, tx);
        }
        let row = self.explore.flows().and_then(|f| f.listed.iter().position(|&i| i == flow));
        if let Some(row) = row {
            self.choose_flow(row, tx);
            self.show_step_in_graph(tx);
        }
    }
}
