//! The pane that explains the chosen data flow, and going from it to related flows.

use super::*;
use crate::agent::explain_flow::{Answer, Subject, Told, without_charts};
use crate::flow_related::{Found, Index, hidden_by, revealed};

/// The state of the pane beside the flows.
#[derive(Default)]
pub struct FlowWords {
    pub open: bool,
    /// Whether the keys go to the pane.
    pub focused: bool,
    pub scroll: usize,
    /// The lines and the room of the text when it was drawn last.
    pub lines: (usize, usize),
    /// The chosen related flow, by its place in the list.
    pub chosen: usize,
    /// The flows that the user came from, as places in the set.
    came_from: Vec<usize>,
    /// The result that the index is of, by its number and its size.
    of: (u64, usize),
    index: Index,
    /// The flow that the scrolling and the related flows are about.
    flow: Option<usize>,
    found: Arc<Found>,
}

/// What the pane shows.
pub struct Words {
    pub told: Vec<Told>,
    pub diagram: String,
    pub answer: Option<Answer>,
    pub related: Arc<Found>,
    /// Whether there is a flow to go back to.
    pub back: bool,
}

impl App {
    /// The chosen flow, by its place in the set.
    pub(crate) fn flow_at(&self) -> Option<usize> {
        self.flow_visible.get(self.flow_state.selected).copied()
    }

    fn flow_subject(&self) -> Option<Subject> {
        self.selected_flow().map(|f| Subject::Flow(Box::new(f.clone())))
    }

    /// Open the pane and go into it, or close it.
    pub fn toggle_flow_words(&mut self) {
        let open = !self.flow_words.open;
        (self.flow_words.open, self.flow_words.focused) = (open, open && self.selected_flow().is_some());
        if !open {
            self.explanations.stop();
        }
        self.follow_flow_words();
    }

    /// Whether the keys go to the pane.
    pub fn in_flow_words(&self) -> bool {
        self.flow_words.open && self.flow_words.focused
    }

    /// Have the pane say what is about the chosen flow. A request about another one is given up.
    pub fn follow_flow_words(&mut self) {
        if !self.flow_words.open {
            return;
        }
        let of = (self.result, self.flows.as_ref().map_or(0, |f| f.flows.len()));
        let at = self.flow_at();
        let words = &mut self.flow_words;
        if words.of != of {
            words.index = self.flows.as_ref().map(Index::new).unwrap_or_default();
            words.of = of;
            words.flow = None;
            words.came_from.clear();
        }
        if at.is_none() {
            words.focused = false;
        }
        if words.flow != at {
            (words.flow, words.scroll, words.chosen) = (at, 0, 0);
            let found = self.flows.as_ref().zip(at).map(|(set, at)| words.index.of(set, at));
            words.found = Arc::new(found.unwrap_or_default());
            let subject = self.flow_subject();
            self.explanations.look_at(subject.as_ref());
        }
    }

    /// What the pane shows of the chosen flow, while it is open.
    pub fn words_of_flow(&self) -> Option<Words> {
        let subject = self.flow_subject().filter(|_| self.flow_words.open)?;
        Some(Words {
            told: subject.told(&self.findings.all),
            diagram: subject.diagram(),
            answer: self.explanations.answer(&subject).cloned().map(|answer| match answer {
                Answer::Done { text, note, tokens } => {
                    Answer::Done { text: without_charts(&text, &subject.diagram()), note, tokens }
                }
                Answer::Writing(text) => Answer::Writing(without_charts(&text, "")),
                other => other,
            }),
            related: self.flow_words.found.clone(),
            back: !self.flow_words.came_from.is_empty(),
        })
    }

    /// Ask the model to explain the chosen flow.
    pub fn ask_flow_words(&mut self) {
        if !self.agent_enabled {
            self.status = format!("An explanation in prose needs a model. {}", self.no_model());
            return;
        }
        if let Some(subject) = self.flow_subject() {
            self.explanations.ask(subject);
            self.flow_words.scroll = 0;
        }
    }

    pub fn scroll_flow_words(&mut self, by: isize) {
        let (lines, room) = self.flow_words.lines;
        self.flow_words.scroll = self.flow_words.scroll.saturating_add_signed(by).min(lines.saturating_sub(room));
    }

    /// Choose the next related flow, or the one before.
    pub fn choose_related(&mut self, next: bool) {
        let last = self.flow_words.found.list.len().saturating_sub(1);
        let chosen = self.flow_words.chosen;
        self.flow_words.chosen = if next { (chosen + 1).min(last) } else { chosen.saturating_sub(1) };
    }

    /// Go to the chosen related flow.
    pub fn go_to_related(&mut self) {
        let Some(to) = self.flow_words.found.list.get(self.flow_words.chosen).map(|r| r.flow) else { return };
        let from = self.flow_at();
        self.show_flow(to);
        self.flow_words.came_from.extend(from);
    }

    /// Go back to the flow that the user came from.
    pub fn leave_related(&mut self) {
        if let Some(to) = self.flow_words.came_from.pop() {
            self.show_flow(to);
        }
    }

    /// Choose the flow at `at` of the set. When a switch hides it, that is changed and said.
    fn show_flow(&mut self, at: usize) {
        let Some(flow) = self.flows.as_ref().and_then(|f| f.flows.get(at)) else { return };
        let hidden = hidden_by(flow, self.show_subflows, self.hide_mitigated, self.flow_work.work.hides(at));
        if let Some(said) = revealed(hidden) {
            self.show_subflows |= hidden.part;
            self.hide_mitigated &= !hidden.checked;
            self.flow_work.work.show_aside |= hidden.aside;
            self.recompute_flow_visible();
            self.status = said;
        }
        if let Some(row) = self.flow_visible.iter().position(|&i| i == at) {
            self.flow_state.select(row, self.flow_visible.len());
        }
        self.follow_flow();
    }
}
