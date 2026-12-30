//! The data flows of a result: which flow and which of its steps is chosen.

use super::super::State;
use chennai::app::{StepRow, step_rows_of};
use chennai::flows::decide::Work;
use chennai::flows::scope::{Listed, Scope};
use chennai::model::{Flow, FlowSet, FlowStep};
use chennai::present::{Spot, csv_field};
use rune::Tx;
use std::collections::HashSet;
use std::sync::Arc;

pub struct FlowsShown {
    pub set: Arc<FlowSet>,
    /// The flows that are listed, as indexes into the set.
    pub listed: Vec<usize>,
    /// The chosen flow, as an index into `listed`.
    pub flow: usize,
    /// The chosen step of that flow.
    pub step: usize,
    pub show_subflows: bool,
    pub hide_mitigated: bool,
    /// The lines whose steps are all listed.
    pub open: HashSet<(String, i64)>,
    /// The ticked flows, and which are set aside.
    pub work: Work,
}

impl FlowsShown {
    pub(super) fn new(set: FlowSet) -> Self {
        let mut shown = FlowsShown {
            set: Arc::new(set),
            listed: Vec::new(),
            flow: 0,
            step: 0,
            show_subflows: false,
            hide_mitigated: false,
            open: HashSet::new(),
            work: Work::default(),
        };
        shown.relist();
        shown
    }

    pub(super) fn relist(&mut self) {
        self.listed = self
            .set
            .flows
            .iter()
            .enumerate()
            .filter(|(i, _)| !self.work.hides(*i))
            .filter(|(_, f)| (self.show_subflows || f.sub_flow_of.is_none()) && !(self.hide_mitigated && f.has_check()))
            .map(|(i, _)| i)
            .collect();
        self.choose(0);
    }

    /// List the flows again. The chosen flow and its step stay while the flow is listed, and else the
    /// flow that takes its place is chosen.
    pub(super) fn relist_around(&mut self) {
        let (flow, step, open) = (self.chosen_index(), self.step, self.open.clone());
        let at = self.flow;
        self.relist();
        match self.listed.iter().position(|i| Some(*i) == flow) {
            Some(at) => (self.flow, self.step, self.open) = (at, step, open),
            None => self.choose(at),
        }
    }

    /// Which flows are listed and which of them is chosen, for the words that say it.
    pub fn counts(&self) -> Listed {
        Listed::of_work(&self.set, self.flow, self.listed.len(), &self.work)
    }

    /// The flows that a graph of this scope shows, as indexes into the set.
    pub fn in_scope(&self, scope: Scope) -> Vec<usize> {
        match scope {
            Scope::One => self.listed.get(self.flow).copied().into_iter().collect(),
            Scope::All => self.listed.clone(),
        }
    }

    pub fn chosen(&self) -> Option<&Flow> {
        self.set.flows.get(*self.listed.get(self.flow)?)
    }

    pub fn chosen_step(&self) -> Option<&FlowStep> {
        self.chosen()?.steps.get(self.step)
    }

    /// The rows of the list of steps.
    pub fn rows(&self) -> Vec<StepRow> {
        self.chosen().map_or_else(Vec::new, |f| step_rows_of(&f.steps, &self.open))
    }

    /// A flow starts at its last step, the dangerous call.
    fn choose(&mut self, flow: usize) {
        self.flow = flow.min(self.listed.len().saturating_sub(1));
        self.open.clear();
        self.step = self.chosen().map_or(0, |f| f.steps.len().saturating_sub(1));
        if let Some(StepRow::Group { chosen, .. }) = self.rows().last() {
            self.step = *chosen;
        }
    }

    pub fn spot(&self) -> Option<Spot> {
        let step = self.chosen_step().filter(|s| !s.file.is_empty())?;
        Some(Spot { file: step.file.clone(), line: u32::try_from(step.line).ok().filter(|l| *l > 0) })
    }

    /// The steps of the chosen flow as CSV.
    pub fn steps_csv(&self) -> String {
        let mut out = "Step,Kind,File,Line,Method,Code\r\n".to_string();
        for (i, step) in self.chosen().iter().flat_map(|f| f.steps.iter().enumerate()) {
            let fields = [&step.kind, &step.file, &step.line.to_string(), &step.method, &step.code];
            let fields = fields.map(|f| csv_field(f)).join(",");
            out.push_str(&format!("{},{fields}\r\n", i + 1));
        }
        out
    }
}

impl State {
    /// Read and centre the code of the chosen step.
    pub(super) fn follow_step(&mut self, tx: &mut Tx) {
        let Some(project) = self.hub.project(self.shown) else { return };
        let spot = self.explore.flows().and_then(FlowsShown::spot);
        self.explore.show(spot, &project, &self.jobs);
        self.explore.doc.center(tx);
        self.follow_explained();
    }

    pub fn choose_flow(&mut self, flow: usize, tx: &mut Tx) {
        let Some(shown) = self.explore.flows_mut() else { return };
        shown.choose(flow);
        let at = shown.flow;
        tx.scroll_into_view_in("explore-flows", format!("flow-row-{at}"));
        self.follow_step(tx);
        self.follow_choice(tx);
    }

    /// Show only the chosen flow as a graph, or all that are listed.
    pub fn toggle_flow_scope(&mut self, tx: &mut Tx) {
        self.set_flow_scope(self.explore.flow_scope.other(), tx);
    }

    pub fn set_flow_scope(&mut self, scope: Scope, tx: &mut Tx) {
        if self.explore.flow_scope != scope {
            self.explore.flow_scope = scope;
            self.follow_flows(tx);
        }
    }

    pub fn move_flow(&mut self, by: isize, tx: &mut Tx) {
        let Some(shown) = self.explore.flows() else { return };
        self.choose_flow(shown.flow.saturating_add_signed(by), tx);
    }

    pub fn choose_step(&mut self, step: usize, tx: &mut Tx) {
        let Some(shown) = self.explore.flows_mut() else { return };
        let last = shown.chosen().map_or(0, |f| f.steps.len().saturating_sub(1));
        shown.step = step.min(last);
        self.follow_step(tx);
    }

    pub fn move_flow_step(&mut self, by: isize, tx: &mut Tx) {
        let Some(shown) = self.explore.flows() else { return };
        self.choose_step(shown.step.saturating_add_signed(by), tx);
    }

    /// List all the steps of a line, or only the one that stands for them.
    pub fn toggle_group(&mut self, first: usize, tx: &mut Tx) {
        let Some(shown) = self.explore.flows_mut() else { return };
        let Some(step) = shown.chosen().and_then(|f| f.steps.get(first)) else { return };
        let key = (step.file.clone(), step.line);
        if !shown.open.remove(&key) {
            shown.open.insert(key);
        }
        self.choose_step(first, tx);
    }

    pub fn toggle_subflows(&mut self, tx: &mut Tx) {
        if let Some(shown) = self.explore.flows_mut() {
            shown.show_subflows = !shown.show_subflows;
            shown.relist();
        }
        self.follow_step(tx);
        self.follow_flows(tx);
    }

    pub fn toggle_mitigated(&mut self, tx: &mut Tx) {
        if let Some(shown) = self.explore.flows_mut() {
            shown.hide_mitigated = !shown.hide_mitigated;
            shown.relist();
        }
        self.follow_step(tx);
        self.follow_flows(tx);
    }

    pub fn copy_steps(&mut self, tx: &mut Tx) {
        if let Some(shown) = self.explore.flows() {
            let aside = shown.chosen_index().is_some_and(|i| shown.work.aside(i).is_some());
            tx.copy(shown.steps_csv());
            self.toast(if aside { "Copied the steps as CSV. The flow is set aside" } else { "Copied the steps as CSV" }, tx);
        }
    }
}
