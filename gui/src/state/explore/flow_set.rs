//! Working on several flows of a result at once: ticking them, dismissing them for a reason, opening
//! them again, and giving them to the agent as one task.

use super::super::{Section, State};
use super::FlowsShown;
use chennai::app::App;
use chennai::flows::ask;
use chennai::flows::decide::{Asked, Work};
use chennai::model::FlowSet;
use rune::{TextEdit, Tx};

/// Why flows are dismissed, while it is typed.
pub struct FlowReason {
    pub text: TextEdit,
    pub asked: Asked,
    /// What else it affects, in sentences.
    pub also: Vec<String>,
    /// The number of the result that the flows are of.
    of: u64,
}

impl FlowsShown {
    /// The chosen flow, as an index into the set.
    pub fn chosen_index(&self) -> Option<usize> {
        self.listed.get(self.flow).copied()
    }

    /// The ticked flows, or the chosen one.
    pub fn subjects(&self) -> Vec<usize> {
        self.work.subjects(self.chosen_index())
    }

    /// Look which flows are set aside now, and list them again if that changed.
    pub(super) fn renew(&mut self, app: &App) -> bool {
        let changed = app.refresh_flows(&self.set, &mut self.work);
        if changed {
            self.relist_around();
        }
        changed
    }
}

impl State {
    /// Follow what was decided about the shown flows, here or anywhere else.
    pub(in crate::state) fn renew_flows(&mut self, tx: &mut Tx) {
        let Some(project) = self.hub.project(self.shown) else { return };
        let changed = self.explore.flows_mut().is_some_and(|f| f.renew(&project.driver.app));
        if changed {
            self.listed_again(tx);
        }
    }

    /// Show the code and the graph of what is listed now.
    fn listed_again(&mut self, tx: &mut Tx) {
        if let Some(shown) = self.explore.flows() {
            tx.scroll_into_view_in("explore-flows", format!("flow-row-{}", shown.flow));
        }
        self.follow_step(tx);
        self.follow_choice(tx);
    }

    /// Whether Explore shows flows as a list.
    pub fn lists_flows(&self) -> bool {
        self.explore.flows().is_some() && self.graph().is_none()
    }

    /// The flows that a command is about. A graph shows no ticks, so there it is the chosen one, which
    /// is also the one that is explained.
    fn flow_subjects(&self) -> Vec<usize> {
        let Some(shown) = self.explore.flows() else { return Vec::new() };
        match self.lists_flows() {
            true => shown.subjects(),
            false => shown.chosen_index().into_iter().collect(),
        }
    }

    /// Tick a flow, by its place in the set, or take its tick away.
    pub fn tick_flow(&mut self, flow: usize) {
        if let Some(shown) = self.explore.flows_mut() {
            shown.work.tick(flow);
        }
    }

    pub fn tick_chosen_flow(&mut self) {
        if let Some(flow) = self.explore.flows().and_then(FlowsShown::chosen_index) {
            self.tick_flow(flow);
        }
    }

    pub fn tick_all_flows(&mut self) {
        if let Some(shown) = self.explore.flows_mut() {
            shown.work.tick_all(&shown.listed);
        }
    }

    /// Take all ticks away. Returns whether there were some.
    pub fn untick_flows(&mut self) -> bool {
        let Some(shown) = self.explore.flows_mut() else { return false };
        let some = !shown.work.ticked.is_empty();
        shown.work.ticked.clear();
        some
    }

    /// List the flows that are set aside too, or leave them out again.
    pub fn toggle_aside(&mut self, tx: &mut Tx) {
        let Some(shown) = self.explore.flows_mut() else { return };
        shown.work.show_aside = !shown.work.show_aside;
        shown.relist_around();
        self.listed_again(tx);
    }

    /// Ask why the ticked flows, or the chosen one, are dismissed.
    pub fn ask_flow_reason(&mut self, tx: &mut Tx) {
        self.renew_flows(tx);
        let (Some(app), Some(result), Some(shown)) = (self.app(), self.explore.shown_result(), self.explore.flows()) else {
            return;
        };
        match app.ask_about_flows(&shown.set, &shown.work, &shown.listed, self.flow_subjects()) {
            Ok(asked) => {
                let mut text = TextEdit::default();
                text.focused = true;
                let also = asked.plan.words(&app.findings.all);
                self.explore.flow_reason = Some(FlowReason { text, asked, also, of: result.number });
                tx.focus("flow-reason", false);
            }
            Err(why) => self.toast(why, tx),
        }
    }

    /// Dismiss the flows for the reason that was typed, when there is one.
    pub fn dismiss_flows_with_reason(&mut self, tx: &mut Tx) {
        let Some(typed) = self.explore.flow_reason.take_if(|r| !r.text.text.trim().is_empty()) else { return };
        // An analysis can have ended while the reason was typed.
        self.renew_flows(tx);
        let same = self.explore.shown_result().is_some_and(|r| r.number == typed.of)
            && self.app().zip(self.explore.flows()).is_some_and(|(app, f)| {
                let now = app.ask_about_flows(&f.set, &f.work, &f.listed, typed.asked.chosen.clone());
                now.is_ok_and(|now| now.plan == typed.asked.plan)
            });
        if !same {
            self.toast("Nothing was dismissed: what it is about has changed since you were asked", tx);
            return;
        }
        let plan = typed.asked.plan;
        let done = self.with_flows(tx, |app, set, _| app.dismiss_flows(set, &plan, &typed.text.text));
        if let (true, Some(shown)) = (done, self.explore.flows_mut()) {
            shown.work.ticked.retain(|i| !plan.flows.contains(i));
        }
    }

    /// Open the ticked flows, or the chosen one, again, or take back the last decision about flows.
    pub fn restore_flows(&mut self, tx: &mut Tx) {
        self.renew_flows(tx);
        let chosen = self.flow_subjects();
        let done = self.with_flows(tx, |app, set, work| app.restore_flows(set, work, &chosen));
        if let (true, Some(shown)) = (done, self.explore.flows_mut()) {
            shown.work.ticked.retain(|i| !chosen.contains(i));
        }
    }

    /// Change the core with the shown flows, then list what is left of them.
    fn with_flows(&mut self, tx: &mut Tx, act: impl FnOnce(&mut App, &FlowSet, &Work) -> bool) -> bool {
        let Some((set, work)) = self.explore.flows().map(|f| (f.set.clone(), f.work.clone())) else { return false };
        let mut done = false;
        self.command(tx, |app| done = act(app, &set, &work));
        done
    }

    /// Give the ticked flows, or the chosen one, to the agent as one task.
    pub fn investigate_flows(&mut self, tx: &mut Tx) {
        self.renew_flows(tx);
        let (Some(app), Some(shown)) = (self.app(), self.explore.flows()) else { return };
        let chosen = self.flow_subjects();
        if chosen.is_empty() {
            return self.toast("Choose a flow first", tx);
        }
        if !app.agent_enabled {
            let why = app.provider_and_key().1;
            return self.toast_model(format!("The agent has no model. {why}"), tx);
        }
        let question = ask::question(&shown.set, &shown.work.marks, &chosen);
        let toasts = self.toasts.len();
        let mut taken = false;
        self.command(tx, |app| taken = app.investigate_flows(&question));
        if taken {
            self.toasts.truncate(toasts);
            self.agent.follow_end();
            self.agent.earlier = 0;
            debug_assert!(self.section == Section::Agent);
            tx.scroll_to_bottom_instant("transcript");
        }
    }
}
