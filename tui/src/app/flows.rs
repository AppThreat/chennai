//! Which data flows are shown.

use super::*;

impl App {
    /// Convenience entry point for the data-flows preset (bound to `d`): all flows.
    pub fn run_dataflows(&mut self) {
        self.repl.set_text("dataflows");
        self.execute("dataflows");
        self.repl.clear();
    }

    /// Convenience entry point for the reachable-flows preset (bound to `r`): only flows
    /// attributable to a package (purl-tagged).
    pub fn run_reachables(&mut self) {
        self.repl.set_text("reachables");
        self.execute("reachables");
        self.repl.clear();
    }

    /// Recompute which flows are visible after applying the sub-flow / mitigation filters.
    pub(crate) fn recompute_flow_visible(&mut self) {
        self.flow_visible.clear();
        if let Some(fs) = &self.flows {
            for (i, f) in fs.flows.iter().enumerate() {
                if !self.show_subflows && f.sub_flow_of.is_some() {
                    continue;
                }
                if self.hide_mitigated && f.mitigated {
                    continue;
                }
                self.flow_visible.push(i);
            }
        }
        self.flow_state.select(self.flow_state.selected, self.flow_visible.len());
    }

    /// The flow currently selected in the master list, if any.
    pub fn selected_flow(&self) -> Option<&Flow> {
        let fs = self.flows.as_ref()?;
        let idx = *self.flow_visible.get(self.flow_state.selected)?;
        fs.flows.get(idx)
    }

    /// Toggle showing sub-flows (paths contained within a longer flow).
    pub fn toggle_subflows(&mut self) {
        if self.flows.is_none() {
            return;
        }
        self.show_subflows = !self.show_subflows;
        self.recompute_flow_visible();
        self.status = format!(
            "sub-flows {} — {} flow(s) shown",
            if self.show_subflows { "shown" } else { "hidden" },
            self.flow_visible.len()
        );
    }

    /// Toggle hiding mitigated flows (those with a validation/sanitisation step).
    pub fn toggle_mitigated(&mut self) {
        if self.flows.is_none() {
            return;
        }
        self.hide_mitigated = !self.hide_mitigated;
        self.recompute_flow_visible();
        self.status = format!(
            "mitigated flows {} — {} flow(s) shown",
            if self.hide_mitigated { "hidden" } else { "shown" },
            self.flow_visible.len()
        );
    }
}
