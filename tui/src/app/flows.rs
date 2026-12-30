//! Which data flows are shown.

use super::*;
use crate::findings::{Code, read_code};
use crate::model::FlowStep;

/// Where the arrow keys move in the view of the data flows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FlowPane {
    #[default]
    List,
    Steps,
}

/// A row of the steps of a flow. Steps after each other on the same line are one row until it is
/// opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepRow {
    /// A step, by its number, and whether it is in an opened group.
    Step(usize, bool),
    /// The first step of a group, the number of its steps, the step that stands for them and
    /// whether it is open.
    Group { first: usize, count: usize, chosen: usize, open: bool },
}

/// Which of the steps of a group stands for it: the one of the most telling kind.
fn rank(step: &FlowStep) -> (u8, i64) {
    let kind = match step.kind.as_str() {
        "sink" => 0,
        "source" => 1,
        "check" | "sanitizer" => 2,
        "external" => 3,
        _ => 4,
    };
    (kind, -(step.code.chars().count() as i64))
}

/// The rows of `steps`, with the groups of the lines in `open` opened.
pub fn step_rows_of(steps: &[FlowStep], open: &HashSet<(String, i64)>) -> Vec<StepRow> {
    let mut rows = Vec::new();
    let mut first = 0;
    while first < steps.len() {
        let at = &steps[first];
        let count = steps[first..].iter().take_while(|s| s.file == at.file && s.line == at.line).count();
        if count == 1 {
            rows.push(StepRow::Step(first, false));
        } else {
            let open = open.contains(&(at.file.clone(), at.line));
            let chosen = (first..first + count).min_by_key(|&i| rank(&steps[i])).unwrap_or(first);
            rows.push(StepRow::Group { first, count, chosen, open });
            if open {
                rows.extend((first..first + count).map(|i| StepRow::Step(i, true)));
            }
        }
        first += count;
    }
    rows
}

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

    /// Recompute which flows are visible after applying the sub-flow and check filters.
    pub(crate) fn recompute_flow_visible(&mut self) {
        self.flow_visible.clear();
        if let Some(fs) = &self.flows {
            for (i, f) in fs.flows.iter().enumerate() {
                if !self.show_subflows && f.sub_flow_of.is_some() {
                    continue;
                }
                if self.hide_mitigated && f.has_check() || self.flow_work.work.hides(i) {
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

    /// Toggle hiding flows with a check on the way.
    pub fn toggle_mitigated(&mut self) {
        if self.flows.is_none() {
            return;
        }
        self.hide_mitigated = !self.hide_mitigated;
        self.recompute_flow_visible();
        self.status = format!(
            "flows with a check {}, {} flow(s) shown",
            if self.hide_mitigated { "hidden" } else { "shown" },
            self.flow_visible.len()
        );
    }

    /// The rows of the steps of the chosen flow.
    pub fn step_rows(&self) -> Vec<StepRow> {
        self.selected_flow().map_or_else(Vec::new, |flow| step_rows_of(&flow.steps, &self.expanded_lines))
    }

    /// The step that the chosen row stands for.
    pub fn chosen_step(&self) -> Option<&FlowStep> {
        let rows = self.step_rows();
        let row = rows.get(self.flow_row.min(rows.len().saturating_sub(1)))?;
        let at = match row {
            StepRow::Step(i, _) => *i,
            StepRow::Group { chosen, .. } => *chosen,
        };
        self.selected_flow()?.steps.get(at)
    }

    /// Start at the last step, the dangerous call, when another flow was chosen, and read the
    /// file of the chosen step.
    pub fn follow_flow(&mut self) {
        self.follow_flow_words();
        let Some(id) = self.selected_flow().map(|f| f.id) else {
            self.flow_pane = FlowPane::List;
            return;
        };
        if self.flow_detail_id != Some(id) {
            self.flow_detail_id = Some(id);
            self.expanded_lines.clear();
            self.flow_detail_scroll = 0;
            self.flow_row = self.step_rows().len().saturating_sub(1);
        }
        self.flow_row = self.flow_row.min(self.step_rows().len().saturating_sub(1));
        let Some(file) = self.chosen_step().map(|s| s.file.clone()) else { return };
        if self.flow_code.as_ref().is_none_or(|c| c.file != file) {
            let lines = match &self.source_root {
                Some(root) => read_code(std::path::Path::new(root), &file),
                None => Err("The folder with the source code is not known. Give it with --source.".into()),
            };
            self.flow_code = Some(Code { file, lines });
        }
    }

    /// Show a new set of flows from its first one.
    pub(crate) fn new_flows(&mut self) {
        self.choose(Screen::Flows);
        self.detail = None;
        self.flow_state = ListState::default();
        self.flow_detail_scroll = 0;
        self.flow_detail_id = None;
        self.flow_pane = FlowPane::List;
        self.flow_code = None;
        self.new_flow_work(Default::default(), self.flow_work.work.show_aside);
        self.recompute_flow_visible();
        self.follow_flow();
    }

    /// Go from the list of flows into the steps of the chosen one, or back.
    pub fn focus_flow_pane(&mut self, pane: FlowPane) {
        self.follow_flow();
        if pane == FlowPane::List || !self.step_rows().is_empty() {
            self.flow_pane = pane;
        }
    }

    /// Choose another step, `rows` down or, with a negative number, up.
    pub fn move_flow_row(&mut self, rows: isize) {
        self.follow_flow();
        let last = self.step_rows().len().saturating_sub(1);
        self.flow_row = self.flow_row.saturating_add_signed(rows).min(last);
        self.follow_flow();
    }

    /// Open the chosen group, or close it. A step of an open group closes it too.
    pub fn toggle_step_group(&mut self) {
        let rows = self.step_rows();
        let Some(flow) = self.selected_flow() else { return };
        let header = (0..=self.flow_row.min(rows.len().saturating_sub(1))).rev().find_map(|at| match rows.get(at) {
            Some(StepRow::Group { first, .. }) => Some((at, *first)),
            Some(StepRow::Step(_, true)) => None,
            // A step by itself has no group.
            _ => Some((usize::MAX, 0)),
        });
        let Some((at, first)) = header.filter(|(at, _)| *at != usize::MAX) else { return };
        let key = (flow.steps[first].file.clone(), flow.steps[first].line);
        if !self.expanded_lines.remove(&key) {
            self.expanded_lines.insert(key);
        }
        self.flow_row = at;
        self.follow_flow();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Flow, Summary};

    fn step(file: &str, line: i64, kind: &str) -> FlowStep {
        FlowStep { kind: kind.into(), code: format!("{kind}{line}"), file: file.into(), line, ..Default::default() }
    }

    fn app(source_root: Option<String>) -> App {
        let mut app = App::new(None, "x.atom".into(), Summary::default(), source_root);
        let flow = |id, steps| Flow { id, steps, ..Default::default() };
        let flows = vec![
            flow(1, vec![
                step("a.py", 1, "source"),
                step("a.py", 2, "propagation"),
                step("a.py", 2, "propagation"),
                step("b.py", 3, "sink"),
            ]),
            flow(2, vec![step("../secret", 1, "source"), step("a.py", 1, "sink")]),
        ];
        app.settle(Outcome::Flows(FlowSet { total: 2, shown: 2, flows, ..Default::default() }));
        app
    }

    #[test]
    fn the_steps_open_from_the_dangerous_call_and_groups_open_and_close() {
        let mut app = app(None);
        assert_eq!(app.step_rows().len(), 3);
        app.focus_flow_pane(FlowPane::Steps);
        assert_eq!((app.flow_pane, app.flow_row), (FlowPane::Steps, 2));
        app.move_flow_row(-1);
        app.toggle_step_group();
        assert_eq!(app.step_rows().len(), 5);
        app.move_flow_row(2);
        app.toggle_step_group();
        assert_eq!((app.step_rows().len(), app.flow_row), (3, 1));
        app.move_flow_row(-9);
        app.toggle_step_group();
        assert_eq!((app.step_rows().len(), app.flow_row), (3, 0), "a step alone has no group");
        app.flow_state.down(2);
        app.follow_flow();
        assert_eq!(app.flow_row, 1, "another flow starts at its end");
    }

    #[test]
    fn the_file_of_the_chosen_step_is_read_inside_the_project_only() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("project");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("a.py"), "one\ntwo\n").unwrap();
        std::fs::write(root.join("b.py"), "three\n").unwrap();
        std::fs::write(dir.path().join("secret"), "hidden\n").unwrap();
        let mut app = app(Some(root.to_string_lossy().into_owned()));
        app.focus_flow_pane(FlowPane::Steps);
        assert_eq!(app.flow_code.as_ref().unwrap().file, "b.py");
        app.move_flow_row(-2);
        assert_eq!(app.flow_code.as_ref().unwrap().lines.as_ref().unwrap()[0], "one");
        app.flow_state.down(2);
        app.follow_flow();
        app.move_flow_row(-1);
        let code = app.flow_code.as_ref().unwrap();
        assert_eq!(code.file, "../secret");
        assert!(code.lines.is_err());
    }
}
