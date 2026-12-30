//! What Enter, the arrows, clicks and the wheel do.

use super::*;

impl App {
    /// The scroll/selection state for the focused panel, if it is a navigable table.
    pub fn focused_list(&mut self) -> Option<(&mut ListState, usize)> {
        match self.focus {
            Panel::Summary => {
                let len = self.summary.rows.len();
                Some((&mut self.summary_state, len))
            }
            Panel::Output => {
                // When the detail pane is open and focused, arrow keys scroll it instead.
                if self.detail_focused && self.detail.is_some() {
                    return None;
                }
                match self.screen() {
                    // The tree moves by its own keys.
                    Screen::Failure | Screen::Tree => None,
                    Screen::Findings => self.findings_list(),
                    Screen::Agent => {
                        let len = self.chat.transcript.len().max(1);
                        Some((&mut self.output_state, len))
                    }
                    // Output navigation drives the list of flows.
                    Screen::Flows => {
                        let len = self.flow_visible.len();
                        Some((&mut self.flow_state, len))
                    }
                    // The reason of a start that did not work is scrolled like a list without end.
                    // Drawing keeps the first line within the text.
                    Screen::Start if self.start_problem().is_some() => {
                        Some((&mut self.output_state, usize::MAX))
                    }
                    // Starter questions in the empty Output panel (atom and non-atom alike).
                    Screen::Start if !self.starter_questions.is_empty() => {
                        let len = self.starter_questions.len();
                        Some((&mut self.output_state, len))
                    }
                    Screen::Table | Screen::Start => Some((&mut self.output_state, self.table_visible.len())),
                }
            }
            Panel::Repl => None,
        }
    }

    /// Enter pressed: behaviour depends on the focused panel.
    pub fn on_enter(&mut self) {
        match self.focus {
            Panel::Summary => self.run_summary_row(self.summary_state.selected, true),
            Panel::Repl => self.submit_repl(),
            Panel::Output => match self.screen() {
                Screen::Findings => self.next_pane(),
                // Starter questions: execute the selected question on Enter.
                Screen::Start if !self.starter_questions.is_empty() => {
                    self.run_starter_question(self.output_state.selected);
                }
                Screen::Flows => self.focus_flow_pane(FlowPane::Steps),
                Screen::Table if !self.detail_focused => self.open_detail_for_selected(),
                _ => {}
            },
        }
    }

    /// Handle a left-button click at a terminal cell. Returns nothing; updates focus/selection and
    /// triggers a query on a double-click within the summary panel.
    pub fn on_click(&mut self, col: u16, row: u16) {
        // Focus whichever panel was clicked.
        if let Some((panel, _)) = self
            .panel_rects
            .iter()
            .find(|(_, r)| contains(r, col, row))
            .copied()
        {
            self.focus = panel;
        }

        if self.click_findings(col, row) || self.click_tree(col, row) {
            return;
        }

        // Within the summary data rows, select and detect double-click.
        if let Some(area) = self.summary_rows_area
            && contains(&area, col, row) {
                let idx = self.summary_state.scroll + (row - area.y) as usize;
                if idx < self.summary.rows.len() {
                    let now = Instant::now();
                    let is_double = self
                        .last_click
                        .map(|(t, r)| r == idx && now.duration_since(t).as_millis() < DOUBLE_CLICK_MS)
                        .unwrap_or(false);
                    self.summary_state.select(idx, self.summary.rows.len());
                    self.last_click = Some((now, idx));
                    if is_double {
                        self.run_summary_row(idx, true);
                    }
                }
            }

        // Within the flow master list, select the clicked flow.
        if let Some(area) = self.flow_rows_area
            && contains(&area, col, row) && !self.flow_visible.is_empty() {
                let idx = self.flow_state.scroll + (row - area.y) as usize;
                self.flow_state.select(idx, self.flow_visible.len());
            }

        // Clicking an Output table column header sorts by that column.
        if let Some(i) = self.table_header_cells.iter().position(|c| contains(c, col, row)) {
            self.sort_by_column(i);
        }

        // The keys go to the explanation of a flow after a click on it, and back after one beside it.
        if self.flow_words.open {
            self.flow_words.focused = self.flow_words_area.is_some_and(|a| contains(&a, col, row));
        }

        // A click on a step chooses it, and on a group also opens or closes it.
        if let Some(area) = self.flow_detail_area
            && contains(&area, col, row)
            && let Some(&(_, at)) = self.flow_step_rows.iter().find(|(y, _)| *y == row)
        {
            self.flow_pane = FlowPane::Steps;
            self.flow_row = at;
            if matches!(self.step_rows().get(at), Some(StepRow::Group { .. })) {
                self.toggle_step_group();
            }
        }
        if self.flow_rows_area.is_some_and(|a| contains(&a, col, row)) {
            self.flow_pane = FlowPane::List;
        }

        // Starter questions in the empty Output panel (one line per question).
        if self.screen() == Screen::Start
            && let Some(area) = self.starter_questions_area
            && contains(&area, col, row)
        {
            let idx = row.saturating_sub(area.y) as usize;
            if idx < self.starter_questions.len() {
                self.output_state.select(idx, self.starter_questions.len());
                self.run_starter_question(idx);
            }
        }
    }

    pub fn open_detail_for_selected(&mut self) {
        let Some(kind) = self.detail_query_kind.clone() else {
            self.status = "these rows have no details".into();
            return;
        };
        let Some(table) = self.output.as_ref() else {
            return;
        };
        let sel = self.output_state.selected;
        let Some(&row_idx) = self.table_visible.get(sel) else {
            return;
        };
        let row = table.rows[row_idx].clone();
        self.open_detail_of(&kind, &row);
    }

    /// Ask the engine for the details of a row of a table of `kind`. Returns whether it was asked:
    /// rows of some kinds have none.
    pub fn open_detail_of(&mut self, kind: &str, row: &[crate::model::Cell]) -> bool {
        if kind == crate::depscan::table::KIND {
            return self.open_depscan_row(row);
        }
        let (key, file, line): (String, Option<String>, Option<i64>) = match kind {
            "files" => {
                let key = row.first().map(|c| c.v.clone()).unwrap_or_default();
                (key, None, None)
            }
            "methods" | "externalMethods" | "internalMethods" => {
                let key = row.get(1).map(|c| c.v.clone()).unwrap_or_default();
                (key, None, None)
            }
            "calls" => {
                let key = row.first().map(|c| c.v.clone()).unwrap_or_default();
                let file = row.get(2).map(|c| c.v.clone());
                let line = row.get(3).and_then(|c| c.v.parse::<i64>().ok());
                (key, file, line)
            }
            _ => {
                self.status = "these rows have no details".into();
                return false;
            }
        };

        if key.is_empty() {
            return false;
        }

        let mut args = serde_json::json!({ "kind": kind, "key": key });
        if let Some(f) = file {
            args["file"] = serde_json::Value::String(f);
        }
        if let Some(l) = line {
            args["line"] = serde_json::Value::Number(l.into());
        }

        self.request("details", None, false, |engine, cancel| {
            ask(engine, cancel, "detail", args).map_or_else(Outcome::Error, Outcome::Detail)
        });
        true
    }

    pub fn close_detail(&mut self) {
        self.detail = None;
        self.detail_focused = false;
        self.detail_child_area = None;
        self.detail_code_area = None;
        self.status = String::new();
    }

    pub fn toggle_detail_focus(&mut self) {
        if self.detail.is_some() {
            self.detail_focused = !self.detail_focused;
        }
    }

    pub fn detail_scroll_down(&mut self) {
        if self.detail_focused {
            let child_len = self.detail.as_ref().map(|d| d.child_rows.len()).unwrap_or(0);
            if self.detail_child_scroll + self.detail_child_visible < child_len {
                self.detail_child_scroll += 1;
            } else {
                let code_lines = self.detail_source.as_ref().map_or(0, |s| s.lines.len());
                if self.detail_code_scroll + self.detail_code_visible < code_lines {
                    self.detail_code_scroll += 1;
                }
            }
        }
    }

    pub fn detail_scroll_up(&mut self) {
        if self.detail_focused {
            if self.detail_child_scroll > 0 {
                self.detail_child_scroll -= 1;
            } else if self.detail_code_scroll > 0 {
                self.detail_code_scroll -= 1;
            }
        }
    }

    /// Position-aware scroll: route a wheel event to whichever pane the pointer is over.
    /// Falls back to the keyboard-focused list when the pointer is not over a specific sub-pane.
    pub fn scroll_at(&mut self, col: u16, row: u16, down: bool) {
        if self.scroll_findings(col, row, down) || self.scroll_tree(col, row, down) {
            return;
        }
        // Agent transcript area (takes priority when showing).
        if let Some(area) = self.agent_transcript_area
            && contains(&area, col, row) {
                // Wheel/touchpad events move several lines per notch for responsiveness.
                self.agent_scroll_lines(if down { 3 } else { -3 });
                return;
            }
        // Node-detail child table.
        if let Some(area) = self.detail_child_area
            && contains(&area, col, row) {
                let len = self.detail.as_ref().map(|d| d.child_rows.len()).unwrap_or(0);
                if down {
                    if self.detail_child_scroll + self.detail_child_visible < len {
                        self.detail_child_scroll += 1;
                    }
                } else {
                    self.detail_child_scroll = self.detail_child_scroll.saturating_sub(1);
                }
                return;
            }
        // Node-detail code pane.
        if let Some(area) = self.detail_code_area
            && contains(&area, col, row) {
                let total = self.detail_source.as_ref().map_or(0, |s| s.lines.len());
                if down {
                    if self.detail_code_scroll + self.detail_code_visible < total {
                        self.detail_code_scroll += 1;
                    }
                } else {
                    self.detail_code_scroll = self.detail_code_scroll.saturating_sub(1);
                }
                return;
            }
        if self.screen() == Screen::Flows && self.flow_words_area.is_some_and(|a| contains(&a, col, row)) {
            self.scroll_flow_words(if down { 3 } else { -3 });
            return;
        }
        // The steps of a flow, where the wheel moves the chosen one.
        if let Some(area) = self.flow_detail_area
            && contains(&area, col, row) {
                self.flow_pane = FlowPane::Steps;
                self.move_flow_row(if down { 1 } else { -1 });
                return;
            }
        // Flow master list.
        if let Some(area) = self.flow_rows_area
            && contains(&area, col, row) {
                let len = self.flow_visible.len();
                if down { self.flow_state.down(len); } else { self.flow_state.up(); }
                return;
            }
        // Summary rows.
        if let Some(area) = self.summary_rows_area
            && contains(&area, col, row) {
                let len = self.summary.rows.len();
                if down { self.summary_state.down(len); } else { self.summary_state.up(); }
                return;
            }
        // Fall back: scroll whichever list has keyboard focus.
        if down {
            if let Some((s, len)) = self.focused_list() { s.down(len); }
        } else {
            if let Some((s, _)) = self.focused_list() { s.up(); }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[allow(unused_imports)]
    use crate::app::testing::*;

    #[test]
    fn click_focuses_the_panel_under_the_cursor() {
        let mut app = app_with_labels(&["Files"]);
        app.panel_rects = vec![
            (Panel::Summary, Rect { x: 0, y: 0, width: 80, height: 10 }),
            (Panel::Repl, Rect { x: 0, y: 10, width: 80, height: 7 }),
            (Panel::Output, Rect { x: 0, y: 17, width: 80, height: 10 }),
        ];
        app.on_click(5, 12); // inside the REPL panel
        assert_eq!(app.focus, Panel::Repl);
        app.on_click(5, 20); // inside the Output panel
        assert_eq!(app.focus, Panel::Output);
    }

    #[test]
    fn double_click_in_summary_runs_row() {
        let mut app = app_with_labels(&["Files", "Methods"]);
        app.summary_state.visible = 10; // as render would set it
        app.summary_rows_area = Some(Rect { x: 0, y: 2, width: 40, height: 10 });
        // First click selects row 1 (y = 2 + 1).
        app.on_click(5, 3);
        assert_eq!(app.summary_state.selected, 1);
        assert!(app.repl.entries.is_empty());
        // Immediate second click on the same row triggers execution.
        app.on_click(5, 3);
        assert_eq!(app.repl.text(), "atom.method");
        assert_eq!(app.repl.entries.len(), 1);
    }
}
