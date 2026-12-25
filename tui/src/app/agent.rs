//! The events of a run of the agent, and the scrolling of its answer.

use super::*;

impl App {
    /// Enable the agent, storing the channel pair and a cancel flag.
    pub fn enable_agent(&mut self) {
        self.agent_enabled = true;
        self.agent_cancel = Some(Arc::new(AtomicBool::new(false)));
    }

    /// Cancel the running agent.
    pub fn cancel_agent(&mut self) {
        if let Some(ref cancel) = self.agent_cancel {
            cancel.store(true, AtomicOrdering::SeqCst);
        }
        self.waker.wake();
    }

    /// Drain all available agent events from the channel and update the transcript. Returns
    /// whether there was any, or the run turned out to have ended.
    pub fn drain_agent_events(&mut self) -> bool {
        let rx = match self.agent_rx.take() {
            Some(rx) => rx,
            None => return false,
        };
        let mut changed = false;
        loop {
            let event = match rx.try_recv() {
                Ok(e) => e,
                Err(mpsc::TryRecvError::Empty) => {
                    self.agent_rx = Some(rx);
                    return changed;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.agent_active = false;
                    self.agent_streaming = false;
                    return true;
                }
            };
            changed = true;
            self.apply_agent_event(event);
        }
    }

    /// Say what became of the question, where the input panel has a line for it. Most questions
    /// are only in the transcript.
    pub(crate) fn mark_question(&mut self, status: &str, ok: bool) {
        let Some(AgentEntry::UserQuery(question)) = self.agent_transcript.first() else { return };
        if let Some(entry) = self.repl.entries.last_mut()
            && entry.input == *question
        {
            entry.status = status.into();
            entry.ok = ok;
        }
    }

    /// Apply a single agent event to the transcript state.
    pub(crate) fn apply_agent_event(&mut self, event: AgentEvent) {
        match event {
            AgentEvent::TextDelta(t) => {
                match self.agent_transcript.last_mut() {
                    Some(AgentEntry::Text(text)) if self.agent_streaming => text.push_str(&t),
                    _ => self.push_streamed(AgentEntry::Text(t)),
                }
                self.agent_last_tool = Some("thinking".into());
            }
            AgentEvent::ThinkingDelta(t) => {
                match self.agent_transcript.last_mut() {
                    Some(AgentEntry::Thinking(thinking)) if self.agent_streaming => thinking.push_str(&t),
                    _ => self.push_streamed(AgentEntry::Thinking(t)),
                }
                self.agent_last_tool = Some("thinking".into());
            }
            AgentEvent::ToolCall { id, name, input } => {
                self.agent_streaming = false;
                self.agent_last_tool = Some(tool_label(&name).to_string());
                self.agent_transcript.push(AgentEntry::ToolCall {
                    _id: id, name, input, result: None, is_error: false,
                });
            }
            AgentEvent::ToolResult { id, content, is_error } => {
                // Attach the result to the matching tool card (search from the end
                // for the call with this id that has no result yet).
                for entry in self.agent_transcript.iter_mut().rev() {
                    if let AgentEntry::ToolCall { _id, result, is_error: e, .. } = entry
                        && _id == &id && result.is_none() {
                            *result = Some(content);
                            *e = is_error;
                            break;
                        }
                }
                // A flow result may now be available for the master/detail view.
                self.install_pending_flows();
            }
            AgentEvent::Usage { input_tokens, output_tokens, .. } => {
                self.agent_total_in = self.agent_total_in.saturating_add(input_tokens);
                self.agent_total_out = self.agent_total_out.saturating_add(output_tokens);
                self.agent_streaming = false;
                self.agent_transcript.push(AgentEntry::Usage { input_tokens, output_tokens });
            }
            AgentEvent::StopReason(reason) => {
                self.agent_streaming = false;
                self.agent_transcript.push(AgentEntry::StopReason(reason));
            }
            AgentEvent::Error(msg) => {
                self.agent_streaming = false;
                self.agent_transcript.push(AgentEntry::Error(msg));
                self.agent_active = false;
            }
            AgentEvent::History(messages) => {
                // Persist the conversation so the next prompt resumes with context.
                self.agent_history = messages;
            }
            AgentEvent::Done => {
                self.agent_streaming = false;
                let cancelled = self.agent_cancel.as_ref().is_some_and(|c| c.load(AtomicOrdering::SeqCst));
                self.agent_transcript.push(match cancelled {
                    true => AgentEntry::StopReason("cancelled".into()),
                    false => AgentEntry::Done,
                });
                self.agent_active = false;
                self.agent_rx = None;
                // Install any flow result from the last transcript entry into the flow view.
                self.install_pending_flows();
                self.keep_conversation();
                self.mark_question(if cancelled { "cancelled" } else { "agent done" }, !cancelled);
            }
            AgentEvent::Profile(line) => {
                // Live profile updates from the orchestrator (per-sub-agent cost/timing).
                // Display in the REPL transcript as informational entries.
                self.agent_streaming = false;
                self.agent_transcript.push(AgentEntry::Text(format!("\n{line}\n")));
            }
        }
        // When auto-scroll is on, the renderer pins the view to the bottom; the
        // exact line offset depends on the rendered line count so it is computed
        // there rather than here.
    }

    /// Begin an entry that the next deltas go on.
    fn push_streamed(&mut self, entry: AgentEntry) {
        self.agent_transcript.push(entry);
        self.agent_streaming = true;
    }

    /// Forget the answer and what is kept to draw it.
    pub fn clear_transcript(&mut self) {
        self.agent_transcript.clear();
        self.agent_streaming = false;
        self.agent_scroll = 0;
        self.agent_lines = Default::default();
        self.agent_flows = None;
        self.agent_turn += 1;
    }

    /// Which question of the agent the transcript belongs to. Another number means that the
    /// transcript was begun anew.
    pub fn agent_turn(&self) -> u64 {
        self.agent_turn
    }

    /// Whether something that is drawn moves without anything happening: the spinner of a run.
    pub fn animating(&self) -> bool {
        self.agent_active
    }

    /// Show the next frame of the spinner.
    pub fn advance_spinner(&mut self) {
        self.agent_spinner = self.agent_spinner.wrapping_add(1);
    }

    /// Scan the transcript backwards for the last successful flow tool call and install its
    /// result in `self.flows`, switching the output panel to the flow master/detail view.
    pub(crate) fn install_pending_flows(&mut self) {
        for entry in self.agent_transcript.iter().rev() {
            if let AgentEntry::ToolCall { _id, name, result, is_error, .. } = entry {
                if *is_error { continue; }
                // Atom engine flow result — deserialize into FlowSet.
                if name == "atom_flows" || name == "atom_flows_through" {
                    // Every later result and the end of the run come here again, and the flows
                    // that are shown already are not parsed a second time.
                    let shown = self.agent_flows.as_ref() == Some(_id)
                        && self.flows.is_some()
                        && self.chosen == Some(Screen::Flows);
                    if !shown
                        && let Some(res) = result
                        && let Ok(fs) = serde_json::from_str::<FlowSet>(res) {
                            self.agent_flows = Some(_id.clone());
                            self.flows = Some(fs);
                            self.output = None;
                            self.new_flows();
                        }
                    break;
                }
                // Backend tool results are already visible in the agent transcript.
                // Do not hijack the output panel with a raw table.
            }
        }
    }

    /// Largest valid top-line offset for the transcript viewport.
    pub(crate) fn agent_max_scroll(&self) -> usize {
        self.agent_total_lines.saturating_sub(self.agent_viewport)
    }

    /// Scroll the agent transcript up or down by `n` rendered lines.
    pub fn agent_scroll_lines(&mut self, delta: isize) {
        let max = self.agent_max_scroll();
        let new = (self.agent_scroll as isize + delta).clamp(0, max as isize) as usize;
        self.agent_scroll = new;
        self.agent_lines.moved += delta;
        // The next frame follows again once the user reaches the very bottom.
        if delta < 0 && max > 0 {
            self.agent_auto_scroll = false;
        }
    }

    /// Scroll the agent transcript up or down by one line.
    pub fn agent_scroll_up(&mut self) {
        self.agent_scroll_lines(-1);
    }

    pub fn agent_scroll_down(&mut self) {
        self.agent_scroll_lines(1);
    }

    pub fn agent_page_up(&mut self) {
        let page = self.agent_viewport.saturating_sub(1).max(1) as isize;
        self.agent_scroll_lines(-page);
    }

    pub fn agent_page_down(&mut self) {
        let page = self.agent_viewport.saturating_sub(1).max(1) as isize;
        self.agent_scroll_lines(page);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Summary;

    #[test]
    fn the_flows_of_the_agent_are_parsed_once_and_again_when_something_took_their_place() {
        let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
        app.agent_active = true;
        let call = |app: &mut App, id: &str, name: &str, content: &str| {
            let (input, content) = (serde_json::json!({}), content.to_string());
            app.apply_agent_event(AgentEvent::ToolCall { id: id.into(), name: name.into(), input });
            app.apply_agent_event(AgentEvent::ToolResult { id: id.into(), content, is_error: false });
        };
        call(&mut app, "1", "atom_flows", r#"{"title":"first","flows":[]}"#);
        let shown = app.result_number();
        call(&mut app, "2", "read_file", "text");
        assert_eq!(app.result_number(), shown, "the same flows are not installed again");
        app.install_table(ResultTable::default(), None);
        call(&mut app, "3", "read_file", "text");
        assert_eq!(app.screen(), Screen::Agent);
        assert!(app.output.is_none() && app.flows.is_some(), "the flows come back as before");
        call(&mut app, "4", "atom_flows", r#"{"title":"second","flows":[]}"#);
        assert_eq!(app.flows.as_ref().map(|f| f.title.as_str()), Some("second"));
    }
}
