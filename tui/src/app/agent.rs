//! The events of a run of the agent, and the scrolling of its answer.

use super::*;

impl App {
    /// Enable the agent, storing the channel pair and a cancel flag.
    pub fn enable_agent(&mut self) {
        self.agent_enabled = true;
    }

    /// Cancel the running agent.
    pub fn cancel_agent(&mut self) {
        self.chat.cancel.store(true, AtomicOrdering::SeqCst);
        self.waker.wake();
    }

    /// Drain all available agent events from the channel and update the transcript. Returns
    /// whether there was any, or the run turned out to have ended.
    pub fn drain_agent_events(&mut self) -> bool {
        let rx = match self.chat.rx.take() {
            Some(rx) => rx,
            None => return false,
        };
        let mut changed = false;
        loop {
            let event = match rx.try_recv() {
                Ok(e) => e,
                Err(mpsc::TryRecvError::Empty) => {
                    self.chat.rx = Some(rx);
                    return changed;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.chat.active = false;
                    self.chat.streaming = false;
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
        let Some(AgentEntry::UserQuery(question)) = self.chat.transcript.first() else { return };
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
                match self.chat.transcript.last_mut() {
                    Some(AgentEntry::Text(text)) if self.chat.streaming => text.push_str(&t),
                    _ => self.push_streamed(AgentEntry::Text(t)),
                }
                self.chat.last_tool = Some("thinking".into());
            }
            AgentEvent::ThinkingDelta(t) => {
                match self.chat.transcript.last_mut() {
                    Some(AgentEntry::Thinking(thinking)) if self.chat.streaming => thinking.push_str(&t),
                    _ => self.push_streamed(AgentEntry::Thinking(t)),
                }
                self.chat.last_tool = Some("thinking".into());
            }
            AgentEvent::ToolCall { id, name, input } => {
                self.chat.streaming = false;
                self.chat.last_tool = Some(tool_label(&name).to_string());
                self.chat.transcript.push(AgentEntry::ToolCall {
                    _id: id, name, input, result: None, is_error: false,
                });
            }
            AgentEvent::ToolResult { id, content, is_error } => {
                // Attach the result to the matching tool card (search from the end
                // for the call with this id that has no result yet).
                for entry in self.chat.transcript.iter_mut().rev() {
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
                self.chat.total_in = self.chat.total_in.saturating_add(input_tokens);
                self.chat.total_out = self.chat.total_out.saturating_add(output_tokens);
                self.chat.streaming = false;
                self.chat.transcript.push(AgentEntry::Usage { input_tokens, output_tokens });
            }
            AgentEvent::StopReason(reason) => {
                self.chat.streaming = false;
                self.chat.transcript.push(AgentEntry::StopReason(reason));
            }
            AgentEvent::Error(msg) => {
                self.chat.streaming = false;
                self.chat.transcript.push(AgentEntry::Error(msg));
                self.chat.active = false;
            }
            AgentEvent::History(messages) => {
                // Persist the conversation so the next prompt resumes with context.
                self.chat.history = messages;
            }
            AgentEvent::Done => {
                self.chat.streaming = false;
                let cancelled = self.chat.cancel.load(AtomicOrdering::SeqCst);
                self.chat.transcript.push(match cancelled {
                    true => AgentEntry::StopReason("cancelled".into()),
                    false => AgentEntry::Done,
                });
                self.chat.active = false;
                self.chat.rx = None;
                // Install any flow result from the last transcript entry into the flow view.
                self.install_pending_flows();
                self.keep_conversation();
                self.mark_question(if cancelled { "cancelled" } else { "agent done" }, !cancelled);
            }
            AgentEvent::Profile(line) => {
                // Live profile updates from the orchestrator (per-sub-agent cost/timing).
                // Display in the REPL transcript as informational entries.
                self.chat.streaming = false;
                self.chat.transcript.push(AgentEntry::Text(format!("\n{line}\n")));
            }
        }
        // When auto-scroll is on, the renderer pins the view to the bottom; the
        // exact line offset depends on the rendered line count so it is computed
        // there rather than here.
    }

    /// Begin an entry that the next deltas go on.
    fn push_streamed(&mut self, entry: AgentEntry) {
        self.chat.transcript.push(entry);
        self.chat.streaming = true;
    }

    /// Forget the answer and what is kept to draw it.
    pub fn clear_transcript(&mut self) {
        self.chat.transcript.clear();
        self.chat.streaming = false;
        self.chat.scroll = 0;
        self.chat.lines = Default::default();
        self.chat.flows = None;
        self.chat.turn += 1;
    }

    /// Which question of the agent the transcript belongs to. Another number means that the
    /// transcript was begun anew.
    pub fn agent_turn(&self) -> u64 {
        self.chat.turn
    }

    /// Whether something that is drawn moves without anything happening: the spinner of a run of
    /// the agent, of a scan or of a start.
    pub fn animating(&self) -> bool {
        let starting = |t: &crate::app::BgTaskInfo| t.status == crate::app::BgStatus::Running;
        self.chat.active
            || self.scan_is_running()
            || self.bg_progress.lock().is_ok_and(|tasks| tasks.iter().any(starting))
    }

    /// Show the next frame of the spinner.
    pub fn advance_spinner(&mut self) {
        self.chat.spinner = self.chat.spinner.wrapping_add(1);
    }

    /// Scan the transcript backwards for the last successful flow tool call and install its
    /// result in `self.flows`, switching the output panel to the flow master/detail view.
    pub(crate) fn install_pending_flows(&mut self) {
        if self.away {
            // They are shown when the conversation that found them is current again.
            self.chat.flows_waiting = self.chat.transcript.iter().any(|e| {
                matches!(e, AgentEntry::ToolCall { name, is_error: false, result: Some(_), .. }
                    if name == "atom_flows" || name == "atom_flows_through")
            });
            return;
        }
        for entry in self.chat.transcript.iter().rev() {
            if let AgentEntry::ToolCall { _id, name, result, is_error, .. } = entry {
                if *is_error { continue; }
                // Atom engine flow result — deserialize into FlowSet.
                if name == "atom_flows" || name == "atom_flows_through" {
                    // Every later result and the end of the run come here again, and the flows
                    // that are shown already are not parsed a second time.
                    let shown = self.chat.flows.as_ref() == Some(_id)
                        && self.flows.is_some()
                        && self.chosen == Some(Screen::Flows);
                    if !shown
                        && let Some(res) = result
                        && let Ok(fs) = serde_json::from_str::<FlowSet>(res) {
                            self.chat.flows = Some(_id.clone());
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
        self.chat.total_lines.saturating_sub(self.chat.viewport)
    }

    /// Scroll the agent transcript up or down by `n` rendered lines.
    pub fn agent_scroll_lines(&mut self, delta: isize) {
        let max = self.agent_max_scroll();
        let new = (self.chat.scroll as isize + delta).clamp(0, max as isize) as usize;
        self.chat.scroll = new;
        self.chat.lines.moved += delta;
        // The next frame follows again once the user reaches the very bottom.
        if delta < 0 && max > 0 {
            self.chat.auto_scroll = false;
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
        let page = self.chat.viewport.saturating_sub(1).max(1) as isize;
        self.agent_scroll_lines(-page);
    }

    pub fn agent_page_down(&mut self) {
        let page = self.chat.viewport.saturating_sub(1).max(1) as isize;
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
        app.chat.active = true;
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
