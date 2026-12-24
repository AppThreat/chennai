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
                    // Sync accumulated thinking to transcript for real-time display.
                    self.sync_thinking_to_transcript();
                    return changed;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.agent_active = false;
                    return true;
                }
            };
            changed = true;
            self.apply_agent_event(event);
        }
    }

    /// Apply a single agent event to the transcript state.
    pub(crate) fn apply_agent_event(&mut self, event: AgentEvent) {
        match event {
            AgentEvent::TextDelta(t) => {
                if self.agent_current_text.is_empty() {
                    // Flush any accumulated thinking as a block.
                    if !self.agent_current_thinking.is_empty() {
                        let t = std::mem::take(&mut self.agent_current_thinking);
                        self.agent_transcript.push(AgentEntry::Thinking(t));
                    }
                }
                self.agent_current_text.push_str(&t);
                self.agent_last_tool = Some("thinking".into());
            }
            AgentEvent::ThinkingDelta(t) => {
                self.agent_current_thinking.push_str(&t);
                self.agent_last_tool = Some("thinking".into());
            }
            AgentEvent::ToolCall { id, name, input } => {
                // Flush accumulated text.
                self.flush_current_text();
                self.flush_current_thinking();
                self.agent_last_tool = Some(tool_label(&name).to_string());
                self.agent_transcript.push(AgentEntry::ToolCall {
                    _id: id, name, input, result: None, is_error: false,
                });
                self.agent_pending_tool = None;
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
                self.agent_transcript.push(AgentEntry::Usage { input_tokens, output_tokens });
            }
            AgentEvent::StopReason(reason) => {
                self.flush_current_text();
                self.flush_current_thinking();
                self.agent_transcript.push(AgentEntry::StopReason(reason));
            }
            AgentEvent::Error(msg) => {
                self.flush_current_text();
                self.flush_current_thinking();
                self.agent_transcript.push(AgentEntry::Error(msg));
                self.agent_active = false;
            }
            AgentEvent::History(messages) => {
                // Persist the conversation so the next prompt resumes with context.
                self.agent_history = messages;
            }
            AgentEvent::Done => {
                self.flush_current_text();
                self.flush_current_thinking();
                self.agent_transcript.push(AgentEntry::Done);
                self.agent_active = false;
                self.agent_rx = None;
                // Install any flow result from the last transcript entry into the flow view.
                self.install_pending_flows();
                // Update the REPL entry status.
                if let Some(entry) = self.repl.entries.last_mut() {
                    entry.status = "agent done".into();
                    entry.ok = true;
                }
            }
            AgentEvent::Profile(line) => {
                // Live profile updates from the orchestrator (per-sub-agent cost/timing).
                // Display in the REPL transcript as informational entries.
                self.agent_transcript.push(AgentEntry::Text(format!("\n{line}\n")));
            }
        }
        // When auto-scroll is on, the renderer pins the view to the bottom; the
        // exact line offset depends on the rendered line count so it is computed
        // there rather than here.
    }

    /// Commit the current TextDelta accumulation as a transcript entry.
    pub(crate) fn flush_current_text(&mut self) {
        let t = std::mem::take(&mut self.agent_current_text);
        if !t.is_empty() {
            self.agent_transcript.push(AgentEntry::Text(t));
        }
    }

    /// Commit the current ThinkingDelta accumulation as a transcript entry.
    pub(crate) fn flush_current_thinking(&mut self) {
        let t = std::mem::take(&mut self.agent_current_thinking);
        if t.is_empty() {
            return;
        }
        if let Some(AgentEntry::Thinking(last)) = self.agent_transcript.last()
            && last == &t {
                return; // Already synced via sync_thinking_to_transcript.
            }
        self.agent_transcript.push(AgentEntry::Thinking(t));
    }

    /// Sync accumulated thinking to the transcript for real-time display.
    /// Updates the last thinking entry in-place if present, or appends a new one.
    pub(crate) fn sync_thinking_to_transcript(&mut self) {
        let thinking = &self.agent_current_thinking;
        if thinking.is_empty() {
            return;
        }
        match self.agent_transcript.last_mut() {
            Some(AgentEntry::Thinking(last)) => {
                if thinking.len() > last.len() {
                    *last = thinking.clone();
                }
            }
            _ => {
                self.agent_transcript.push(AgentEntry::Thinking(thinking.clone()));
            }
        }
    }

    /// Scan the transcript backwards for the last successful flow tool call and install its
    /// result in `self.flows`, switching the output panel to the flow master/detail view.
    pub(crate) fn install_pending_flows(&mut self) {
        for entry in self.agent_transcript.iter().rev() {
            if let AgentEntry::ToolCall { name, result, is_error, .. } = entry {
                if *is_error { continue; }
                // Atom engine flow result — deserialize into FlowSet.
                if name == "atom_flows" || name == "atom_flows_through" {
                    if let Some(res) = result
                        && let Ok(fs) = serde_json::from_str::<FlowSet>(res) {
                            self.flows = Some(fs);
                            self.output = None;
                            self.flow_state = ListState::default();
                            self.flow_detail_scroll = 0;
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
        // Re-engage auto-scroll only once the user reaches the very bottom.
        self.agent_auto_scroll = new >= max;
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
