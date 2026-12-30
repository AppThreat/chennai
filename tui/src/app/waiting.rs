//! What is asked before the analysis is there is kept, and done when it is.

use super::*;

/// What the line of a command says in the REPL while it waits.
const KEPT: &str = "waiting for the engine…";

/// What is to be done when the analysis is there.
pub(crate) enum Waiting {
    /// A line as it was typed.
    Command(String),
    /// A view that was asked for with a key.
    View(View),
}

impl App {
    /// Whether the start is not over and there is neither an engine nor a report to ask yet.
    pub(crate) fn analysis_is_coming(&self) -> bool {
        self.init_phase == InitPhase::Starting && self.engine.is_none() && self.backend.is_none()
    }

    /// Whether the atom of a project that had none is being made, or the list of its packages before that.
    pub fn is_making_atom(&self) -> bool {
        self.analysis_is_coming()
            && self.bg_progress.lock().is_ok_and(|tasks| tasks.iter().any(|t| t.name == "atom" && t.status == BgStatus::Running))
    }

    /// Whether `command` has to be kept until the start has gone further. The SBOM is there
    /// sooner or later than the analysis, so `bom` asks for it alone.
    pub(crate) fn has_to_wait(&self, command: &str) -> bool {
        let first = command.split_whitespace().next().unwrap_or_default();
        match first {
            _ if first.eq_ignore_ascii_case("bom") || first.eq_ignore_ascii_case(":bom") => {
                self.init_phase == InitPhase::Starting && self.bom_store.is_none()
            }
            ":analyze" => self.init_phase == InitPhase::Starting,
            _ => self.analysis_is_coming(),
        }
    }

    pub(crate) fn wait_for_analysis(&mut self, what: Waiting) {
        match &what {
            Waiting::Command(text) => self.repl.record(text, KEPT.into(), true),
            // Of the views asked for with keys only the last one is wanted.
            Waiting::View(_) => self.waiting.retain(|kept| matches!(kept, Waiting::Command(_))),
        }
        self.waiting.push_back(what);
        if let Some(note) = self.waiting_note() {
            self.status = note;
        }
    }

    /// What the status line says about the commands that wait.
    pub(crate) fn waiting_note(&self) -> Option<String> {
        let what: Vec<&str> = self
            .waiting
            .iter()
            .map(|kept| match kept {
                Waiting::Command(text) => text.as_str(),
                Waiting::View(view) => view.title(),
            })
            .collect();
        (!what.is_empty()).then(|| format!("waiting for the engine, then: {}", what.join(", ")))
    }

    /// Do what waited, one after another, as far as it can be done now. Returns whether anything
    /// was done.
    pub(crate) fn run_waiting(&mut self) -> bool {
        let mut done = false;
        while self.pending.is_none() && !self.chat_in_front() {
            let ready = match self.waiting.front() {
                None => false,
                Some(Waiting::Command(text)) => !self.has_to_wait(text),
                Some(Waiting::View(_)) => !self.analysis_is_coming(),
            };
            let Some(next) = ready.then(|| self.waiting.pop_front()).flatten() else { break };
            done = true;
            let analyzed = self.engine.is_some() || self.backend.is_some();
            match next {
                Waiting::Command(text) => {
                    let line = self.repl.entries.iter().position(|e| e.input == text && e.status == KEPT);
                    // `bom` asks the SBOM, and `:analyze` makes an analysis.
                    let command = text.to_ascii_lowercase();
                    let needs_analysis = command != ":analyze" && !command.trim_start_matches(':').starts_with("bom");
                    if !analyzed && needs_analysis {
                        // The status keeps saying why there is no analysis.
                        if let Some(entry) = line.and_then(|i| self.repl.entries.get_mut(i)) {
                            entry.status = "not run: there is no analysis of the code".into();
                            entry.ok = false;
                        }
                        continue;
                    }
                    if let Some(i) = line {
                        self.repl.entries.remove(i);
                    }
                    self.execute(&text);
                }
                Waiting::View(view) if analyzed => self.show_view(view),
                Waiting::View(_) => {}
            }
        }
        done
    }
}
