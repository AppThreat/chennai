//! Views and questions to the engine, and what comes back.

use super::*;

impl App {
    /// Open a view for whichever analysis is there.
    pub fn show_view(&mut self, view: View) {
        self.open_view(view, None);
    }

    /// Open the view after the one that is shown, or the one before it. The findings come first.
    pub fn cycle_view(&mut self, forward: bool) {
        let count = View::ALL.len();
        let shown = self.view.and_then(|v| View::ALL.iter().position(|x| *x == v));
        let next = match (shown, forward) {
            (None, true) => Some(0),
            (None, false) => Some(count - 1),
            (Some(at), true) => (at + 1 < count).then_some(at + 1),
            (Some(at), false) => at.checked_sub(1),
        };
        match next {
            Some(at) => self.show_view(View::ALL[at]),
            None => self.show_findings(),
        }
    }

    pub(crate) fn open_view(&mut self, view: View, entry: Option<usize>) {
        if self.chat_in_front() {
            self.finish(entry, false, "the agent is still running; press Esc to stop it");
            return;
        }
        self.view = Some(view);
        if self.analysis_is_coming() {
            match entry.filter(|&i| i < self.repl.entries.len()) {
                Some(i) => {
                    let typed = self.repl.entries.remove(i).input;
                    self.wait_for_analysis(Waiting::Command(typed));
                }
                None => self.wait_for_analysis(Waiting::View(view)),
            }
            return;
        }
        self.failure = None;
        self.asked = view.title().into();
        if self.engine.is_none() {
            let outcome = match self.backend.as_deref().map(|b| views::of_backend(b, view, self.source_root.as_deref())) {
                Some(shown) => shown.into(),
                None => Outcome::Error("no analysis is open yet".into()),
            };
            self.pending = Some(Pending { entry_idx: entry, focus: true });
            self.settle(outcome);
            return;
        }
        let title = view.title();
        if let Some((cmd, args)) = view.atom_query() {
            self.request(title, entry, true, move |engine, cancel| match ask::<ResultTable>(engine, cancel, cmd, args) {
                Ok(table) if view == View::Endpoints => views::atom_endpoints(&table).into(),
                Ok(table) if table.rows.is_empty() => {
                    Outcome::Nothing(title.into(), "The atom has nothing of this kind.".into())
                }
                Ok(mut table) => {
                    table.title = title.into();
                    Outcome::Table(table, None)
                }
                Err(why) => Outcome::Error(why),
            });
            return;
        }
        match view {
            View::Flows | View::Crypto => {
                let args = parse_flow_command(view.command()).unwrap_or_default();
                self.request(title, entry, true, move |engine, cancel| {
                    match ask::<FlowSet>(engine, cancel, "flows", args) {
                        Ok(flows) if flows.flows.is_empty() => Outcome::Nothing(
                            title.into(),
                            "The atom has no such flows between the places that it has tags for. An SBOM that is \
                             there when the atom is made adds tags for packages."
                                .into(),
                        ),
                        Ok(flows) => Outcome::Flows(flows),
                        Err(why) => Outcome::Error(why),
                    }
                });
            }
            View::Packages => {
                let source_root = self.source_root.clone();
                let reports_dir = self.deferred_reports_dir.clone();
                self.request(title, entry, true, move |engine, _| {
                    let env = crate::agent::ToolEnv {
                        engine,
                        backend: None,
                        source_root: source_root.as_deref(),
                        reports_dir: reports_dir.as_deref().map(std::path::Path::new),
                        debug_logger: None,
                        findings: None,
                        process_note: None,
                        run: None,
                        fuzz: false,
                    };
                    env.package_uses().map_or_else(Outcome::Error, |uses| views::package_uses(&uses).into())
                });
            }
            // The summary of an atom has its own panel, which is as large as it can be when it
            // has the focus.
            _ => {
                self.finish(entry, true, "the summary is above; Enter opens a row");
                self.focus = Panel::Summary;
            }
        }
    }

    /// Record how a command ended, in the status line and in its REPL entry.
    pub(crate) fn finish(&mut self, entry: Option<usize>, ok: bool, status: &str) {
        if let Some(e) = entry.and_then(|i| self.repl.entries.get_mut(i)) {
            e.status = status.into();
            e.ok = ok;
        }
        self.status = status.into();
    }

    /// Run `job` with the engine on another thread, so that the interface can be used while the
    /// engine works or the scan has it. A request before it that is not answered is given up.
    /// Without an engine nothing takes long, and the job runs at once.
    pub(crate) fn request(
        &mut self,
        what: &str,
        entry: Option<usize>,
        focus: bool,
        job: impl FnOnce(Option<&Arc<Mutex<Engine>>>, &AtomicBool) -> Outcome + Send + 'static,
    ) {
        self.cancel_flow();
        self.failure = None;
        self.pending = Some(Pending { entry_idx: entry, focus });
        let Some(engine) = self.engine.clone() else {
            let outcome = job(None, &AtomicBool::new(false));
            self.settle(outcome);
            return;
        };
        self.status = match self.scan_is_running() {
            true => format!("waiting for the rules, which use the engine: {what}"),
            false => format!("running {what}…"),
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        self.flow_cancel = Some(cancel.clone());
        self.result_rx = Some(rx);
        let waker = self.waker.clone();
        self.context.spawn(move || {
            // Also after a request that was given up: it may have held the engine.
            let _wake = waker.on_drop();
            let tx = tx;
            let outcome = job(Some(&engine), &cancel);
            if !cancel.load(AtomicOrdering::Relaxed) {
                let _ = tx.send(outcome);
            }
        });
    }

    /// Take the result of the background thread when it is there. Returns whether it was.
    pub fn poll_result(&mut self) -> bool {
        let outcome = match self.result_rx.as_ref().map(mpsc::Receiver::try_recv) {
            Some(Ok(outcome)) => outcome,
            Some(Err(mpsc::TryRecvError::Disconnected)) => Outcome::Error("the request was not answered".into()),
            _ => return false,
        };
        self.result_rx = None;
        self.flow_cancel = None;
        self.settle(outcome);
        true
    }

    /// Show an outcome and record it for the request that was pending.
    pub(crate) fn settle(&mut self, outcome: Outcome) {
        // The view that the result takes the place of is kept as it was left.
        self.record_place();
        let pending = self.pending.take().unwrap_or(Pending { entry_idx: None, focus: false });
        let (ok, status) = self.apply_outcome(outcome);
        // All of a message is shown in the Output panel, and its first line elsewhere.
        match ok {
            true => self.finish(pending.entry_idx, ok, &status),
            false => {
                self.finish(pending.entry_idx, ok, status.lines().next().unwrap_or_default());
                self.fail(status.clone());
            }
        }
        if ok && pending.focus {
            self.focus = Panel::Output;
        }
        // The answer of a tool belongs into its entry, and its first line is enough below.
        if let Some(first) = status.lines().next() {
            self.status = first.into();
        }
        self.record_place();
    }

    /// Show the outcome of a request in the Output panel. Returns whether it worked, and a
    /// description of what is shown.
    pub(crate) fn apply_outcome(&mut self, outcome: Outcome) -> (bool, String) {
        match outcome {
            Outcome::Flows(mut flows) => {
                views::clean_flows(&mut flows);
                self.failure = None;
                let status = flow_status(&flows);
                self.flows = Some(flows);
                self.output = None;
                self.detail = None;
                self.new_flows();
                (true, status)
            }
            Outcome::Table(mut table, kind) => {
                views::clean_table(&mut table);
                let status = format!("{}: showing {} of {} row(s)", table.title, table.rows.len(), table.total);
                self.install_table(table, kind);
                (true, status)
            }
            Outcome::Detail(detail) => {
                self.show_detail(detail);
                (true, "detail loaded; Right goes into the detail pane".into())
            }
            Outcome::Text(_, content, true) => (false, content),
            Outcome::Text(name, content, false) => {
                self.view = None;
                self.install_table(views::text_table(&format!(":{name}"), &content), None);
                (true, content)
            }
            Outcome::Nothing(title, why) => {
                self.install_table(views::explanation(&title, &why), None);
                (true, format!("{title}: nothing to show"))
            }
            Outcome::Error(why) => (false, why),
        }
    }

    /// Put a table into the Output panel, unfiltered and unsorted.
    pub(crate) fn install_table(&mut self, table: ResultTable, kind: Option<String>) {
        self.choose(Screen::Table);
        self.output = Some(Arc::new(table));
        self.components = None;
        self.failure = None;
        self.flows = None;
        self.detail = None;
        self.detail_focused = false;
        self.detail_query_kind = kind;
        self.output_state = ListState::default();
        self.table_filter.clear();
        self.table_filter_edit = false;
        self.table_sort = None;
        self.recompute_table_view();
    }

    /// Give up the request that the background thread works on.
    pub fn cancel_flow(&mut self) {
        if let Some(ref cancel) = self.flow_cancel {
            cancel.store(true, AtomicOrdering::SeqCst);
        }
        self.result_rx = None;
        self.flow_cancel = None;
        if let Some(p) = self.pending.take()
            && let Some(e) = p.entry_idx.and_then(|i| self.repl.entries.get_mut(i)) {
                e.status = "cancelled".into();
        }
    }
}

/// Build the one-line status string for a completed flow query. When the result was `capped`
/// (path enumeration stopped at the `take` budget) the total is shown as a lower bound with a
/// hint to raise `take`.
pub(crate) fn flow_status(fs: &crate::model::FlowSet) -> String {
    if fs.capped {
        format!("{}: {}+ flow(s) (capped — raise take=N for more)", fs.title, fs.total)
    } else {
        format!("{}: {} flow(s)", fs.title, fs.total)
    }
}

/// Ask the engine, unless the request was given up while another one had the engine.
pub(crate) fn ask<T: serde::de::DeserializeOwned>(
    engine: Option<&Arc<Mutex<Engine>>>,
    cancel: &AtomicBool,
    cmd: &str,
    args: Value,
) -> Result<T, String> {
    let engine = engine.ok_or(format!("{cmd} failed: engine not available"))?;
    let mut engine = engine.lock().map_err(|_| "the engine stopped")?;
    if cancel.load(AtomicOrdering::Relaxed) {
        return Err("cancelled".into());
    }
    engine.request(cmd, args).map_err(|e: EngineError| format!("{cmd} failed: {e}"))
}

impl From<Shown> for Outcome {
    fn from(shown: Shown) -> Self {
        match shown {
            Shown::Table(table) => Outcome::Table(table, None),
            Shown::Flows(flows) => Outcome::Flows(flows),
            Shown::Nothing(title, why) => Outcome::Nothing(title.into(), why),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[allow(unused_imports)]
    use crate::app::testing::*;

    #[test]
    fn flow_status_reports_capped() {
        let mut fs = crate::model::FlowSet { total: 100, ..Default::default() };
        fs.title = "Data flows".into();
        fs.capped = true;
        assert!(flow_status(&fs).contains("100+"));
        assert!(flow_status(&fs).contains("capped"));
        fs.capped = false;
        assert_eq!(flow_status(&fs), "Data flows: 100 flow(s)");
    }
}
