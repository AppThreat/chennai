//! Drives an open session without drawing it: the end of the start, the starter questions, the
//! agent, the report, the requests to the engine and the scan.
//!
//! An interface calls [`Driver::tick`] once after the start, then each time the
//! [waker](crate::wake) calls, after every command or question that it submits to
//! [`Driver::app`], and at [`Driver::next_deadline`]. `tick` says whether to draw again. Nothing
//! else needs to be asked for, only the spinner of a running agent needs a timer of its own.

use crate::agent::state::RunState;
use crate::agent::provider::{AgentEvent, LlmProvider};
use crate::agent::{self, AgentCtx, DebugLogger};
use crate::app::{AgentEntry, App, BgStatus, BgTaskInfo, InitPhase, Places};
use crate::config::Config;
use crate::model::StarterQuestion;
use crate::session::Recording;
use crate::startup::{self, debug_logger};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

/// How long the model has to suggest better starter questions.
const STARTER_TIME: Duration = Duration::from_secs(12);

/// What the status line says while a thread works or a question waits.
const OPENING: &str = "opening the analysis...";
const WAITING: &str = "the question waits for the analysis";
const PREPARING: &str = "preparing the question";
const NO_TURN: &str = "the question waits for a turn";

type Provider = Arc<dyn LlmProvider + Send + Sync>;

pub struct Driver {
    /// The state that is shown, and where commands and questions are submitted.
    pub app: App,
    config: Config,
    source_root: Option<String>,
    reports_dir: PathBuf,
    custom_system_prompt: Option<String>,
    /// The model to ask. It is made at the start, or else for the first question.
    provider: Option<Provider>,
    debug_logger: Option<DebugLogger>,
    /// What a thread opens at the end of a start in the background.
    finishing: Option<mpsc::Receiver<startup::Opened>>,
    reading: Option<mpsc::Receiver<startup::Read>>,
    /// How many conversations are answered at once, over all sessions that share it.
    places: Places,
    /// The background tasks as the last tick saw them.
    tasks: Vec<BgTaskInfo>,
    /// The kept runs while a thread reads them, and whether they were read for this session.
    trend: Option<mpsc::Receiver<crate::trend::Trend>>,
    trend_asked: bool,
    /// Held until the session ends.
    _recording: Option<Recording>,
}

impl Driver {
    /// Drive an `App` that was not made by [`crate::startup::start`], such as one of a test.
    ///
    /// A driver is made for an interface, so from here on programs that chennai starts print
    /// nothing on the terminal.
    pub fn new(app: App, config: Config, source_root: Option<String>, reports_dir: PathBuf) -> Self {
        let tasks = tasks_of(&app);
        let debug_logger = debug_logger(&config, source_root.as_deref());
        crate::shared::keep_screen_clean();
        let mut app = app;
        app.chat.kept.kept = config.conversations;
        app.explanations.model = config.model.clone();
        Driver {
            app,
            config,
            source_root,
            reports_dir,
            custom_system_prompt: None,
            provider: None,
            debug_logger,
            finishing: None,
            reading: None,
            places: Places::default(),
            tasks,
            trend: None,
            trend_asked: false,
            _recording: None,
        }
    }

    pub(crate) fn started(
        mut app: App,
        provider: Option<Provider>,
        config: Config,
        source_root: Option<String>,
        reports_dir: PathBuf,
        custom_system_prompt: Option<String>,
        recording: Recording,
    ) -> Self {
        app.model_in_use = Some(crate::config::model::InUse::of(&config));
        Driver {
            provider,
            custom_system_prompt,
            _recording: Some(recording),
            ..Driver::new(app, config, source_root, reports_dir)
        }
    }

    /// Share the places for runs of the agent with other sessions.
    pub fn set_places(&mut self, places: Places) {
        self.places = places;
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The folder with the source code, as the session was given or found it.
    pub fn source_root(&self) -> Option<&str> {
        self.source_root.as_deref()
    }

    pub fn reports_dir(&self) -> &Path {
        &self.reports_dir
    }

    /// Do what is due. Returns whether something that is shown changed because of it.
    ///
    /// It returns at once. What takes time, such as starting the engine at the end of a start or
    /// asking it for the context of a question, is done by threads that call the waker.
    pub fn tick(&mut self) -> bool {
        let context = self.app.context.clone();
        context.run(|| self.tick_here())
    }

    fn tick_here(&mut self) -> bool {
        let mut changed = false;

        let tasks = tasks_of(&self.app);
        if !same_tasks(&self.tasks, &tasks) {
            self.tasks = tasks;
            changed = true;
        }

        changed |= self.read_report();
        if self.app.init_phase == InitPhase::Ready && !self.trend_asked {
            self.load_trend();
        }
        changed |= self.take_trend();
        if self.app.init_phase == InitPhase::Starting && self.reading.is_none() {
            changed |= self.finish_start();
        }

        self.refine_starter_questions();
        changed |= self.take_starter_questions();

        changed |= self.tick_chats(true);

        changed |= self.app.poll_result();
        changed |= self.app.poll_fix();
        changed |= self.app.poll_compare();
        changed |= self.app.poll_fuzz();
        changed |= self.app.poll_review();
        changed |= self.explain();
        changed |= self.app.run_waiting();
        if self.app.init_phase == InitPhase::Ready {
            changed |= self.app.poll_analysis(self.source_root.as_deref(), &self.reports_dir);
            changed |= self.app.poll_saves();
            changed |= self.app.poll_depscan(self.source_root.as_deref(), &self.reports_dir);
            changed |= self.app.poll_findings(self.source_root.as_deref(), &self.reports_dir);
        }
        changed |= self.app.follow_flow_decisions();

        // A run that waited for the engine would otherwise wait for a wake that does not come,
        // when the last one was for the result that was just taken.
        changed |= self.tick_chats(false);

        changed
    }

    /// Have the counts of the kept runs read again by a thread, such as when a run has ended.
    pub fn load_trend(&mut self) {
        self.trend_asked = true;
        let runs = self.reports_dir.join(crate::hub::workflow::RUNS);
        // Most projects have none, and then no thread is wanted.
        if !runs.symlink_metadata().is_ok_and(|m| m.is_dir()) {
            return;
        }
        let waker = self.app.waker.clone();
        let (tx, rx) = mpsc::channel();
        self.app.context.spawn(move || {
            let _wake = waker.on_drop();
            let tx = tx;
            tx.send(crate::trend::read(&runs)).ok();
        });
        self.trend = Some(rx);
    }

    fn take_trend(&mut self) -> bool {
        let Some(Ok(trend)) = self.trend.as_ref().map(mpsc::Receiver::try_recv) else { return false };
        self.trend = None;
        let changed = *self.app.trend != trend;
        self.app.trend = Arc::new(trend);
        changed
    }

    /// Look after the run of each conversation: the current one, then the parked ones. With
    /// `events` what arrived is taken first.
    fn tick_chats(&mut self, events: bool) -> bool {
        let mut changed = self.tick_chat(events);
        for id in self.app.parked_chats() {
            let Some(away) = self.app.step_into(id) else { continue };
            changed |= self.tick_chat(events);
            self.app.step_back(away);
        }
        changed
    }

    fn tick_chat(&mut self, events: bool) -> bool {
        let mut changed = false;
        if events && self.app.chat.active && self.app.chat.rx.is_some() {
            changed |= self.app.drain_agent_events();
            // Auto-save report when agent transitions from running to done.
            if !self.app.chat.active && !self.app.chat.report_saved {
                self.app.save_answer(&self.reports_dir);
            }
        }
        changed |= self.start_agent();
        if !self.app.chat.active {
            self.app.chat.ticket = None;
        }
        changed
    }

    /// Take what a model has written about a flow or a method, and send the request that was asked for.
    fn explain(&mut self) -> bool {
        let changed = self.app.explanations.poll();
        if !self.app.explanations.waits() {
            return changed;
        }
        if self.provider.is_none() && self.config.enabled {
            self.provider = agent::create_provider(&self.config).ok();
        }
        let provider = self.provider.clone().ok_or_else(|| "No model is configured.".to_string());
        let app = &mut self.app;
        app.explanations.start(provider, self.source_root.as_deref(), &app.context, app.waker.clone());
        true
    }

    /// When `tick` is to be called although nothing woke the interface.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.app.starter_rx.as_ref().and(self.app.starter_deadline)
    }

    /// Refine starter questions via a one-shot, time-boxed LLM call. Templates are already shown;
    /// this swaps in context-aware ones if the model answers in time.
    fn refine_starter_questions(&mut self) {
        let app = &mut self.app;
        if !app.starter_refine_pending || !self.config.enabled {
            return;
        }
        app.starter_refine_pending = false;
        app.starter_refined = true;
        let Ok(provider) = agent::create_provider(&self.config) else { return };
        let context = app.starter_question_context();
        let cancel = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel::<Vec<StarterQuestion>>();
        app.starter_rx = Some(rx);
        app.starter_cancel = Some(cancel.clone());
        app.starter_deadline = Some(Instant::now() + STARTER_TIME);
        let waker = app.waker.clone();
        thread::spawn(move || {
            let _wake = waker.on_drop();
            let tx = tx;
            let pairs = agent::refine_starter_questions(provider.as_ref(), &context, &cancel);
            let questions = pairs.into_iter()
                .map(|(label, command)| StarterQuestion { label, command })
                .collect();
            tx.send(questions).ok();
        });
    }

    /// Show the refined starter questions when they are there, or give up on them at the
    /// deadline. Returns whether the questions changed.
    fn take_starter_questions(&mut self) -> bool {
        let app = &mut self.app;
        let Some(rx) = app.starter_rx.as_ref() else { return false };
        let mut changed = false;
        match rx.try_recv() {
            Ok(questions) => {
                let before = labels(&app.starter_questions);
                app.apply_refined_starter_questions(questions);
                changed = before != labels(&app.starter_questions);
            }
            Err(mpsc::TryRecvError::Disconnected) => {}
            Err(mpsc::TryRecvError::Empty) => {
                if app.starter_deadline.is_none_or(|d| Instant::now() < d) {
                    return false;
                }
                if let Some(c) = app.starter_cancel.as_ref() {
                    c.store(true, Ordering::SeqCst);
                }
            }
        }
        app.starter_rx = None;
        app.starter_cancel = None;
        app.starter_deadline = None;
        changed
    }

    /// Have a report that is there read by a thread, and take what it read. Returns whether
    /// something that is shown changed.
    fn read_report(&mut self) -> bool {
        if let Some(job) = self.app.to_read.take() {
            let waker = self.app.waker.clone();
            let (tx, rx) = mpsc::channel();
            self.app.context.spawn(move || {
                let _wake = waker.on_drop();
                let tx = tx;
                tx.send(job()).ok();
            });
            self.reading = Some(rx);
            return false;
        }
        let read = match self.reading.as_ref().map(mpsc::Receiver::try_recv) {
            Some(Ok(read)) => read,
            Some(Err(mpsc::TryRecvError::Disconnected)) => {
                startup::Read::Damaged("report", "reading it stopped unexpectedly".into())
            }
            _ => return false,
        };
        self.reading = None;
        startup::take_report(&mut self.app, read);
        true
    }

    /// Have what the background tasks made opened by a thread, and then put into the session.
    fn finish_start(&mut self) -> bool {
        let Some(finishing) = &self.finishing else {
            self.finishing =
                startup::open_in_background(&self.app, self.source_root.as_deref(), &self.reports_dir);
            if self.finishing.is_none() {
                return false;
            }
            self.app.status = match self.app.waiting_note() {
                Some(note) => note,
                None => OPENING.into(),
            };
            return true;
        };
        match finishing.try_recv() {
            Ok(opened) => startup::finish_start(&mut self.app, opened),
            Err(mpsc::TryRecvError::Empty) => return false,
            Err(mpsc::TryRecvError::Disconnected) => {
                self.app.status = "the analysis could not be opened".into();
                self.app.init_phase = InitPhase::Ready;
            }
        }
        self.finishing = None;
        crate::debug_eprintln!(self.config.debug, "Startup complete: {}", self.app.status);
        true
    }

    /// Carry the question that was submitted towards its run: wait for the atom of a start that is
    /// not over and for the engine, have a thread make the context, and start the run. Returns
    /// whether something that is shown changed.
    fn start_agent(&mut self) -> bool {
        // `execute` set `chat.active`, and there are no events to receive yet.
        if !self.app.chat.active || self.app.chat.rx.is_some() {
            return false;
        }
        if self.app.chat.cancel.load(Ordering::SeqCst) {
            // The thread that may still make a context has no one to give it to.
            self.app.chat.preparing = None;
            self.app.chat.orchestrate_once = false;
            self.app.chat.orchestrate_objective = None;
            self.app.chat.slash_prompt = None;
            self.app.chat.slash_tools = None;
            self.app.chat.slash_effort = None;
            self.app.chat.active = false;
            self.app.chat.transcript.push(AgentEntry::StopReason("cancelled".into()));
            self.app.mark_question("cancelled", false);
            return true;
        }
        if let Some(preparing) = &self.app.chat.preparing {
            let (ctx, notices) = match preparing.try_recv() {
                Ok(made) => made,
                Err(mpsc::TryRecvError::Empty) => return false,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.app.chat.preparing = None;
                    self.app.chat.active = false;
                    self.app.status = "the question could not be prepared".into();
                    return true;
                }
            };
            self.app.chat.preparing = None;
            if !notices.is_empty() {
                // The model does not get these, since they can hold words that somebody else chose.
                let text = format!("Note of chennai, which the agent does not see: {}\n\n", notices.join(". "));
                self.app.chat.transcript.push(AgentEntry::Text(text));
            }
            self.run(ctx);
            return true;
        }
        // Without its atom the agent has nothing to ask about. Another language has its files.
        let opening = self.app.deferred_atom_path.is_some()
            || !self.app.bg_progress.lock().is_ok_and(|tasks| tasks.iter().any(|t| t.status == BgStatus::Running));
        if self.app.init_phase == InitPhase::Starting && opening {
            let said = self.app.status != WAITING;
            self.app.status = WAITING.into();
            return said;
        }
        if self.app.engine_is_busy() {
            return false;
        }
        if self.provider.is_none() && self.config.enabled {
            self.provider = agent::create_provider(&self.config).ok();
        }
        let Some(provider) = self.provider.clone() else { return false };
        let chat = &mut self.app.chat;
        let ticket = chat.ticket.get_or_insert_with(|| self.places.enter(chat.asked, self.app.waker.clone()));
        if !ticket.go() {
            let said = self.app.status != NO_TURN;
            if !self.app.away {
                self.app.status = NO_TURN.into();
            }
            return said && !self.app.away;
        }
        self.prepare(provider);
        if !self.app.away {
            self.app.status = PREPARING.into();
        }
        true
    }

    /// Make the context of a run from what the session holds now. The engine is asked and files
    /// are read by a thread.
    fn prepare(&mut self, provider: Provider) {
        let app = &mut self.app;
        let source_root = self.source_root.clone();
        let bom_summary = app.bom_store.as_ref().map(|s| s.summary());
        let components = app.bom_store.as_ref()
            .filter(|s| s.loaded)
            .and_then(startup::top_components);
        let console_history = app.build_console_history();
        let custom = self.custom_system_prompt.clone();
        let summary = app.summary.clone();
        let language = app.project_language.clone().filter(|_| app.non_atom);
        let engine = app.engine.clone();
        let backend = app.backend.as_ref().map(|b| b.clone_box());
        // A new flag, unless this run was asked for by a session that never enabled the agent.
        let cancel = app.chat.cancel.clone();
        let resume = (!app.chat.history.is_empty() || app.chats().nth(1).is_some()).then_some(());
        let ctx = AgentCtx {
            source_root: source_root.clone(),
            reports_dir: Some(self.reports_dir.clone()),
            orchestrate: self.config.orchestrate || app.chat.orchestrate_once,
            cancel: cancel.clone(),
            debug_logger: self.debug_logger.clone(),
            ..AgentCtx::new(provider, &self.config)
        };
        // One conversation is one run.
        if app.chat.history.is_empty() {
            app.chat.run_state = RunState::default();
        }
        ctx.run.lock().unwrap().state = app.chat.run_state.clone();
        // A conversation that goes on, or has others beside it, takes up its own working note
        // and not the one that another wrote last.
        let note = resume.zip(source_root.as_deref()).map(|(_, root)| {
            app.chat.run_state.file(Path::new(root), "process_note.json")
        });
        let ctx = AgentCtx { note, ..ctx };
        let first = app.chat.history.is_empty();
        let waker = app.waker.clone();
        let (tx, rx) = mpsc::channel();
        app.chat.preparing = Some(rx);
        app.context.spawn(move || {
            let _wake = waker.on_drop();
            let tx = tx;
            let memory_index = startup::memory_index(source_root.as_deref());
            let memory_section = startup::section_of(memory_index.as_deref());
            // Atom is primary when an engine is open, even if a blint backend is attached too
            // (the backend just adds blint_* tools).
            let atom_tags = engine.as_ref().and_then(|e| {
                let mut guard = e.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                if cancel.load(Ordering::SeqCst) {
                    return None;
                }
                startup::fetch_atom_tags(&mut guard)
            });
            let system_prompt = if let Some(custom) = custom {
                format!("{custom}{memory_section}")
            } else {
                match (&engine, &backend, &language) {
                    (None, Some(b), _) => format!("{}{memory_section}", b.system_prompt(
                        &b.summary(), bom_summary.as_deref(),
                        components.as_deref(), Some(&console_history),
                    )),
                    (None, None, Some(language)) => format!("{}{memory_section}", startup::agent_only_prompt(
                        language, bom_summary.as_deref().unwrap_or_default(), components.as_deref(),
                    )),
                    _ => AgentCtx::build_system_prompt(
                        &summary.language, &summary.version, &summary.rows,
                        bom_summary.as_deref(), components.as_deref(),
                        Some(&console_history), memory_index.as_deref(), atom_tags.as_deref(),
                    ),
                }
            };
            let notices = if first { crate::memory::store::notices(source_root.as_deref()) } else { Vec::new() };
            tx.send((AgentCtx { engine, backend, system_prompt, ..ctx }, notices)).ok();
        });
    }

    /// Start the run of the agent with `ctx`.
    fn run(&mut self, mut ctx: AgentCtx) {
        let app = &mut self.app;
        // For /orchestrate and /audit, use the stashed objective as the
        // question; otherwise use the raw query text.
        let question = app.chat.orchestrate_objective.take()
            .unwrap_or_else(|| app.chat.query_text.clone());
        // Clear the one-shot flag now that it's been consumed.
        app.chat.orchestrate_once = false;
        // The system prompt of a conversation is fixed, so a slash command's task goes
        // with the question.
        let question = match app.chat.slash_prompt.take() {
            Some(body) => format!("# Task\n{body}\n\n{question}"),
            None => question,
        };
        ctx.allowed_tools = app.chat.slash_tools.take();
        if let Some(effort) = app.chat.slash_effort.take() {
            ctx.effort = effort;
        }
        if !app.away && [PREPARING, WAITING, NO_TURN].contains(&app.status.as_str()) {
            app.status = "agent thinking...".into();
        }
        let history = app.chat.history.clone();
        let (tx, rx) = mpsc::channel::<AgentEvent>();
        app.chat.rx = Some(rx);
        let waker = app.waker.clone();
        let (events, from_run) = mpsc::channel::<AgentEvent>();
        app.context.spawn(move || agent::run_agent(&ctx, &question, history, events));
        // The run sends its events through here, so that each one wakes the interface.
        thread::spawn(move || {
            let _wake = waker.on_drop();
            let tx = tx;
            for event in from_run {
                if tx.send(event).is_ok() {
                    waker.wake();
                }
            }
        });
    }
}

fn tasks_of(app: &App) -> Vec<BgTaskInfo> {
    app.bg_progress.lock().map(|tasks| tasks.clone()).unwrap_or_default()
}

fn same_tasks(a: &[BgTaskInfo], b: &[BgTaskInfo]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(a, b)| a.name == b.name && a.status == b.status)
}

fn labels(questions: &[StarterQuestion]) -> Vec<(String, String)> {
    questions.iter().map(|q| (q.label.clone(), q.command.clone())).collect()
}

#[cfg(all(test, unix))]
pub(crate) mod question_tests;
#[cfg(test)]
mod chat_tests;
#[cfg(test)]
mod explain_tests;
#[cfg(test)]
mod tests;
