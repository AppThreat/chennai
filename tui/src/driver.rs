//! Drives an open session without drawing it: the end of the start, the starter questions, the
//! agent, the report, the requests to the engine and the scan.
//!
//! An interface calls [`Driver::tick`] once after the start, then each time the
//! [waker](crate::wake) calls, after every command or question that it submits to
//! [`Driver::app`], and at [`Driver::next_deadline`]. `tick` says whether to draw again. Nothing
//! else needs to be asked for, only the spinner of a running agent needs a timer of its own.

use crate::agent::provider::AgentEvent;
use crate::agent::{self, AgentCtx};
use crate::app::{App, BgTaskInfo, InitPhase};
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

pub struct Driver {
    /// The state that is shown, and where commands and questions are submitted.
    pub app: App,
    config: Config,
    source_root: Option<String>,
    reports_dir: PathBuf,
    custom_system_prompt: Option<String>,
    /// The context of the first run of the agent, made at the start. Later runs make their own.
    agent_ctx: Option<AgentCtx>,
    /// The background tasks as the last tick saw them.
    tasks: Vec<BgTaskInfo>,
    /// Held until the session ends.
    _recording: Option<Recording>,
}

impl Driver {
    /// Drive an `App` that was not made by [`crate::startup::start`], such as one of a test.
    pub fn new(app: App, config: Config, source_root: Option<String>, reports_dir: PathBuf) -> Self {
        let tasks = tasks_of(&app);
        Driver {
            app,
            config,
            source_root,
            reports_dir,
            custom_system_prompt: None,
            agent_ctx: None,
            tasks,
            _recording: None,
        }
    }

    pub(crate) fn started(
        mut app: App,
        agent_ctx: Option<AgentCtx>,
        config: Config,
        source_root: Option<String>,
        reports_dir: PathBuf,
        custom_system_prompt: Option<String>,
        recording: Recording,
    ) -> Self {
        // Cancelling has to reach the first run too, which has its context already.
        if let Some(ref ctx) = agent_ctx {
            app.agent_cancel = Some(ctx.cancel.clone());
        }
        Driver {
            agent_ctx,
            custom_system_prompt,
            _recording: Some(recording),
            ..Driver::new(app, config, source_root, reports_dir)
        }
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
    /// It returns at once, except when the start ends: the engine is then started and asked to
    /// open the atom.
    pub fn tick(&mut self) -> bool {
        let mut changed = false;

        let tasks = tasks_of(&self.app);
        if !same_tasks(&self.tasks, &tasks) {
            self.tasks = tasks;
            changed = true;
        }

        // Poll background startup tasks and run deferred init when all done.
        if self.app.init_phase == InitPhase::Starting {
            startup::finish_start(&mut self.app, &self.source_root, &self.reports_dir);
            if self.app.init_phase == InitPhase::Ready {
                crate::debug_eprintln!(self.config.debug, "Startup complete: {}", self.app.status);
                changed = true;
            }
        }

        self.refine_starter_questions();
        changed |= self.take_starter_questions();

        if self.app.agent_active && self.app.agent_rx.is_some() {
            changed |= self.app.drain_agent_events();
            // Auto-save report when agent transitions from running to done.
            if !self.app.agent_active && !self.app.agent_report_saved {
                self.app.save_report(&self.reports_dir);
            }
        }

        self.start_agent();

        changed |= self.app.poll_result();
        if self.app.init_phase == InitPhase::Ready {
            changed |= self.app.poll_findings(self.source_root.as_deref(), &self.reports_dir);
        }

        // A run that waited for the engine would otherwise wait for a wake that does not come,
        // when the last one was for the result that was just taken.
        self.start_agent();

        changed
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

    /// Start the run that a submitted question asked for. It waits for the engine, which the scan
    /// may have, without keeping the interface from drawing.
    fn start_agent(&mut self) {
        // `execute` set `agent_active`, and there are no events to receive yet.
        if !self.app.agent_active || self.app.agent_rx.is_some() || self.app.engine_is_busy() {
            return;
        }
        // Recreate agent context if it was consumed by a previous run.
        if self.agent_ctx.is_none() && self.config.enabled
            && let Ok(provider) = agent::create_provider(&self.config)
        {
            self.agent_ctx = Some(self.next_context(provider));
        }
        let Some(mut ctx) = self.agent_ctx.take() else { return };
        let app = &mut self.app;
        // For /orchestrate and /audit, use the stashed objective as the
        // question; otherwise use the raw query text.
        let question = app.orchestrate_objective.take()
            .unwrap_or_else(|| app.agent_query_text.clone());
        // Clear the one-shot flag now that it's been consumed.
        app.orchestrate_once = false;
        // The system prompt of a conversation is fixed, so a slash command's task goes
        // with the question.
        let question = match app.agent_slash_prompt.take() {
            Some(body) => format!("# Task\n{body}\n\n{question}"),
            None => question,
        };
        ctx.allowed_tools = app.agent_slash_tools.take();
        if let Some(effort) = app.agent_slash_effort.take() {
            ctx.effort = effort;
        }
        let history = app.agent_history.clone();
        let (tx, rx) = mpsc::channel::<AgentEvent>();
        app.agent_rx = Some(rx);
        let waker = app.waker.clone();
        let (events, from_run) = mpsc::channel::<AgentEvent>();
        thread::spawn(move || agent::run_agent(&ctx, &question, history, events));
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

    /// The context of a run after the first one, from what the session holds by now.
    fn next_context(&mut self, provider: Arc<dyn agent::provider::LlmProvider + Send + Sync>) -> AgentCtx {
        let app = &mut self.app;
        let source_root = self.source_root.as_deref();
        let bom_summary = app.bom_store.as_ref().map(|s| s.summary());
        let bom_components_summary = app.bom_store.as_ref()
            .filter(|s| s.loaded)
            .and_then(startup::top_components);
        // Atom is primary when an engine is open: use the atom system prompt even
        // if a blint backend is also attached (the backend just adds blint_* tools).
        // Fall back to the backend prompt only in pure non-atom mode.
        let memory_index = startup::memory_index(source_root);
        let memory_section = startup::section_of(memory_index.as_deref());
        let atom_tags = app.engine.as_ref().and_then(|e| {
            let mut guard = e.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            startup::fetch_atom_tags(&mut guard)
        });
        let system_prompt = if let Some(sp) = &self.custom_system_prompt {
            format!("{sp}{memory_section}")
        } else {
            let console_history = app.build_console_history();
            match (&app.engine, &app.backend) {
                (None, Some(b)) => format!("{}{memory_section}", b.system_prompt(
                    &b.summary(), bom_summary.as_deref(),
                    bom_components_summary.as_deref(), Some(&console_history),
                )),
                _ => AgentCtx::build_system_prompt(
                    &app.summary.language, &app.summary.version, &app.summary.rows,
                    bom_summary.as_deref(), bom_components_summary.as_deref(),
                    Some(&console_history), memory_index.as_deref(), atom_tags.as_deref(),
                ),
            }
        };
        let cancel = Arc::new(AtomicBool::new(false));
        app.agent_cancel = Some(cancel.clone());
        AgentCtx {
            engine: app.engine.clone(),
            backend: app.backend.as_ref().map(|b| b.clone_box()),
            source_root: source_root.map(String::from),
            reports_dir: Some(self.reports_dir.clone()),
            system_prompt,
            orchestrate: self.config.orchestrate || app.orchestrate_once,
            cancel,
            debug_logger: debug_logger(&self.config, source_root),
            ..AgentCtx::new(provider, &self.config)
        }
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

#[cfg(test)]
mod tests;
