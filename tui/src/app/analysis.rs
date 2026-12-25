//! The check of the analysis that a session shows, beside the screen, and what takes its place when
//! the code has changed.

use super::App;
use crate::analysis::current::{self, Fresh, Spec, State, Subject};
use crate::agent::markdown::visible;
use crate::agent::seal;
use crate::findings::Progress;
use std::sync::mpsc;

#[derive(Default)]
pub struct Checking {
    /// Where the analysis of this session is. `None` where there is none to check.
    pub spec: Option<Spec>,
    /// What to say about the analysis that is shown, while it may not be about the code.
    pub note: Option<String>,
    /// The analysis was there at the start and is still to be compared with the code.
    pub due: bool,
    job: Option<mpsc::Receiver<Step>>,
    /// A new analysis that waits until nothing uses the old one.
    fresh: Option<Box<Fresh>>,
}

impl Checking {
    /// Whether a thread compares or analyzes, or what it made waits to be taken.
    pub(crate) fn is_running(&self) -> bool {
        self.due || self.job.is_some() || self.fresh.is_some()
    }
}

enum Step {
    Note(Option<String>),
    Fresh(Box<Fresh>),
}

/// The work of the thread. `forced` analyzes again whatever the comparison says.
fn check(spec: &Spec, forced: bool, say: &dyn Fn(Step)) {
    let found = |state: &State| match state {
        State::Current => None,
        State::Older(why) => Some(format!("This analysis is older than the code: {why}.")),
        State::Unknown(why) => Some(format!("This analysis could not be checked against the code: {why}.")),
    };
    // A file that the user named elsewhere is not compared, which would read the folder around it.
    if let Some(note) = spec.named_elsewhere() {
        return say(Step::Note(Some(note)));
    }
    let subject = spec.subject();
    let mut before = None;
    if !forced {
        let state = subject.state();
        if state == State::Current {
            return say(Step::Note(None));
        }
        let barrier = subject.barrier();
        if barrier.is_some() || matches!(state, State::Unknown(_)) {
            return say(Step::Note(current::sentence(&state, barrier.as_deref())));
        }
        before = found(&state);
    } else if let Some(barrier) = subject.barrier() {
        return say(Step::Note(Some(format!("Nothing was analyzed, because {barrier}."))));
    }
    let before = before.map(|b| format!("{b} ")).unwrap_or_default();
    say(Step::Note(Some(format!("{before}The code is being analyzed again; what is shown is from before."))));
    match renew(&subject, forced) {
        Ok(fresh) => say(Step::Fresh(Box::new(fresh))),
        Err(why) => say(Step::Note(Some(format!(
            "{before}Analyzing the code again failed: {}. What is shown is from before.",
            visible(&why).trim_end_matches('.')
        )))),
    }
}

fn renew(subject: &Subject, forced: bool) -> Result<Fresh, String> {
    let _one = seal::lock_analysis(subject.reports_dir());
    // Another chennai may have analyzed it while this one waited.
    if forced || subject.state() != State::Current {
        subject.analyze()?;
    }
    subject.open()
}

impl App {
    /// Compare the analysis with the code on a thread, and make it again when it is older.
    fn check_analysis(&mut self, spec: Spec, forced: bool) {
        let (tx, rx) = mpsc::channel();
        self.analysis.job = Some(rx);
        let waker = self.waker.clone();
        self.context.spawn(move || {
            let _wake = waker.on_drop();
            let tx = tx;
            check(&spec, forced, &|step| {
                let _ = tx.send(step);
                waker.wake();
            });
        });
    }

    /// `:analyze`: analyze the code again, whether or not the analysis is older.
    pub fn analyze_again(&mut self) -> Result<(), String> {
        if self.analysis.job.is_some() {
            return Err("the analysis is being checked or made already".into());
        }
        if self.init_phase == super::InitPhase::Starting {
            return Err("the project is still being analyzed".into());
        }
        let spec = self.analysis.spec.clone().ok_or("there is no analysis of code that this session can make")?;
        // This takes the place of the check of the start.
        self.analysis.due = false;
        self.check_analysis(spec, true);
        Ok(())
    }

    /// Start the check of the start, and take what the thread has found. Returns whether something
    /// changed on the screen.
    pub(crate) fn poll_analysis(&mut self, source_root: Option<&str>, reports_dir: &std::path::Path) -> bool {
        if self.analysis.due {
            self.analysis.due = false;
            if let Some(spec) = self.analysis.spec.clone() {
                self.check_analysis(spec, false);
            }
        }
        let mut changed = false;
        while let Some(job) = &self.analysis.job {
            match job.try_recv() {
                Ok(Step::Note(note)) => {
                    changed |= self.analysis.note != note;
                    if let Some(note) = &note {
                        self.status = note.clone();
                    }
                    self.analysis.note = note;
                }
                Ok(Step::Fresh(fresh)) => self.analysis.fresh = Some(fresh),
                Err(mpsc::TryRecvError::Disconnected) => self.analysis.job = None,
                Err(mpsc::TryRecvError::Empty) => break,
            }
        }
        let in_use = self.agent_active || self.scan_is_running() || self.whole.is_busy() || self.result_rx.is_some() || self.pending.is_some();
        if !in_use && let Some(fresh) = self.analysis.fresh.take() {
            match *fresh {
                Fresh::Report(report) => self.backend = Some(report),
                Fresh::Atom(engine, summary, atom) => {
                    self.engine = Some(engine);
                    self.summary = summary;
                    self.atom_path = atom.to_string_lossy().into_owned();
                }
            }
            self.analysis.note = None;
            self.status = "the code was analyzed again".into();
            // What a failed start said is not about this analysis.
            if let Ok(mut tasks) = self.bg_progress.lock() {
                tasks.retain(|t| !matches!(t.status, super::BgStatus::Failed(_)));
            }
            if self.findings.progress == Progress::Done {
                // What is shown stays until the rules have looked at the new analysis.
                self.findings.refreshing = true;
                self.start_scan(source_root, reports_dir);
            } else {
                self.findings.progress = Progress::Waiting;
            }
            changed = true;
        }
        changed
    }
}
