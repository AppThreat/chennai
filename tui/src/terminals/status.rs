//! `@chennai_status`, the option of the pane of tmux that says what chennai does in it. A user
//! shows it with `#{@chennai_status}`. In a session that chennai made, its status line shows it,
//! and only the options of that session are set, which are unset when chennai ends.
//!
//! A thread of its own runs tmux, only when the text changes and at most once a second. It also
//! asks whether a sequence can be passed through to the terminal behind tmux.

use super::detect::Host;
use super::tmux::{PROJECT, argument, ask};
use super::Kind;
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

const BETWEEN: Duration = Duration::from_secs(1);
/// The text of the pane.
const STATUS: &str = "@chennai_status";
/// The text in the status line of a session of chennai.
const LINE: &str = "@chennai_session_status";
/// How often a session is looked at again that chennai may still be noting as its own.
const TRIES: u32 = 3;

/// `text` as the value of an option that is shown in a status line: tmux reads `#` there.
pub fn escaped(text: &str) -> OsString {
    argument(OsStr::new(&crate::views::one_line(text).replace('#', "##")))
}

struct Tmux {
    host: Host,
    program: PathBuf,
    pane: String,
}

impl Tmux {
    fn run(&self, args: &[&OsStr]) -> Result<String, String> {
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        ask(&self.host, &self.program, None, &args)
    }

    fn words(&self, args: &[&str]) -> Result<String, String> {
        self.run(&args.iter().map(OsStr::new).collect::<Vec<_>>())
    }

    /// The session of the pane, when chennai made it: it has a name of chennai and the mark of the
    /// project on the pane.
    fn own_session(&self) -> (Option<String>, bool) {
        // A tab would arrive as `_` where the locale is not UTF-8. The name, which can hold the
        // separator, comes last.
        let format = format!("#{{session_id}}|#{{{PROJECT}}}|#{{session_name}}");
        let said = self.words(&["display-message", "-p", "-t", &self.pane, &format]).unwrap_or_default();
        let mut fields = said.splitn(3, '|');
        let (id, mark, name) = (fields.next(), fields.next(), fields.next());
        let named = name.is_some_and(|n| n.starts_with("chennai-"));
        let own = id.filter(|_| named && mark.is_some_and(|m| !m.is_empty()));
        (own.map(str::to_string), named)
    }

    /// Whether the terminal that shows the pane gets a progress bar through tmux.
    fn passes(&self) -> bool {
        let allowed = self.words(&["show-options", "-Apqv", "-t", &self.pane, "allow-passthrough"]);
        if !allowed.is_ok_and(|a| a == "on" || a == "all") {
            return false;
        }
        let format = "#{client_termtype}";
        let Ok(name) = self.words(&["display-message", "-p", "-t", &self.pane, format]) else { return false };
        crate::outside::shows_progress(&name, self.host.var("WT_SESSION").is_some())
    }
}

#[derive(Default)]
struct Wanted {
    text: Option<String>,
    /// Write also when the text is the one that was written last.
    anew: bool,
    over: bool,
}

struct Shared {
    tmux: Tmux,
    wanted: Mutex<Wanted>,
    wake: Condvar,
    /// The session whose status line was set, held while tmux is run, so that leaving comes after.
    line: Mutex<Option<String>>,
    passes: AtomicBool,
}

impl Shared {
    fn write(&self, text: &str) {
        let mut line = self.line.lock().unwrap_or_else(PoisonError::into_inner);
        if self.wanted.lock().unwrap_or_else(PoisonError::into_inner).over {
            return;
        }
        let tmux = &self.tmux;
        let value = escaped(text);
        let set = ["set-option", "-p", "-t", &tmux.pane, STATUS].map(OsStr::new);
        let _ = tmux.run(&[&set[..], &[&value]].concat());
        if line.is_none() {
            let mut own = tmux.own_session();
            // The mark is set just after the session is made.
            for _ in 0..TRIES {
                if own.0.is_some() || !own.1 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
                own = tmux.own_session();
            }
            if let Some(session) = own.0 {
                // A status line that the session has of its own is not changed.
                let has = tmux.words(&["show-options", "-qv", "-t", &session, "status-right"]);
                if has.is_ok_and(|v| v.is_empty()) {
                    let shown = format!("#{{{LINE}}} %H:%M ");
                    let _ = tmux.words(&["set-option", "-t", &session, "status-right-length", "90"]);
                    let _ = tmux.words(&["set-option", "-t", &session, "status-right", &shown]);
                    *line = Some(session);
                }
            }
        }
        if let Some(session) = line.as_deref() {
            let set = ["set-option", "-t", session, LINE].map(OsStr::new);
            let _ = tmux.run(&[&set[..], &[&value]].concat());
        }
    }

    fn keep(&self) {
        let mut written: Option<String> = None;
        let mut at: Option<Instant> = None;
        loop {
            let mut wanted = self.wanted.lock().unwrap_or_else(PoisonError::into_inner);
            while !wanted.over && !wanted.anew && wanted.text == written {
                wanted = self.wake.wait(wanted).unwrap_or_else(PoisonError::into_inner);
            }
            if wanted.over {
                return;
            }
            let left = at.and_then(|at| BETWEEN.checked_sub(at.elapsed()));
            if let Some(left) = left {
                drop(self.wake.wait_timeout(wanted, left));
                continue;
            }
            wanted.anew = false;
            let text = wanted.text.clone();
            drop(wanted);
            self.passes.store(self.tmux.passes(), Ordering::SeqCst);
            if let Some(text) = &text {
                self.write(text);
            }
            written = text;
            at = Some(Instant::now());
        }
    }

    fn end(&self) {
        let mut line = self.line.lock().unwrap_or_else(PoisonError::into_inner);
        let mut wanted = self.wanted.lock().unwrap_or_else(PoisonError::into_inner);
        if std::mem::replace(&mut wanted.over, true) {
            return;
        }
        drop(wanted);
        self.wake.notify_all();
        let tmux = &self.tmux;
        let _ = tmux.words(&["set-option", "-p", "-u", "-t", &tmux.pane, STATUS]);
        if let Some(session) = line.take() {
            for option in ["status-right", "status-right-length", LINE] {
                let _ = tmux.words(&["set-option", "-u", "-t", &session, option]);
            }
        }
    }
}

static KEPT: OnceLock<Arc<Shared>> = OnceLock::new();

/// Keeps the option of the pane of this process up to date.
pub struct Keeper(Arc<Shared>);

impl Keeper {
    /// `None` outside of tmux. There is one for a process.
    pub fn start() -> Option<Keeper> {
        let host = Host::system(None);
        if !host.runs_in(Kind::Tmux) {
            return None;
        }
        let pane = host.var("TMUX_PANE")?.to_str()?.to_string();
        let program = host.find(Kind::Tmux)?;
        Some(Keeper::on(Tmux { host, program, pane }))
    }

    fn on(tmux: Tmux) -> Keeper {
        let shared = Arc::new(Shared {
            tmux,
            wanted: Default::default(),
            wake: Condvar::new(),
            line: Default::default(),
            passes: AtomicBool::new(false),
        });
        let _ = KEPT.set(shared.clone());
        let thread = shared.clone();
        std::thread::spawn(move || thread.keep());
        Keeper(shared)
    }

    pub fn set(&self, text: &str) {
        let mut wanted = self.0.wanted.lock().unwrap_or_else(PoisonError::into_inner);
        if wanted.text.as_deref() != Some(text) {
            wanted.text = Some(text.to_string());
            self.0.wake.notify_all();
        }
    }

    /// Write again, such as after another program had the screen.
    pub fn again(&self) {
        self.0.wanted.lock().unwrap_or_else(PoisonError::into_inner).anew = true;
        self.0.wake.notify_all();
    }

    /// Whether the last look found that the envelope of tmux carries a progress bar.
    pub fn passes(&self) -> bool {
        self.0.passes.load(Ordering::SeqCst)
    }
}

/// Unset what was set.
pub fn leave() {
    if let Some(kept) = KEPT.get() {
        kept.end();
    }
}

#[cfg(all(test, unix))]
mod tests;
