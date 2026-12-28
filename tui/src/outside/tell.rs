//! Writing the title and the progress bar to the terminal, and taking them back. Each is written
//! only when it changes, at most once a second, and the status of tmux is kept by a thread of its
//! own.

use super::detect::{Terminal, Way};
use super::said::{Said, Shown};
use crate::terminals::status;
use std::io::{IsTerminal, Write};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

const BETWEEN: Duration = Duration::from_secs(1);
/// Ghostty takes a bar away that is not written again within 15 seconds.
const AGAIN: Duration = Duration::from_secs(10);

/// Saves the title of the window on the stack of the terminal, and takes it from there. Before it
/// is taken back the title is emptied, which gives the default one in a terminal that keeps no
/// stack, such as Ghostty.
const SAVE_TITLE: &str = "\x1b[22;0t";
const RESTORE_TITLE: &str = "\x1b]2;\x1b\\\x1b[23;0t";

fn title_sequence(title: &str) -> String {
    format!("\x1b]2;{}\x1b\\", crate::views::one_line(title))
}

/// `OSC 9;4` of ConEmu, in an envelope of tmux where tmux does not read it itself.
fn progress_sequence(shown: Shown, passthrough: bool) -> String {
    let state = match shown {
        Shown::Nothing => "0".to_string(),
        Shown::At(percent) => format!("1;{}", percent.min(100)),
        Shown::Failed => "2".to_string(),
        Shown::Busy => "3".to_string(),
    };
    let sequence = format!("\x1b]9;4;{state}\x1b\\");
    match passthrough {
        true => format!("\x1bPtmux;{}\x1b\\", sequence.replace('\x1b', "\x1b\x1b")),
        false => sequence,
    }
}

/// What is on the terminal and is to be taken back, for whoever leaves.
#[derive(Default)]
struct Written {
    title: bool,
    /// Whether a bar is shown, and whether it went through the envelope of tmux.
    progress: Option<bool>,
    /// Whether the bytes go to standard error, as for a command.
    error: bool,
}

static WRITTEN: Mutex<Written> = Mutex::new(Written { title: false, progress: None, error: false });

fn written() -> std::sync::MutexGuard<'static, Written> {
    WRITTEN.lock().unwrap_or_else(PoisonError::into_inner)
}

fn send(error: bool, bytes: &str) {
    // The terminal can be gone, and then there is nobody to tell.
    let _ = match error {
        true => write_all(&mut std::io::stderr().lock(), bytes),
        false => write_all(&mut std::io::stdout().lock(), bytes),
    };
}

fn write_all(out: &mut impl Write, bytes: &str) -> std::io::Result<()> {
    out.write_all(bytes.as_bytes())?;
    out.flush()
}

/// What takes back what `written` says is there.
fn leaving(written: &mut Written) -> String {
    let mut bytes = String::new();
    if let Some(passthrough) = written.progress.take() {
        bytes += &progress_sequence(Shown::Nothing, passthrough);
    }
    if std::mem::take(&mut written.title) {
        bytes += RESTORE_TITLE;
    }
    bytes
}

/// Take back the progress bar, the title and the status of tmux. Does nothing where nothing was
/// written, so that it is called wherever the process or the screen is left.
pub fn leave() {
    leave_screen();
    status::leave();
}

/// Another program gets the screen, such as an editor, which has a title of its own. The status
/// of tmux stays, and [`Teller::again`] writes the rest when the screen is back.
pub fn leave_screen() {
    let mut written = written();
    let bytes = leaving(&mut written);
    if !bytes.is_empty() {
        send(written.error, &bytes);
    }
}

/// The writer of an interface that has the screen.
pub struct Teller {
    terminal: Terminal,
    tmux: Option<status::Keeper>,
    last: Said,
    way: Option<bool>,
    at: Option<Instant>,
}

impl Teller {
    /// `on` is the setting `progress`.
    pub fn new(on: bool) -> Self {
        let terminal = match on {
            true => Terminal::here(),
            false => Terminal::NONE,
        };
        let tmux = terminal.tmux.then(status::Keeper::start).flatten();
        Teller { terminal, tmux, last: Said::default(), way: None, at: None }
    }

    /// The screen was given away, such as to an editor, and everything is to be written again.
    pub fn again(&mut self) {
        self.last = Said::default();
        self.way = None;
        self.at = None;
        if let Some(tmux) = &self.tmux {
            tmux.again();
        }
    }

    /// Whether the envelope of tmux is used, where the bar reaches the terminal at all.
    fn passthrough(&self) -> Option<bool> {
        match self.terminal.progress {
            Way::Not => None,
            Way::Direct => Some(false),
            Way::Tmux => self.tmux.as_ref().filter(|t| t.passes()).map(|_| true),
        }
    }

    /// Write what of `said` differs from what is shown, when it is time to.
    pub fn tell(&mut self, said: &Said, now: Instant) {
        if let Some(tmux) = &self.tmux {
            tmux.set(&said.short);
        }
        let mut written = written();
        written.error = false;
        let bytes = self.bytes(said, now, &mut written);
        if !bytes.is_empty() {
            send(false, &bytes);
        }
    }

    fn bytes(&mut self, said: &Said, now: Instant, written: &mut Written) -> String {
        let way = self.passthrough();
        let waited = |least| self.at.is_none_or(|at| now.duration_since(at) >= least);
        let title = self.terminal.title && said.title != self.last.title;
        let changed = way.is_some() && (said.progress != self.last.progress || way != self.way);
        // A failure is not written again, so that the terminal can let it fade.
        let again = way.is_some() && matches!(self.last.progress, Shown::Busy | Shown::At(_)) && waited(AGAIN);
        let mut bytes = String::new();
        // The end of work is said at once: it can be the last that is said.
        let ends = changed && said.progress == Shown::Nothing;
        if !(title || changed || again) || !(ends || waited(BETWEEN)) {
            return bytes;
        }
        if title {
            if !std::mem::replace(&mut written.title, true) {
                bytes += SAVE_TITLE;
            }
            bytes += &title_sequence(&said.title);
            self.last.title = said.title.clone();
        }
        if let Some(passthrough) = way
            && (changed || again)
            && (said.progress != Shown::Nothing || written.progress.is_some())
        {
            bytes += &progress_sequence(said.progress, passthrough);
            written.progress = (said.progress != Shown::Nothing).then_some(passthrough);
        }
        self.last.progress = said.progress;
        self.way = way;
        self.at = Some(now);
        bytes
    }
}

/// The bar of a command that runs in a terminal, such as a scan. It is written to standard
/// error, and taken back when this goes, or by [`leave`].
pub struct Command {
    ended: Arc<(Mutex<bool>, Condvar)>,
}

static PERCENT: Mutex<Option<u8>> = Mutex::new(None);

fn command_shown() -> Shown {
    PERCENT.lock().unwrap_or_else(PoisonError::into_inner).map_or(Shown::Busy, Shown::At)
}

/// Show the bar of a command, where `on` is the setting and the terminal shows one. Behind a tmux
/// that does not read the sequence itself, a command shows none.
pub fn command_progress(on: bool) -> Option<Command> {
    let shows = on && std::io::stderr().is_terminal() && Terminal::here().progress == Way::Direct;
    if !shows {
        return None;
    }
    let ended: Arc<(Mutex<bool>, Condvar)> = Default::default();
    {
        let mut written = written();
        written.error = true;
        written.progress = Some(false);
        send(true, &progress_sequence(command_shown(), false));
    }
    let told = ended.clone();
    std::thread::spawn(move || {
        let (over, wake) = &*told;
        let mut over = over.lock().unwrap_or_else(PoisonError::into_inner);
        while !*over {
            let (next, waited) = wake.wait_timeout(over, AGAIN).unwrap_or_else(PoisonError::into_inner);
            over = next;
            let written = written();
            if !*over && waited.timed_out() && written.progress.is_some() {
                send(true, &progress_sequence(command_shown(), false));
            }
        }
    });
    Some(Command { ended })
}

/// The command is at part `done` of `of`.
pub fn part(percent: u8) {
    *PERCENT.lock().unwrap_or_else(PoisonError::into_inner) = Some(percent);
    let written = written();
    if written.error && written.progress.is_some() {
        send(true, &progress_sequence(Shown::At(percent), false));
    }
}

impl Drop for Command {
    fn drop(&mut self) {
        let (over, wake) = &*self.ended;
        *over.lock().unwrap_or_else(PoisonError::into_inner) = true;
        wake.notify_all();
        leave();
    }
}

#[cfg(test)]
mod tests;
