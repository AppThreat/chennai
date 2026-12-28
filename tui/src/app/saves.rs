//! Telling an interface that files were saved since the analysis, and analyzing again for it where
//! the user asked for that with `rescan = "on-save"`. A thread of its own looks at the files.

use super::{App, InitPhase};
use crate::analysis::current::{Spec, State};
use crate::scan::files;
use crate::scan::saves::{Saves, Which};
use crate::wake::Waker;
use std::sync::mpsc;
use std::time::SystemTime;

/// What to do when the code is saved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rescan {
    /// Say so, and wait to be asked.
    Ask,
    OnSave,
}

/// The files of one project as they are looked at. Dropping it ends the thread.
pub(crate) struct Watching {
    /// Whether the analysis is older than the code, each time that was looked up.
    older: mpsc::Receiver<bool>,
    _stop: mpsc::Sender<()>,
}

fn stamp_of(spec: &Spec) -> Option<SystemTime> {
    std::fs::metadata(files::stamp_path(&spec.reports_dir)).and_then(|m| m.modified()).ok()
}

fn watching(spec: Spec, waker: Waker) -> Watching {
    let (tx, older) = mpsc::channel();
    let (stop, stopped) = mpsc::channel::<()>();
    std::thread::spawn(move || {
        let Some(mut saves) = Saves::new(&spec.source, &spec.reports_dir, Which::Compared) else { return };
        let (mut stamp, mut was_older) = (stamp_of(&spec), false);
        while let Err(mpsc::RecvTimeoutError::Timeout) = stopped.recv_timeout(saves.interval()) {
            let saved = saves.look();
            // An analysis that was made meanwhile may be of the saved code.
            let now = stamp_of(&spec);
            let remade = was_older && now != stamp;
            if !saved && !remade {
                continue;
            }
            stamp = now;
            was_older = matches!(spec.subject().state(), State::Older(_));
            if tx.send(was_older).is_err() {
                return;
            }
            waker.wake();
        }
    });
    Watching { older, _stop: stop }
}

impl App {
    /// Whether the files that the analysis is of were saved since it was made.
    pub fn code_changed(&self) -> bool {
        self.analysis.changed
    }

    /// Look after the files of the project for an interface that says what `rescan` asks for.
    /// Returns whether what is shown changed.
    pub(crate) fn poll_saves(&mut self) -> bool {
        let Some(rescan) = self.analysis.rescan else { return false };
        if self.analysis.watching.is_none() {
            // An atom that the user named is not made again, so there is nothing to tell.
            let spec = self.analysis.spec.clone().filter(|spec| !spec.named_atom);
            if self.init_phase != InitPhase::Ready || spec.is_none() {
                return false;
            }
            self.analysis.watching = spec.map(|spec| watching(spec, self.waker.clone()));
        }
        let mut changed = false;
        while let Some(older) = self.analysis.watching.as_ref().and_then(|w| w.older.try_recv().ok()) {
            changed |= self.analysis.changed != older;
            self.analysis.changed = older;
            self.analysis.scan_due = older && rescan == Rescan::OnSave;
        }
        // One that is being made is not of the latest save, so the next one follows it.
        if self.analysis.scan_due && !self.analysis.is_running() && self.analyze_again().is_ok() {
            self.analysis.scan_due = false;
            self.status = "files were saved, so the code is analyzed again".into();
            changed = true;
        }
        changed
    }

    /// `S`: scan the saved code again.
    pub fn scan_again(&mut self) {
        match self.analyze_again() {
            Ok(()) => self.status = "the code is being analyzed again".into(),
            Err(why) => self.status = why,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Summary;
    use std::time::{Duration, Instant};

    #[test]
    fn a_save_after_the_analysis_is_told_and_only_where_an_interface_asks() {
        let dir = tempfile::tempdir().unwrap();
        let spec = crate::analysis::current::tests::analyzed(dir.path());
        let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
        app.analysis.spec = Some(spec);
        assert!(!app.poll_saves() && app.analysis.watching.is_none(), "nothing asked for it");

        let (tx, woken) = mpsc::channel();
        let tx = std::sync::Mutex::new(tx);
        app.waker = Waker::new(move || drop(tx.lock().map(|tx| tx.send(()))));
        app.analysis.rescan = Some(Rescan::Ask);
        app.poll_saves();
        assert!(app.analysis.watching.is_some() && !app.code_changed());
        // The thread has to have seen the files before they change.
        let start = Instant::now();
        let mut length = 0;
        while woken.recv_timeout(Duration::from_millis(1800)).is_err() {
            assert!(start.elapsed() < Duration::from_secs(8), "no save was told");
            length += 1;
            std::fs::write(dir.path().join("main.go"), format!("package main\n{}", "\n".repeat(length))).unwrap();
        }
        assert!(app.poll_saves());
        assert!(app.code_changed() && !app.analysis.scan_due, "it waits to be asked");
    }

    #[test]
    fn rescan_is_ask_unless_the_file_says_on_save() {
        use crate::config::Config;
        assert_eq!(Config::rescan_in(""), Ok(false));
        assert_eq!(Config::rescan_in("rescan = \"ask\""), Ok(false));
        assert_eq!(Config::rescan_in("rescan = \"on-save\""), Ok(true));
        assert!(Config::rescan_in("rescan = true").is_err() && Config::rescan_in("rescan = \"always\"").is_err());
    }
}
