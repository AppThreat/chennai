//! Telling an interface that files were saved since the analysis, and analyzing again for it where
//! the user asked for that with `rescan = "on-save"`. A thread of its own looks at the files.

use super::{App, InitPhase};
use crate::analysis::current::{Spec, State};
use crate::findings::Progress;
use crate::scan::files;
use crate::scan::saves::{Saves, Which};
use crate::wake::Waker;
use std::collections::BTreeSet;
use std::sync::mpsc;
use std::time::{Instant, SystemTime};

/// What to do when the code is saved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rescan {
    /// Say so, and wait to be asked.
    Ask,
    OnSave,
}

/// What the thread that looks at the files has to say.
enum Told {
    /// Whether the analysis is older than the code, each time that was looked up.
    Older(bool),
    /// Files that start no more scans.
    Quiet(String),
}

/// The files of one project as they are looked at. Dropping it ends the thread.
pub(crate) struct Watching {
    told: mpsc::Receiver<Told>,
    /// Whether the scan that a save started found no difference.
    found: mpsc::Sender<bool>,
}

fn stamp_of(spec: &Spec) -> Option<SystemTime> {
    std::fs::metadata(files::stamp_path(&spec.reports_dir)).and_then(|m| m.modified()).ok()
}

fn watching(spec: Spec, waker: Waker) -> Watching {
    let (tx, told) = mpsc::channel();
    let (found, heard) = mpsc::channel::<bool>();
    std::thread::spawn(move || {
        let Some(mut saves) = Saves::new(&spec.source, &spec.reports_dir, Which::Compared) else { return };
        let say = |told| {
            let sent = tx.send(told).is_ok();
            waker.wake();
            sent
        };
        // Whether the analysis was older at the last look, and whether files were saved after that.
        let (mut stamp, mut again) = (stamp_of(&spec), false);
        // Files can have been saved while the analysis was made, before they were looked at here.
        let mut was_older = matches!(spec.subject().state(), State::Older(_));
        if was_older && !say(Told::Older(true)) {
            return;
        }
        loop {
            match heard.recv_timeout(saves.interval()) {
                Ok(same) => {
                    if let Some(line) = saves.found(same) {
                        say(Told::Quiet(line));
                    }
                    continue;
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => return,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
            let saved = saves.look(Instant::now());
            if let Some(line) = saves.said() {
                say(Told::Quiet(line));
            }
            // An analysis that was made meanwhile is of the code unless files were saved during it.
            let now = stamp_of(&spec);
            let remade = was_older && now != stamp;
            if !saved && !remade {
                continue;
            }
            stamp = now;
            again = if saved { again || was_older } else { again };
            was_older = (saved || std::mem::take(&mut again)) && matches!(spec.subject().state(), State::Older(_));
            if !say(Told::Older(was_older)) {
                return;
            }
        }
    });
    Watching { told, found }
}

impl App {
    /// Whether the files that the analysis is of were saved since it was made.
    pub fn code_changed(&self) -> bool {
        self.analysis.changed
    }

    pub fn rescan(&self) -> Option<Rescan> {
        self.analysis.rescan
    }

    /// Look after the files as `rescan` says, or with `None` no longer. They are compared with
    /// the analysis again when this is asked for the next time.
    pub fn set_rescan(&mut self, rescan: Option<Rescan>) {
        self.analysis.rescan = rescan;
        if rescan.is_none() {
            self.analysis.watching = None;
            self.analysis.before = None;
            (self.analysis.changed, self.analysis.scan_due) = (false, false);
        }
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
        while let Some(told) = self.analysis.watching.as_ref().and_then(|w| w.told.try_recv().ok()) {
            match told {
                Told::Older(older) => {
                    changed |= self.analysis.changed != older;
                    self.analysis.changed = older;
                    self.analysis.scan_due = older && rescan == Rescan::OnSave;
                }
                Told::Quiet(line) => {
                    self.status = line;
                    changed = true;
                }
            }
        }
        self.tell_what_was_found();
        // One that is being made is not of the latest save, so the next one follows it.
        if self.analysis.scan_due && !self.analysis.is_running() {
            let before = (self.findings.progress == Progress::Done).then(|| self.fingerprints());
            if self.analyze_again().is_ok() {
                self.analysis.before = before;
                self.analysis.scan_due = false;
                self.status = "files were saved, so the code is analyzed again".into();
                changed = true;
            }
        }
        changed
    }

    fn fingerprints(&self) -> BTreeSet<String> {
        self.findings.all.iter().map(|f| f.fingerprint.clone()).collect()
    }

    /// Once the analysis that a save started is over and the rules have looked at it, tell the
    /// thread whether the findings are those of before.
    fn tell_what_was_found(&mut self) {
        let settled = !self.analysis.is_running()
            && self.analysis.fresh.is_none()
            && self.findings.progress == Progress::Done
            && !self.findings.refreshing
            && !self.scan_is_running();
        if settled
            && let Some(before) = self.analysis.before.take()
            && let Some(watching) = &self.analysis.watching
        {
            let _ = watching.found.send(before == self.fingerprints());
        }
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

    #[test]
    fn a_changed_analysis_is_said_on_the_status_line_and_s_analyzes_again() {
        use crate::app::Panel;
        use crate::ui::testing::{SIZES, drawn, lines_of};
        use crate::ui::theme::Theme;
        use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
        let dir = tempfile::tempdir().unwrap();
        let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
        app.focus = Panel::Output;
        let last = |app: &mut App, width, height| lines_of(&drawn(app, &Theme::no_color(), width, height)).pop().unwrap();
        let press = |app: &mut App| {
            let key = KeyEvent::new(KeyCode::Char('S'), KeyModifiers::NONE);
            crate::keys::handle_key(app, key, dir.path());
        };
        for (width, height) in SIZES {
            app.analysis.changed = false;
            assert!(!last(&mut app, width, height).contains("code changed"));
            app.analysis.changed = true;
            let line = last(&mut app, width, height);
            let since = if width >= 120 { " since the analysis" } else { "" };
            assert!(line.contains(&format!("code changed{since}, S scans again")), "{width}: {line}");
            app.focus = Panel::Repl;
            assert!(last(&mut app, width, height).contains(":analyze scans again"));
            app.focus = Panel::Output;
        }
        press(&mut app);
        assert!(app.status.contains("no analysis"), "{}", app.status);
        assert!(!app.analysis.is_running());

        app.analysis.spec = Some(crate::analysis::current::tests::analyzed(dir.path()));
        press(&mut app);
        assert!(app.analysis.is_running());
        assert_eq!(app.status, "the code is being analyzed again");
        press(&mut app);
        assert!(app.status.contains("already"), "{}", app.status);
    }

    #[test]
    fn a_file_saved_before_the_thread_looked_first_is_told() {
        let dir = tempfile::tempdir().unwrap();
        let spec = crate::analysis::current::tests::analyzed(dir.path());
        // Saved while the analysis was made, and before the interface looks at the files.
        std::fs::write(dir.path().join("main.go"), "package main\n\n\n").unwrap();
        let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
        app.analysis.spec = Some(spec);
        app.analysis.rescan = Some(Rescan::Ask);
        let start = Instant::now();
        while !app.code_changed() {
            app.poll_saves();
            assert!(start.elapsed() < Duration::from_secs(2), "the save was not told");
            std::thread::yield_now();
        }
    }
}
