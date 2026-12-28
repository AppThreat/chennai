//! The notifications of the system, on a thread of their own.
//!
//! - Linux: `org.freedesktop.Notifications`, through `rune-notify`. A click comes back while the
//!   window runs.
//! - Windows: a toast, through `rune-notify`, under an application id that the first one writes
//!   below `HKEY_CURRENT_USER`. A click comes back while the window runs.
//! - macOS: `chennai.app` posts through `UNUserNotificationCenter`, which asks for permission
//!   the first time. A program without a bundle cannot, so `osascript` shows the notification; a
//!   click on that one does not come back.

use super::{Clicked, Note, Notifier, Section, Target};
use std::sync::atomic::{AtomicU64, Ordering};

/// The application id on Windows and the desktop entry on Linux.
#[cfg(not(target_os = "macos"))]
const ID: &str = "AppThreat.chennai";

pub struct System;

impl Notifier for System {
    fn send(&self, note: Note) {
        std::thread::spawn(move || post(&note));
    }

    fn listen(&self, clicked: Clicked) {
        rune_notify::on_click(move |click| {
            let number = |key| click.get(key).and_then(|v| v.parse::<u64>().ok());
            let page = click.get("page").and_then(|title| Section::ALL.into_iter().find(|s| s.title() == title));
            if let (Some(session), Some(page)) = (number("session"), page) {
                let target = Target {
                    session: session as u32,
                    page,
                    run: number("run").map(|n| n as u32),
                    chat: number("chat"),
                };
                clicked(target);
            }
        });
        rune_notify::prepare();
    }
}

/// The notification as `rune-notify` posts it, with where a click goes.
fn notification(note: &Note) -> rune_notify::Notification {
    static NUMBER: AtomicU64 = AtomicU64::new(0);
    let id = format!("chennai-{}-{}", std::process::id(), NUMBER.fetch_add(1, Ordering::Relaxed));
    let target = note.target;
    let mut out = rune_notify::Notification::new(id, note.title.clone())
        .body(note.body.clone())
        .group("chennai")
        .info("session", target.session.to_string())
        .info("page", target.page.title());
    if let Some(run) = target.run {
        out = out.info("run", run.to_string());
    }
    if let Some(chat) = target.chat {
        out = out.info("chat", chat.to_string());
    }
    out
}

#[cfg(target_os = "macos")]
fn post(note: &Note) {
    if rune_notify::available() {
        rune_notify::post(&notification(note));
        return;
    }
    // The words are arguments of the script and never a part of it.
    match std::process::Command::new("/usr/bin/osascript").args(script(note)).output() {
        Ok(done) if done.status.success() => {}
        Ok(done) => eprintln!("chennai-gui: no notification: {}", String::from_utf8_lossy(&done.stderr).trim()),
        Err(e) => eprintln!("chennai-gui: no notification: {e}"),
    }
}

/// The arguments of `osascript`. What follows `--` is handed to the script as it is.
#[cfg(target_os = "macos")]
fn script(note: &Note) -> [String; 9] {
    [
        "-e",
        "on run argv",
        "-e",
        "display notification (item 1 of argv) with title (item 2 of argv)",
        "-e",
        "end run",
        "--",
        &note.body,
        &note.title,
    ]
    .map(String::from)
}

#[cfg(not(target_os = "macos"))]
fn post(note: &Note) {
    if let Err(why) = rune_notify::register(&rune_notify::Identity::new(ID, "chennai")) {
        eprintln!("chennai-gui: no notification: {why}");
        return;
    }
    rune_notify::post(&notification(note));
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    /// The script is run without the line that shows a notification, to see what it is handed.
    #[test]
    fn the_words_reach_the_script_as_they_are() {
        let title = "a\" & (do shell script \"id\") & \"".to_string();
        let target = Target { session: 1, page: Section::Overview, run: None, chat: None };
        for body in ["-e beep", "$(id) `id` \\ 'x'\nsecond line"] {
            let mut args = script(&Note { title: title.clone(), body: body.into(), target });
            args[3] = "return (item 1 of argv) & \"|\" & (item 2 of argv)".into();
            let out = std::process::Command::new("/usr/bin/osascript").args(args).output().unwrap();
            assert_eq!(String::from_utf8_lossy(&out.stdout), format!("{body}|{title}\n"));
        }
    }
}
