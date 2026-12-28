//! What a run of chennai says to a program that started it, such as an interface that runs a scan
//! or an audit as a workflow. With `--events <file>` a command appends one JSON object a line to
//! the file, each with the version of the schema, `"v": 1`, and its kind in `"event"`:
//!
//! | event | fields |
//! |---|---|
//! | `started` | `workflow`, `pid` |
//! | `stage` | `name`, `state` (`started`, `ended`, `skipped`), and at the end `findings`, `tokens`, `seconds` |
//! | `progress` | `message`, and `percent` where the run knows how far it is |
//! | `usage` | `input_tokens`, `output_tokens`, `weighted_tokens`: the sums of the run so far |
//! | `finding` | `id`, `title`, `severity`, `file`, `line` |
//! | `question` | `text`: the run cannot ask a person, and goes on as if the answer were no |
//! | `result` | `status` (`done`, `stopped`), `summary` |
//! | `error` | `message` |
//!
//! A reader skips a kind that it does not know. Without the option nothing is written and each call
//! here does nothing.

use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::sync::{Mutex, OnceLock, PoisonError};

/// The version of the schema.
pub const VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageState {
    Started,
    Ended,
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    Started {
        workflow: String,
        pid: u32,
    },
    Stage {
        name: String,
        state: StageState,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        findings: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tokens: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        seconds: Option<f64>,
    },
    Progress {
        message: String,
        /// How much of the run is over, where that is known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        percent: Option<u8>,
    },
    Usage {
        input_tokens: u64,
        output_tokens: u64,
        weighted_tokens: u64,
    },
    Finding {
        id: String,
        title: String,
        severity: String,
        file: String,
        line: Option<u32>,
    },
    Question {
        text: String,
    },
    Result {
        status: String,
        summary: String,
    },
    Error {
        message: String,
    },
}

/// One line of the file.
#[derive(Debug, Serialize, Deserialize)]
pub struct Line {
    pub v: u32,
    #[serde(flatten)]
    pub event: Event,
}

/// Read a line, unless it is of another version or of a kind that is not known.
pub fn parse(line: &str) -> Option<Event> {
    let line = serde_json::from_str::<Line>(line).ok()?;
    (line.v == VERSION).then_some(line.event)
}

#[derive(Default)]
struct Out {
    file: Option<File>,
    /// Input and output tokens of the run so far.
    used: (u64, u64),
}

static OUT: OnceLock<Mutex<Out>> = OnceLock::new();

/// Append the events of this run to `path` from here on.
pub fn start(path: &Path, workflow: &str) -> std::io::Result<()> {
    let file = File::options().create(true).append(true).open(path)?;
    let _ = OUT.set(Mutex::new(Out { file: Some(file), used: (0, 0) }));
    emit(Event::Started { workflow: workflow.into(), pid: std::process::id() });
    Ok(())
}

pub fn enabled() -> bool {
    OUT.get().is_some()
}

fn write(out: &mut Out, event: Event) {
    let Some(file) = &mut out.file else { return };
    let Ok(mut text) = serde_json::to_string(&Line { v: VERSION, event }) else { return };
    text.push('\n');
    // One write for a line, so that a reader never sees half of one that stays.
    let _ = file.write_all(text.as_bytes());
}

pub fn emit(event: Event) {
    if let Some(out) = OUT.get() {
        write(&mut out.lock().unwrap_or_else(PoisonError::into_inner), event);
    }
}

pub fn progress(message: impl FnOnce() -> String) {
    if enabled() {
        emit(Event::Progress { message: message(), percent: None });
    }
}

/// The run begins part `done` of `of`, counted from 0. A run of one part says nothing: how far it
/// is is not known.
pub fn part(done: usize, of: usize, message: impl FnOnce() -> String) {
    if of < 2 {
        return;
    }
    let percent = (done.min(of) * 100 / of) as u8;
    crate::outside::part(percent);
    if enabled() {
        emit(Event::Progress { message: message(), percent: Some(percent) });
    }
}

pub fn stage(name: &str, state: StageState, done: Option<(usize, u64, f64)>) {
    if enabled() {
        emit(Event::Stage {
            name: name.into(),
            state,
            findings: done.map(|d| d.0),
            tokens: done.map(|d| d.1),
            seconds: done.map(|d| d.2),
        });
    }
}

static STOP_ASKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The run was told to stop, so whatever it says of its end, it was stopped.
pub(crate) fn stop_asked() {
    STOP_ASKED.store(true, std::sync::atomic::Ordering::SeqCst);
}

static PARTIAL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether the reports of the run, as they were last written, cover all that it was to look at.
pub fn covers_everything(complete: bool) {
    PARTIAL.store(!complete, std::sync::atomic::Ordering::SeqCst);
}

/// Say how the run ended, once: with `error` or a status other than 0 and 130 it failed.
pub fn finished(code: i32, error: Option<String>) {
    static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !enabled() || SAID.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    let stopped = STOP_ASKED.load(std::sync::atomic::Ordering::SeqCst);
    emit(match (code, error) {
        (_, message) if stopped => Event::Result { status: "stopped".into(), summary: message.unwrap_or_default() },
        (_, Some(message)) => Event::Error { message },
        (0, None) => {
            let partial = PARTIAL.load(std::sync::atomic::Ordering::SeqCst);
            Event::Result { status: if partial { "partial" } else { "done" }.into(), summary: String::new() }
        }
        (130, None) => Event::Result { status: "stopped".into(), summary: String::new() },
        (code, None) => Event::Error { message: format!("the run ended with status {code}; its log says why") },
    });
}

pub fn findings<'a>(found: impl IntoIterator<Item = &'a crate::agent::finding::Finding>) {
    if !enabled() {
        return;
    }
    for f in found {
        emit(Event::Finding {
            id: f.id.clone(),
            title: f.title.clone(),
            severity: crate::findings::severity_name(&f.severity).into(),
            file: f.sink.file.clone(),
            line: f.sink.line,
        });
    }
}

/// Add what a turn of the model used, and say the sums.
pub fn used(input: u64, output: u64) {
    if let Some(out) = OUT.get() {
        let mut out = out.lock().unwrap_or_else(PoisonError::into_inner);
        out.used = (out.used.0 + input, out.used.1 + output);
        let (input_tokens, output_tokens) = out.used;
        let weighted_tokens = input_tokens + output_tokens;
        write(&mut out, Event::Usage { input_tokens, output_tokens, weighted_tokens });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_is_read_back_and_an_unknown_one_is_skipped() {
        let event = Event::Stage {
            name: "recon".into(),
            state: StageState::Ended,
            findings: Some(1),
            tokens: Some(60),
            seconds: Some(1.5),
        };
        let text = serde_json::to_string(&Line { v: VERSION, event: event.clone() }).unwrap();
        assert!(text.starts_with(r#"{"v":1,"event":"stage","name":"recon","state":"ended""#), "{text}");
        assert_eq!(parse(&text), Some(event));
        assert_eq!(parse(r#"{"v":1,"event":"new-kind"}"#), None);
        assert_eq!(parse(r#"{"v":2,"event":"progress","message":"x"}"#), None);
        assert_eq!(parse("{\"v\":1,\"eve"), None);
    }
}
