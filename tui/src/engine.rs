//! Spawns and talks to the `chennai-engine` Scala process over stdio NDJSON.

use crate::bom::uses::AtomFile;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use crate::shared::places;
use crate::shared::programs;
use crate::shared::run::{self, Errors, Launch, Running, Tool};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, ChildStdout, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// How much of what the engine writes to its standard error is kept, to say why it ended.
const LAST_WORDS: usize = 8 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("engine binary not found; set CHENNAI_ENGINE or pass --engine")]
    NotFound,
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("engine returned error: {0}")]
    Remote(String),
}

/// A live connection to a spawned engine subprocess.
pub struct Engine {
    /// Held so that the engine ends with this.
    _child: Running,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: i64,
    /// The atom that is open, for tools that read it in another process.
    pub atom: Option<AtomFile>,
    /// A copy from before the atom was opened, where it cannot be read afterwards.
    copy: Option<tempfile::TempPath>,
    /// An atom that is not to be written, and the copy that is opened in its place: the engine
    /// writes to the file that it has open when it closes it.
    stand_in: Option<(PathBuf, tempfile::TempPath)>,
    /// The end of what it wrote to its standard error. The thread that reads it holds the other
    /// reference until the engine has ended.
    words: Arc<Mutex<Vec<u8>>>,
}

/// Read `errors` to the end and keep the last of it.
fn listen(mut errors: Box<dyn Read + Send>) -> Arc<Mutex<Vec<u8>>> {
    let words = Arc::new(Mutex::new(Vec::new()));
    let kept = words.clone();
    std::thread::spawn(move || {
        let mut part = [0u8; 4096];
        while let Ok(read @ 1..) = errors.read(&mut part) {
            let mut kept = kept.lock().unwrap_or_else(|e| e.into_inner());
            kept.extend_from_slice(&part[..read]);
            let over = kept.len().saturating_sub(LAST_WORDS);
            kept.drain(..over);
        }
    });
    words
}

/// Why the engine ended, from what it wrote last.
fn why_ended(words: &str) -> String {
    let ended = "engine closed the connection";
    // Java says which class files it knows: 65 is Java 21, 67 is Java 23.
    if words.contains("UnsupportedClassVersionError") {
        let after = |marker: &str| {
            let digits: String = words.split_once(marker)?.1.chars().take_while(char::is_ascii_digit).collect();
            digits.parse::<u32>().ok()?.checked_sub(44)
        };
        if let (Some(needed), Some(found)) = (after("class file version "), after("class file versions up to ")) {
            return format!(
                "{ended}: it needs Java {needed} or newer and was started with Java {found}. Set JAVA_HOME to a newer one"
            );
        }
    }
    let line = words.lines().map(str::trim).rfind(|l| !l.is_empty() && !l.starts_with("at ") && !l.starts_with("..."));
    match line {
        Some(line) => format!("{ended}: {}", line.chars().filter(|c| !c.is_control()).take(300).collect::<String>()),
        None => ended.into(),
    }
}

impl Engine {
    /// Resolve the engine command from an explicit override, the `CHENNAI_ENGINE` env var, or a
    /// build of the engine beside this program.
    pub fn resolve_command(explicit: Option<&str>) -> Option<PathBuf> {
        if let Some(p) = explicit {
            let pb = PathBuf::from(p);
            return programs::startable(&pb);
        }
        if let Some(engine) = programs::given("CHENNAI_ENGINE") {
            return Some(engine);
        }
        // Beside the program that runs (bin/chennai and bin/chennai-engine), or beside the macOS
        // application that it is in.
        if let Ok(exe) = std::env::current_exe()
            && let Some(sibling) =
                programs::own_folders(&exe).iter().find_map(|d| programs::startable(&d.join("chennai-engine")))
        {
            return Some(sibling);
        }
        // A build in the repository. Not from the current directory, which is often the project that is
        // analyzed and must not bring an engine of its own.
        let exe = std::env::current_exe().ok()?;
        exe.ancestors()
            .skip(1)
            .take(5)
            .find_map(|dir| programs::startable(&dir.join("engine/target/universal/stage/bin/chennai-engine")))
    }

    /// Spawn the engine in `--serve` mode. It will be asked to open `atom`, which it writes to when it
    /// closes it, and reads in `reads`.
    /// Keep the engine when the scope that started it ends, for as long as it is held.
    pub(crate) fn outlive_scope(&self) {
        self._child.outlive_scope();
    }

    /// The process of the engine.
    pub(crate) fn pid(&self) -> u32 {
        self._child.id()
    }

    pub fn spawn(command: &Path, atom: Option<&Path>, reads: &[&Path]) -> Result<Self, EngineError> {
        let mut launch = Launch::new(Tool::Engine, command);
        launch.arg("--serve");
        let mut stand_in = None;
        if let Some(atom) = atom {
            let given = crate::analysis::current::copy_for(atom);
            if (given.is_some() || places::keeps_unchanged(atom)) && atom.is_file() {
                let copy = run::temp_file("atom")?.into_temp_path();
                std::fs::copy(given.unwrap_or(atom), &copy)?;
                launch.writes(&copy);
                stand_in = Some((atom.to_path_buf(), copy));
            } else {
                launch.writes(atom);
            }
        }
        for path in reads {
            launch.reads(path);
        }
        let mut engine = Self::start(launch)?;
        engine.stand_in = stand_in;
        Ok(engine)
    }

    /// Run `command` as the engine, speaking NDJSON over its stdio.
    pub fn start(mut command: Launch) -> Result<Self, EngineError> {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Errors::Piped)
            .spawn()?;
        let stdin = child.take_stdin().ok_or(EngineError::NotFound)?;
        let stdout = child.take_stdout().ok_or(EngineError::NotFound)?;
        let words = child.take_stderr().map(listen).unwrap_or_default();
        Ok(Engine {
            _child: child,
            stdin,
            stdout: BufReader::new(stdout),
            next_id: 0,
            atom: None,
            copy: None,
            stand_in: None,
            words,
        })
    }

    /// Copy the open atom to `to`, for a tool that reads it in another process.
    pub fn copy_atom(&self, to: &Path) -> Result<(), String> {
        let open = &self.atom.as_ref().ok_or("no atom is open")?.path;
        std::fs::copy(self.copy.as_deref().unwrap_or(open), to)
            .map(drop)
            .map_err(|e| format!("{}: {e}", open.display()))
    }

    fn ended(&self) -> EngineError {
        // What it wrote is read by a thread, which is done soon after the engine is.
        for _ in 0..50 {
            if Arc::strong_count(&self.words) == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let words = self.words.lock().unwrap_or_else(|e| e.into_inner());
        EngineError::Protocol(why_ended(&crate::agent::redact::redact_secrets(&String::from_utf8_lossy(&words))))
    }

    /// Send a request and block for its response, returning the `data` payload deserialized.
    pub fn request<T: DeserializeOwned>(
        &mut self,
        cmd: &str,
        args: Value,
    ) -> Result<T, EngineError> {
        // The engine locks the atom, and Windows then lets no other process read it. Closing it for a
        // moment is no way out, because the engine writes to the file when it closes it.
        if cfg!(windows) && cmd == "open" {
            self.copy = args["path"].as_str().and_then(|atom| {
                let copy = run::temp_file("atom").ok()?.into_temp_path();
                std::fs::copy(atom, &copy).ok()?;
                Some(copy)
            });
        }
        self.next_id += 1;
        let id = self.next_id;
        let mut req = json!({"id": id, "cmd": cmd, "args": args});
        let asked = req["args"]["path"].as_str().map(PathBuf::from);
        if cmd == "open"
            && let Some((atom, copy)) = &self.stand_in
            && asked.as_ref() == Some(atom)
        {
            req["args"]["path"] = json!(copy.to_path_buf());
        }
        if let Err(e) = writeln!(self.stdin, "{}", req).and_then(|()| self.stdin.flush()) {
            run::hold_if_stopping();
            return Err(match e.kind() {
                std::io::ErrorKind::BrokenPipe => self.ended(),
                _ => e.into(),
            });
        }

        let mut line = String::new();
        if self.stdout.read_line(&mut line)? == 0 {
            run::hold_if_stopping();
            return Err(self.ended());
        }
        let resp: Value = serde_json::from_str(line.trim())
            .map_err(|e| EngineError::Protocol(format!("bad json: {e}")))?;

        if resp.get("ok").and_then(Value::as_bool) == Some(true) {
            let data = resp.get("data").cloned().unwrap_or(Value::Null);
            if cmd == "open" {
                let text = |value: &Value| value.as_str().unwrap_or_default().to_string();
                self.atom = Some(AtomFile {
                    path: asked.unwrap_or_default(),
                    language: text(&data["language"]),
                });
            }
            serde_json::from_value(data).map_err(|e| EngineError::Protocol(e.to_string()))
        } else {
            let msg = resp
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("unknown error")
                .to_string();
            // Strip the Scala REPL's "-- Error: " prefix so the actual error shows directly.
            let msg = msg
                .strip_prefix("-- Error: ")
                .or_else(|| msg.strip_prefix("-- Error:\n"))
                .or_else(|| msg.strip_prefix("-- "))
                .map(|s| s.to_string())
                .unwrap_or(msg);
            Err(EngineError::Remote(msg))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_end_of_the_engine_is_explained_by_its_last_words() {
        let java = "Error: LinkageError occurred while loading main class Main\n\tjava.lang.UnsupportedClassVersionError: \
                    Main has been compiled by a more recent version of the Java Runtime (class file version 67.0), this \
                    version of the Java Runtime only recognizes class file versions up to 65.0\n";
        let why = why_ended(java);
        assert!(why.contains("needs Java 23 or newer") && why.contains("with Java 21"), "{why}");
        let trace = "java.lang.OutOfMemoryError: Java heap space\n\tat a.b.C(D.java:1)\n\t... 3 more\n\n";
        assert_eq!(why_ended(trace), "engine closed the connection: java.lang.OutOfMemoryError: Java heap space");
        assert_eq!(why_ended("\n"), "engine closed the connection");
    }

    #[test]
    fn only_the_last_of_a_long_output_is_kept() {
        let text = "x".repeat(3 * LAST_WORDS) + "end";
        let words = listen(Box::new(std::io::Cursor::new(text.into_bytes())));
        while Arc::strong_count(&words) > 1 {
            std::thread::sleep(Duration::from_millis(1));
        }
        let words = words.lock().unwrap();
        assert!(words.len() == LAST_WORDS && words.ends_with(b"end"));
    }
}
