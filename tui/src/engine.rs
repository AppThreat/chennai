//! Spawns and talks to the `chennai-engine` Scala process over stdio NDJSON.

use crate::bom::uses::AtomFile;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use crate::shared::places;
use crate::shared::programs;
use crate::shared::run::{self, Errors, Launch, Running, Tool};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, ChildStdout, Stdio};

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
            if places::keeps_unchanged(atom) && atom.is_file() {
                let copy = run::temp_file("atom")?.into_temp_path();
                std::fs::copy(atom, &copy)?;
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
            .stderr(Errors::Null)
            .spawn()?;
        let stdin = child.take_stdin().ok_or(EngineError::NotFound)?;
        let stdout = child.take_stdout().ok_or(EngineError::NotFound)?;
        Ok(Engine {
            _child: child,
            stdin,
            stdout: BufReader::new(stdout),
            next_id: 0,
            atom: None,
            copy: None,
            stand_in: None,
        })
    }

    /// Copy the open atom to `to`, for a tool that reads it in another process.
    pub fn copy_atom(&self, to: &Path) -> Result<(), String> {
        let open = &self.atom.as_ref().ok_or("no atom is open")?.path;
        std::fs::copy(self.copy.as_deref().unwrap_or(open), to)
            .map(drop)
            .map_err(|e| format!("{}: {e}", open.display()))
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
            return Err(e.into());
        }

        let mut line = String::new();
        if self.stdout.read_line(&mut line)? == 0 {
            run::hold_if_stopping();
            return Err(EngineError::Protocol("engine closed the connection".into()));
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
