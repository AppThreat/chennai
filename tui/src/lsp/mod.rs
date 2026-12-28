//! `chennai lsp`: the findings of the last scan for an editor, over the Language Server Protocol on
//! standard input and output.
//!
//! The server reads the report that `chennai scan` wrote for this user, and the decisions about it.
//! Opening a folder runs nothing. A scan starts when the user asks for one, and a decision is
//! written when the user chooses its action.

mod commands;
mod documents;
mod place;
mod project;
mod scan;
mod show;
#[cfg(test)]
mod tests;
mod wire;

use crate::findings::set_aside;
use crate::views::one_line;
use commands::{Question, Undo};
use documents::{Document, overlay};
use project::Open;
use scan::Scan;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};
use wire::{Encoding, Incoming};

/// The most decisions of this session that can be taken back to what was before.
const MAX_UNDO: usize = 100;
/// How long one refresh places findings before the server listens again.
const REFRESH: Duration = Duration::from_millis(100);

pub struct Options {
    /// The chennai program that a scan is run with.
    pub program: PathBuf,
    /// How often the reports and decisions are looked at for what other programs wrote.
    pub every: Duration,
}

/// What the server waits for.
enum Event {
    In(Incoming),
    Closed,
    /// The scan of the folder with this URI ended.
    Scanned(String, Result<(), String>),
}

#[derive(Default)]
struct Client {
    markdown: bool,
    progress: bool,
    /// Whether it can be asked a question, with `window/showMessageRequest`.
    asks: bool,
}

/// The progress of a scan as the editor shows it.
struct Progress {
    token: String,
    /// Whether the editor has said that the token can be used.
    begun: bool,
}

struct Server<W> {
    output: W,
    options: Options,
    events: mpsc::SyncSender<Event>,
    initialized: bool,
    shut_down: bool,
    client: Client,
    encoding: Encoding,
    projects: Vec<project::Project>,
    documents: HashMap<String, Document>,
    /// The diagnostics that the editor has, by URI.
    published: HashMap<String, Value>,
    /// Whether the findings have to be placed and published again.
    stale: bool,
    scan: Option<(Scan, String)>,
    progress: Option<Progress>,
    /// The questions about a dismissal that wait for their answer.
    questions: Vec<Question>,
    requests: u64,
    /// The decisions of this session, the last at the end.
    undo: Vec<Undo>,
    /// What was last said about a folder, so that it is said once.
    said: HashMap<String, String>,
}

/// Serve one editor until it says `exit` or its input ends. Returns the status to leave with.
pub fn serve(
    mut input: impl BufRead + Send + 'static,
    output: impl Write,
    options: Options,
) -> std::io::Result<i32> {
    // A client that writes faster than it is answered is made to wait.
    let (events, received) = mpsc::sync_channel(16);
    let reader = events.clone();
    std::thread::spawn(move || {
        while let Some(incoming) = wire::read(&mut input) {
            if reader.send(Event::In(incoming)).is_err() {
                return;
            }
        }
        let _ = reader.send(Event::Closed);
    });
    let every = options.every;
    let mut server = Server {
        output,
        options,
        events,
        initialized: false,
        shut_down: false,
        client: Client::default(),
        encoding: Encoding::default(),
        projects: Vec::new(),
        documents: HashMap::new(),
        published: HashMap::new(),
        stale: false,
        scan: None,
        progress: None,
        questions: Vec::new(),
        requests: 0,
        undo: Vec::new(),
        said: HashMap::new(),
    };
    let mut looked = Instant::now();
    loop {
        // Findings that wait to be placed are placed as soon as nothing has arrived.
        let pause = if server.stale { Duration::ZERO } else { every };
        let mut next = match received.recv_timeout(pause) {
            Ok(event) => Some(event),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => Some(Event::Closed),
        };
        // What has arrived is taken together, so that fast typing is placed once.
        while let Some(event) = next {
            if let Some(status) = server.take(event)? {
                return Ok(status);
            }
            next = received.try_recv().ok();
        }
        if looked.elapsed() >= every {
            server.look();
            looked = Instant::now();
        }
        server.refresh()?;
    }
}

fn params_uri(params: &Value) -> &str {
    params["textDocument"]["uri"].as_str().unwrap_or_default()
}

fn number(value: &Value) -> u32 {
    value.as_u64().and_then(|n| u32::try_from(n).ok()).unwrap_or(0)
}

impl<W: Write> Server<W> {
    fn send(&mut self, message: Value) -> std::io::Result<()> {
        wire::write(&mut self.output, &message)
    }

    fn notify(&mut self, method: &str, params: Value) -> std::io::Result<()> {
        self.send(json!({"jsonrpc": "2.0", "method": method, "params": params}))
    }

    fn request(&mut self, method: &str, params: Value) -> std::io::Result<String> {
        self.requests += 1;
        let id = format!("chennai-{}", self.requests);
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))?;
        Ok(id)
    }

    /// Show `text` to the user. 1 is an error, 2 a warning and 3 information.
    fn say(&mut self, kind: u8, text: &str) -> std::io::Result<()> {
        let message = one_line(&format!("chennai: {text}"));
        self.notify("window/showMessage", json!({"type": kind, "message": message}))
    }

    fn log(&mut self, text: &str) -> std::io::Result<()> {
        let message = one_line(&format!("chennai: {text}"));
        self.notify("window/logMessage", json!({"type": 4, "message": message}))
    }

    fn take(&mut self, event: Event) -> std::io::Result<Option<i32>> {
        match event {
            Event::Closed => return Ok(Some(i32::from(!self.shut_down))),
            Event::Scanned(uri, outcome) => self.scanned(&uri, outcome)?,
            Event::In(Incoming::Unreadable(why)) => self.log(why)?,
            Event::In(Incoming::Message(message)) => {
                let method = message["method"].as_str().map(str::to_string);
                let params = &message["params"];
                match (method.as_deref(), message.get("id")) {
                    (Some("exit"), None) => return Ok(Some(i32::from(!self.shut_down))),
                    (Some(method), None) => self.notification(method, params)?,
                    (Some(method), Some(id)) => {
                        let reply = match self.answer(method, params)? {
                            Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
                            Err((code, message)) => {
                                json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
                            }
                        };
                        self.send(reply)?;
                    }
                    (None, Some(id)) => self.answered(id, &message)?,
                    (None, None) => {}
                }
            }
        }
        Ok(None)
    }

    fn notification(&mut self, method: &str, params: &Value) -> std::io::Result<()> {
        if !self.initialized {
            return Ok(());
        }
        match method {
            "initialized" => {
                for at in 0..self.projects.len() {
                    self.load(at)?;
                }
            }
            "textDocument/didOpen" => {
                let document = &params["textDocument"];
                let uri = params_uri(params).to_string();
                self.keep(uri, document["text"].as_str(), document["version"].as_i64());
            }
            "textDocument/didChange" => {
                // The whole text is asked for, so the last change has all of it.
                let changes = params["contentChanges"].as_array();
                let text = changes.and_then(|c| c.last()).filter(|c| c.get("range").is_none());
                let uri = params_uri(params).to_string();
                if let Some(text) = text.and_then(|c| c["text"].as_str())
                    && self.documents.contains_key(&uri)
                {
                    self.keep(uri, Some(text), params["textDocument"]["version"].as_i64());
                }
            }
            "textDocument/didClose" => {
                self.documents.remove(params_uri(params));
                self.stale = true;
            }
            "textDocument/didSave" | "workspace/didChangeWatchedFiles" => self.look(),
            "workspace/didChangeWorkspaceFolders" => {
                let uris = |key: &str| -> Vec<String> {
                    let folders = params["event"][key].as_array().into_iter().flatten();
                    folders.filter_map(|f| f["uri"].as_str().map(str::to_string)).collect()
                };
                for uri in uris("removed") {
                    self.projects.retain(|p| p.uri != uri.trim_end_matches('/'));
                }
                for uri in uris("added") {
                    let before = self.projects.len();
                    self.open(&uri);
                    if self.projects.len() > before {
                        self.load(before)?;
                    }
                }
                self.stale = true;
            }
            "window/workDoneProgress/cancel" => {
                if let Some((scan, _)) = &self.scan {
                    scan.stop();
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn load(&mut self, at: usize) -> std::io::Result<()> {
        let project = &mut self.projects[at];
        project.load();
        self.stale = true;
        let uri = project.uri.clone();
        let said = match &project.problem {
            Some(why) => Some((2, why.clone())),
            None if project.over > 0 => {
                Some((2, format!("{} findings of the report are not shown, which are too many.", project.over)))
            }
            None if project.held.is_empty() => Some((
                4,
                "no findings of a scan are here. The action \"chennai: Scan again\" runs one.".to_string(),
            )),
            None => None,
        };
        match said {
            Some((kind, text)) if self.said.get(&uri) != Some(&text) => {
                self.said.insert(uri, text.clone());
                if kind == 4 { self.log(&text)? } else { self.say(kind, &text)? }
            }
            Some(_) => {}
            None => drop(self.said.remove(&uri)),
        }
        Ok(())
    }

    /// Read what other programs have written since the last time.
    fn look(&mut self) {
        for at in 0..self.projects.len() {
            // A scan writes several files, and is read when it has ended.
            let scanning = self.scan.as_ref().is_some_and(|(_, uri)| *uri == self.projects[at].uri);
            if !scanning && self.projects[at].changed() && self.load(at).is_err() {
                return;
            }
        }
    }

    /// Place the findings in the code as it is, and send what differs from what the editor has.
    fn refresh(&mut self) -> std::io::Result<()> {
        if !std::mem::take(&mut self.stale) {
            return Ok(());
        }
        let mut now: BTreeMap<String, (Vec<Value>, Option<i64>)> = BTreeMap::new();
        let mut hidden = Vec::new();
        // The files of findings that wait, whose diagnostics the editor keeps until then.
        let mut waiting = BTreeSet::new();
        let until = Instant::now() + REFRESH;
        for at in 0..self.projects.len() {
            let open = overlay(&self.documents, &self.projects, at);
            let open: &Open = &|file| open.get(file).copied();
            let wait = self.projects[at].place(open, self.encoding, until);
            self.stale |= wait;
            let (project, documents) = (&self.projects[at], self.open_in(at));
            let uri_of = |file: &str| match documents.get(file) {
                Some((uri, document)) => (uri.to_string(), Some(document.version)),
                None => (project.uri_of(file), None),
            };
            for held in &project.held {
                if held.pending {
                    waiting.extend(project.file_of(&held.finding).map(|file| uri_of(&file).0));
                    continue;
                }
                let Some(shown) = held.shown.as_ref().filter(|_| !set_aside(&held.finding)) else { continue };
                let (uri, version) = uri_of(&shown.sink.file);
                let entry = now.entry(uri).or_insert_with(|| (Vec::new(), version));
                entry.0.push(show::diagnostic(project, held, shown));
            }
            if !wait {
                hidden.push((project.uri.clone(), project.hidden()));
            }
        }
        now.retain(|uri, _| !waiting.contains(uri));
        let gone: Vec<String> = self
            .published
            .keys()
            .filter(|u| !now.contains_key(*u) && !waiting.contains(*u))
            .cloned()
            .collect();
        for uri in gone {
            self.published.remove(&uri);
            self.notify("textDocument/publishDiagnostics", json!({"uri": uri, "diagnostics": []}))?;
        }
        for (uri, (diagnostics, version)) in now {
            let diagnostics = Value::from(diagnostics);
            if self.published.get(&uri) == Some(&diagnostics) {
                continue;
            }
            let mut params = json!({"uri": uri, "diagnostics": diagnostics});
            if let Some(version) = version {
                params["version"] = version.into();
            }
            self.published.insert(uri, diagnostics);
            self.notify("textDocument/publishDiagnostics", params)?;
        }
        for (uri, count) in hidden {
            let key = format!("hidden {uri}");
            let before: usize = self.said.get(&key).and_then(|n| n.parse().ok()).unwrap_or(0);
            self.said.insert(key, count.to_string());
            if count != before && count > 0 {
                self.log(&format!(
                    "{count} finding(s) are not shown, because their code has changed since the scan or their \
                     lines cannot be told apart. Scan again."
                ))?;
            }
        }
        Ok(())
    }

    fn answer(&mut self, method: &str, params: &Value) -> std::io::Result<Result<Value, (i64, String)>> {
        if method == "initialize" && !self.initialized {
            return Ok(Ok(self.initialize(params)));
        }
        if !self.initialized {
            return Ok(Err((-32002, "initialize comes first".into())));
        }
        if self.shut_down {
            return Ok(Err((-32600, "the server is shutting down".into())));
        }
        // A request after a change is answered about the code as it is after it.
        self.refresh()?;
        let result = match method {
            "shutdown" => {
                self.shut_down = true;
                self.scan = None;
                Value::Null
            }
            "textDocument/hover" => self.hover(params),
            "textDocument/codeAction" => self.code_actions(params),
            "workspace/executeCommand" => {
                self.execute(params)?;
                Value::Null
            }
            _ => return Ok(Err((-32601, one_line(&format!("unknown method {method}"))))),
        };
        Ok(Ok(result))
    }

    fn initialize(&mut self, params: &Value) -> Value {
        self.initialized = true;
        let capabilities = &params["capabilities"];
        let offered = |value: &Value, wanted: &str| value.as_array().is_some_and(|a| a.iter().any(|v| v == wanted));
        if offered(&capabilities["general"]["positionEncodings"], "utf-8") {
            self.encoding = Encoding::Utf8;
        }
        self.client = Client {
            markdown: offered(&capabilities["textDocument"]["hover"]["contentFormat"], "markdown"),
            progress: capabilities["window"]["workDoneProgress"].as_bool() == Some(true),
            asks: capabilities["window"]["showMessage"].is_object(),
        };
        let folders = params["workspaceFolders"].as_array().filter(|f| !f.is_empty());
        match folders {
            Some(folders) => folders.iter().filter_map(|f| f["uri"].as_str()).for_each(|uri| self.open(uri)),
            None => match (params["rootUri"].as_str(), params["rootPath"].as_str()) {
                (Some(uri), _) => self.open(uri),
                (None, Some(path)) => self.open(&wire::uri_of(path.as_ref())),
                (None, None) => {}
            },
        }
        json!({
            "capabilities": {
                "positionEncoding": self.encoding.name(),
                "textDocumentSync": {"openClose": true, "change": 1, "save": {}},
                "hoverProvider": true,
                "codeActionProvider": {"codeActionKinds": ["quickfix", "source"]},
                "executeCommandProvider": {"commands": show::COMMANDS},
                "workspace": {"workspaceFolders": {"supported": true, "changeNotifications": true}},
            },
            "serverInfo": {"name": "chennai", "version": env!("CARGO_PKG_VERSION")},
        })
    }

    fn hover(&self, params: &Value) -> Value {
        let Some((at, file)) = self.locate(params_uri(params)) else { return Value::Null };
        let open = overlay(&self.documents, &self.projects, at);
        let open: &Open = &|file| open.get(file).copied();
        let line = number(&params["position"]["line"]);
        show::hover(&self.projects[at], open, &file, line, self.client.markdown).unwrap_or(Value::Null)
    }

    fn code_actions(&self, params: &Value) -> Value {
        let Some((at, file)) = self.locate(params_uri(params)) else { return json!([]) };
        let range = &params["range"];
        let only: Vec<&str> =
            params["context"]["only"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        let (from, to) = (number(&range["start"]["line"]), number(&range["end"]["line"]));
        let project = &self.projects[at];
        let mut actions = show::actions(project, &file, from, to, &only, self.client.asks);
        let source = only.is_empty() || only.contains(&"source");
        let mut command = |title: &str, command: &str, arguments: Value| {
            actions.push(json!({"title": title, "kind": "source",
                "command": {"title": title, "command": command, "arguments": [arguments]}}));
        };
        if source {
            if !self.undo.is_empty() {
                command("chennai: Take back the last decision", show::TAKE_BACK, json!({}));
            }
            command("chennai: Scan again", show::SCAN, json!({"root": project.uri}));
        }
        actions.into()
    }
}
