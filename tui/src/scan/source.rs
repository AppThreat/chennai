//! The source text around a path, for what an analyzer does not say about it.

use super::graph::{Facts, Source};
use super::rules::{Input, Need, TO_NUMBER};
use crate::agent::proof::{FlowPath, FlowStep};
use crate::agent::shell::confine_path;
use crate::engine::Engine;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::rc::Rc;
use std::sync::{Arc, LazyLock, Mutex};

/// Larger files are not read.
const MAX_BYTES: u64 = 4 * 1024 * 1024;
/// The most lines that one statement has.
const MAX_STATEMENT: usize = 30;
/// The most of a line that is looked at. Longer lines are generated.
pub(super) const MAX_LINE: usize = 2000;
/// The most lines between two steps in one file that are searched for a check.
const MAX_REGION: usize = 200;
/// How far before a call a shell may be named.
const MAX_BEFORE: usize = 25;

/// The files of the project, read once.
pub struct Sources<'a> {
    pub(super) root: Option<&'a str>,
    files: HashMap<String, Rc<Vec<String>>>,
    /// The digests of whole files.
    digests: HashMap<String, String>,
    /// The digests of the files that are read as an editor holds them.
    given: HashMap<String, String>,
    /// The files with a carriage return that ends no line here and does in an editor.
    returns: BTreeSet<String>,
    /// The functions of the Go files of the project, for [`super::checks`].
    pub(super) project: super::checks::Project,
    /// The engine that has the atom of the project open, for what only the graph tells.
    pub(super) engine: Option<Arc<Mutex<Engine>>>,
}

/// What the code says along one path.
pub struct Around {
    /// The code of the steps, without the first.
    steps: Vec<String>,
    /// The places of `steps`.
    step_places: Vec<String>,
    /// The code of the first step and the line it is on.
    first_line: String,
    /// The lines that the steps are on.
    step_lines: Vec<String>,
    /// The statement of the call at the end of the path.
    statement: String,
    /// The lines of the same block before that statement.
    before: String,
    /// The lines between the ends of the path, with their places.
    between: Vec<(String, String)>,
    /// The names that the value has on its way.
    names: BTreeSet<String>,
    /// Whether the graph shows that a template of a page made what the statement calls.
    makes_markup: bool,
    /// The fixed texts that the statement uses by name.
    constants: String,
    /// The lines after the statement, when it only makes a value that has no effect yet.
    after: Vec<(String, String)>,
    /// Whether the file of the statement makes placeholders such as `$1`.
    numbers_placeholders: bool,
    /// Whether the graph shows fixed text before the value, and the name of a route as its
    /// source. None without a graph, where the text is read for it.
    graph: Option<(bool, bool)>,
}

/// The most lines after a statement that are searched for a check of what it made.
const MAX_AFTER: usize = 10;

impl<'a> Sources<'a> {
    pub fn new(root: Option<&'a str>) -> Self {
        Sources { root, files: HashMap::new(), digests: HashMap::new(), given: HashMap::new(), returns: BTreeSet::new(), project: Default::default(), engine: None }
    }

    /// Read `file` as `text`, which an editor holds and has not saved.
    pub(crate) fn set_text(&mut self, file: &str, text: &str) {
        self.note_returns(file, text);
        self.files.insert(file.to_string(), lines_of(text));
        // An editor takes away the mark that a file of Windows can begin with.
        let marked = !text.starts_with('\u{feff}') && self.begins_with_mark(file);
        let mark: &[u8] = if marked { "\u{feff}".as_bytes() } else { b"" };
        let digest = Sha256::new().chain_update(mark).chain_update(text.as_bytes()).finalize();
        self.given.insert(file.to_string(), digest.iter().map(|b| format!("{b:02x}")).collect());
    }

    fn begins_with_mark(&self, file: &str) -> bool {
        let path = || confine_path(Path::new(self.root?), file).ok().filter(|p| p.is_file());
        let mut head = [0; 3];
        let read = |p| std::io::Read::read_exact(&mut std::fs::File::open(p).ok()?, &mut head).ok();
        path().and_then(read).is_some() && head == [0xef, 0xbb, 0xbf]
    }

    fn note_returns(&mut self, file: &str, text: &str) {
        let bytes = text.as_bytes();
        match bytes.iter().enumerate().any(|(i, b)| *b == b'\r' && bytes.get(i + 1) != Some(&b'\n')) {
            true => self.returns.insert(file.to_string()),
            false => self.returns.remove(file),
        };
    }

    /// Whether an editor counts the lines of a file that was read in another way, since it takes a
    /// carriage return alone for the end of one.
    pub(crate) fn counts_differently(&self, file: &str) -> bool {
        self.returns.contains(file)
    }

    /// What tells one content of `file` from another: its lines, and for the text of an editor also
    /// what is beyond the part of them that is looked at.
    pub(crate) fn content(&mut self, file: &str) -> (Rc<Vec<String>>, Option<&String>) {
        let lines = self.lines(file);
        (lines, self.given.get(file))
    }

    /// The folder that the files are read in.
    pub fn root(&self) -> Option<&'a str> {
        self.root
    }

    /// The statement on one line of a file, as one text. Empty when the file cannot be read.
    pub fn statement_at(&mut self, file: &str, line: u32) -> String {
        let lines = self.lines(file);
        let (start, end) = statement(&lines, line as usize);
        lines[start..end].join("\n")
    }

    /// The lines around one line, with their numbers. None when the file cannot be read.
    pub fn excerpt(&mut self, file: &str, line: u32, around: u32) -> Vec<(u32, String)> {
        let lines = self.lines(file);
        let from = line.saturating_sub(around).max(1);
        let numbered = (from..=line.saturating_add(around)).filter_map(|n| Some((n, lines.get(n as usize - 1)?.clone())));
        if lines.len() < line as usize { Vec::new() } else { numbered.collect() }
    }

    /// The statement on one line without its comments, which say nothing about what the code does.
    pub fn code_at(&mut self, file: &str, line: u32) -> String {
        without_comments(&self.statement_at(file, line), file)
    }

    /// Text that changes whenever the statement on one line does. Where the statement may go on after
    /// what [`Sources::statement_at`] reads, it stands for the whole file.
    pub fn exact_statement(&mut self, file: &str, line: u32) -> String {
        let lines = self.lines(file);
        let (start, end) = statement(&lines, line as usize);
        let is_cut = end - start >= MAX_STATEMENT || lines[start..end].iter().any(|l| l.chars().count() >= MAX_LINE);
        if start < end && !is_cut {
            return lines[start..end].join("\n");
        }
        if let Some(digest) = self.given.get(file).or_else(|| self.digests.get(file)) {
            return digest.clone();
        }
        // Reading a pipe or a device may never end.
        let path = || confine_path(Path::new(self.root?), file).ok().filter(|p| p.is_file());
        let read = || std::fs::read(path()?).ok();
        let hex = |bytes: Vec<u8>| Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect();
        let digest: String = read().map(hex).unwrap_or_default();
        self.digests.insert(file.to_string(), digest.clone());
        digest
    }

    /// Whether a tool wrote the file, going by its name, the usual words at its start and, for a
    /// script, a source map that names what it was compiled from.
    pub fn is_generated(&mut self, file: &str) -> bool {
        const NAMES: [&str; 7] =
            [".min.js", ".pb.go", "_pb2.py", "_pb2_grpc.py", ".g.cs", ".Designer.cs", ".generated.cs"];
        if NAMES.iter().any(|n| file.ends_with(n)) {
            return true;
        }
        let lines = self.lines(file);
        lines.iter().take(10).any(|l| l.contains("@generated") || l.contains("DO NOT EDIT"))
            || self.is_compiled(file)
    }

    /// Whether a script ends with the name of a source map beside it, and the map names a source that
    /// is in the project. Without that source the script is all there is to read.
    fn is_compiled(&mut self, file: &str) -> bool {
        if ![".js", ".mjs", ".cjs"].iter().any(|e| file.ends_with(e)) {
            return false;
        }
        let lines = self.lines(file);
        let last = lines.iter().rev().find(|l| !l.trim().is_empty());
        let Some(map) = last.and_then(|l| l.trim().strip_prefix("//# sourceMappingURL=")) else { return false };
        // A map written into the script, or one somewhere else, is not looked at.
        if map.contains(['/', '\\', ':']) {
            return false;
        }
        let folder = Path::new(file).parent().unwrap_or(Path::new(""));
        let Some(root) = self.root.map(Path::new) else { return false };
        let read = || {
            let path = confine_path(root, folder.join(map).to_str()?).ok()?;
            let metadata = path.metadata().ok()?;
            if !metadata.is_file() || metadata.len() > MAX_BYTES {
                return None;
            }
            serde_json::from_slice::<serde_json::Value>(&std::fs::read(path).ok()?).ok()
        };
        let Some(json) = read() else { return false };
        let prefix = json["sourceRoot"].as_str().unwrap_or_default();
        let sources = json["sources"].as_array().into_iter().flatten().filter_map(serde_json::Value::as_str);
        let own = confine_path(root, file).ok();
        sources.take(100).any(|source| {
            let named = folder.join(prefix).join(source);
            let named = named.to_str().and_then(|n| confine_path(root, n).ok());
            named.is_some_and(|p| p.is_file() && Some(&p) != own.as_ref())
        })
    }

    /// The lines of a file inside the source root. None when it cannot be read.
    pub(crate) fn lines(&mut self, file: &str) -> Rc<Vec<String>> {
        if let Some(lines) = self.files.get(file) {
            return lines.clone();
        }
        let read = || {
            let path = confine_path(Path::new(self.root?), file).ok()?;
            let metadata = path.metadata().ok()?;
            if !metadata.is_file() || metadata.len() > MAX_BYTES {
                return None;
            }
            Some(String::from_utf8_lossy(&std::fs::read(path).ok()?).into_owned())
        };
        let text = read().unwrap_or_default();
        self.note_returns(file, &text);
        let lines = lines_of(&text);
        self.files.insert(file.to_string(), lines.clone());
        lines
    }

    /// Whether the packages that a script belongs to can hold a document database. Without a manifest, or
    /// with one that spreads the dependencies over workspaces, nobody knows.
    pub fn has_document_database(&mut self, file: &str) -> bool {
        const DATABASES: [&str; 8] = ["mongo", "nedb", "marsdb", "monk", "couch", "cosmos", "meteor", "prisma"];
        if ![".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".mts", ".cts"].iter().any(|e| file.ends_with(e)) {
            return true;
        }
        let has = |lines: &[String], words: &[&str]| lines.iter().any(|l| words.iter().any(|w| l.to_lowercase().contains(w)));
        let folders = file.match_indices('/').map(|(at, _)| &file[..=at]).chain([""]);
        let manifests: Vec<_> =
            folders.map(|folder| self.lines(&format!("{folder}package.json"))).filter(|l| !l.is_empty()).collect();
        manifests.is_empty()
            || manifests.iter().any(|m| has(m, &DATABASES) || has(m, &["\"workspaces\""]))
            || !self.lines("pnpm-workspace.yaml").is_empty()
            || self.lines(file).iter().any(|l| (l.contains("import") || l.contains("require(")) && has(std::slice::from_ref(l), &DATABASES))
    }

    /// The setting that the code on `line` depends on inside its function, as the condition that reads it.
    pub fn condition(&mut self, file: &str, line: u32) -> Option<String> {
        static CONDITION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[}\s]*(?:else\s+)?(?:if|elif|elsif|unless)\b(.*)").unwrap());
        // `if __name__ == "__main__"` or a look at the scheme is no choice of anybody.
        static SETTING: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"(?i)insecure|unsafe|verif|validat|ignore|allow|skip|reject|disable|self.?signed|trust|strict").unwrap());
        static FUNCTION: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^\s*(?:async\s+)?(?:def|func|function|class|fn|impl)\b|=>\s*\{\s*$").unwrap());
        let lines = self.lines(file);
        let at = (line as usize).checked_sub(1).filter(|i| *i < lines.len())?;
        let indent = |l: &str| l.len() - l.trim_start().len();
        let mut deep = indent(&lines[at]);
        for text in lines[..at].iter().rev().take(MAX_REGION).filter(|l| !l.trim().is_empty()) {
            if indent(text) >= deep {
                continue;
            }
            deep = indent(text);
            if let Some(condition) = CONDITION.captures(text).filter(|c| SETTING.is_match(&c[1])) {
                return Some(condition[1].trim().trim_end_matches(['{', ':']).trim().to_string());
            }
            if FUNCTION.is_match(text) {
                return None;
            }
        }
        None
    }

    /// Whether the pointer that `title` names is compared with NULL, in a way that keeps NULL from
    /// getting to `line`. Only the graph of an atom shows that.
    pub fn is_checked(&mut self, file: &str, line: Option<u32>, title: &str) -> bool {
        let name: String = title.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
        !name.is_empty() && line.is_some_and(|line| self.memory("null", file, line, &name).is_some())
    }

    /// The line of the check in C that rules out a memory error of one record.
    pub(super) fn memory(&mut self, kind: &str, file: &str, line: u32, name: &str) -> Option<u32> {
        let record = serde_json::json!({"kind": kind, "file": file, "line": line, "name": name});
        let engine = self.engine.as_ref()?;
        let args = serde_json::json!({"records": [record]});
        let reply: serde_json::Value = engine.lock().unwrap().request("guards", args).ok()?;
        reply["checks"][0].as_u64().and_then(|n| u32::try_from(n).ok())
    }

    pub fn around(&mut self, path: &FlowPath) -> Around {
        let last = path.steps.last().cloned().unwrap_or_default();
        let lines = self.lines(&last.file);
        let at = last.line.unwrap_or(0) as usize;
        let (start, end) = statement(&lines, at);
        let joined = |range: std::ops::Range<usize>| lines.get(range).unwrap_or(&[]).join("\n");

        let mut between = Vec::new();
        let files: BTreeSet<&str> = path.steps.iter().map(|s| s.file.as_str()).collect();
        for file in files {
            let numbers = || path.steps.iter().filter(|s| s.file == file).filter_map(|s| s.line);
            let (Some(from), Some(to)) = (numbers().min(), numbers().max()) else { continue };
            let to = if file == last.file { (to as usize).max(end) } else { to as usize };
            let text = self.lines(file);
            for n in (from as usize..=to).take(MAX_REGION) {
                if let Some(line) = n.checked_sub(1).and_then(|i| text.get(i)) {
                    between.push((format!("{file}:{n}"), line.clone()));
                }
            }
        }
        let line_of = |sources: &mut Self, s: &FlowStep| {
            let i = (s.line? as usize).checked_sub(1)?;
            sources.lines(&s.file).get(i).cloned()
        };
        let step_lines: Vec<String> = path.steps.iter().filter_map(|s| line_of(self, s)).collect();
        let mut names: BTreeSet<String> = path.steps.iter().filter_map(|s| name(&s.code)).collect();
        names.extend(step_lines.iter().filter_map(|l| assigned(l)));
        let first_line = path.steps.first().map_or(String::new(), |s| {
            format!("{}\n{}", s.code, line_of(self, s).unwrap_or_default())
        });
        let after = (end..lines.len().min(end + MAX_AFTER))
            .map(|i| (format!("{}:{}", last.file, i + 1), lines[i].clone()))
            .collect();
        let own = if start < end { joined(start..end) } else { last.code.clone() };
        Around {
            constants: constants(&lines, &own),
            steps: path.steps.iter().skip(1).map(|s| s.code.clone()).collect(),
            step_places: path
                .steps
                .iter()
                .skip(1)
                .map(|s| format!("{}:{}", s.file, s.line.unwrap_or(0)))
                .collect(),
            first_line,
            step_lines,
            statement: own,
            before: joined(block_start(&lines, start)..start),
            numbers_placeholders: lines.iter().any(|l| l.contains("$%d") || l.replace(' ', "").contains("$\"+strconv.Itoa(")),
            between,
            names,
            makes_markup: false,
            after,
            graph: None,
        }
    }
}

impl Around {
    /// What the graph says about one path, in the terms of [`Around::unmet`]. No file is read.
    pub fn of_graph(path: &FlowPath, facts: &Facts) -> Around {
        let codes: Vec<String> = path.steps.iter().skip(1).map(|s| s.code.clone()).collect();
        let mut names: BTreeSet<String> = path.steps.iter().filter_map(|s| name(&s.code)).collect();
        names.remove("");
        let statement = facts.sink.as_ref().map(|s| s.code.clone());
        let signature = facts.source.as_ref().map_or("", |s| &s.signature);
        let first = path.steps.first().map_or("", |s| &s.code);
        Around {
            steps: codes,
            step_places: Vec::new(),
            first_line: format!("{first}\n{signature}"),
            step_lines: Vec::new(),
            statement: statement.unwrap_or_else(|| path.steps.last().map_or(String::new(), |s| s.code.clone())),
            before: String::new(),
            between: Vec::new(),
            names,
            makes_markup: facts.makers.iter().any(|m| TEMPLATE.is_match(m)),
            constants: facts.literals.join("\n"),
            after: Vec::new(),
            numbers_placeholders: false,
            graph: Some((facts.fixed_start(), facts.is_route())),
        }
    }
}

/// [`Sources::confirm`] by the graph: whether a source of an atom is input. In Python the tags also
/// cover the parameters and fields of code that only looks like a handler.
pub fn confirm(first: &FlowStep, tags: &str, source: &Source) -> Input {
    static COMMAND: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\s*@[\w.]*\b(command|group|callback|option|argument)\b").unwrap());
    static REQUEST: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)\b(\w*request|req|session|websocket|event|message|environ)\b").unwrap());
    static FIELD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\w+(\.\w+)+$").unwrap());
    if !first.file.ends_with(".py") {
        return Input::Remote;
    }
    if !source.parameter {
        let odd = FIELD.is_match(first.code.trim()) && !REQUEST.is_match(&first.code);
        return if odd { Input::Field } else { Input::Remote };
    }
    if tags.contains("cli-source") || source.signature.contains("argparse.") {
        return Input::Local;
    }
    if source.annotations.iter().any(|a| COMMAND.is_match(a)) {
        return Input::Local;
    }
    let decorated = !source.annotations.is_empty();
    if decorated || REQUEST.is_match(&source.signature) { Input::Remote } else { Input::Parameter }
}

impl Sources<'_> {
    /// Whether a source that an atom has as input of a framework is one, for the input of a template,
    /// which has no graph around it.
    pub fn confirm(&mut self, first: &FlowStep, tags: &str) -> Input {
        static COMMAND: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^\s*@[\w.]*\b(command|group|callback|option|argument)\b").unwrap());
        static REQUEST: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"(?i)\b(\w*request|req|session|websocket|event|message|environ)\b").unwrap());
        static FIELD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\w+(\.\w+)+$").unwrap());
        if !first.file.ends_with(".py") {
            return Input::Remote;
        }
        let lines = self.lines(&first.file);
        let Some(at) = first.line.and_then(|n| (n as usize).checked_sub(1)).filter(|i| *i < lines.len()) else {
            return Input::Remote;
        };
        let line = lines[at].trim_start();
        let method = first.method.rsplit([':', '.']).find(|m| !m.is_empty()).unwrap_or("");
        // A step for a parameter has the function as its code.
        let is_parameter = first.code.starts_with(&format!("{method}(")) && !method.is_empty()
            || line.starts_with("def ")
            || line.starts_with("async def ");
        if !is_parameter {
            let odd = FIELD.is_match(first.code.trim()) && !REQUEST.is_match(&first.code);
            return if odd { Input::Field } else { Input::Remote };
        }
        let (_, end) = statement(&lines, at + 1);
        let signature = lines[at..end.max(at + 1)].join(" ");
        if tags.contains("cli-source") || signature.contains("argparse.") {
            return Input::Local;
        }
        let decorators = lines[..at].iter().rev().take(MAX_BEFORE).take_while(|l| !l.trim().is_empty());
        let mut decorated = false;
        for above in decorators {
            if COMMAND.is_match(above) {
                return Input::Local;
            }
            decorated |= above.trim_start().starts_with('@');
        }
        if decorated || REQUEST.is_match(&signature) { Input::Remote } else { Input::Parameter }
    }
}

/// The texts that `lines` give to names in `statement`, such as `const SHELL = "/bin/sh"`.
fn constants(lines: &[String], statement: &str) -> String {
    static TEXT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"^\s*(?:[\w<>\[\]?.]+\s+){0,4}\$?([A-Za-z_]\w*)(?:\s*:\s*[\w&' ]+)?\s*:?=\s*[rfbu@$]{0,2}("""|\x27\x27\x27|["'`])"#).unwrap()
    });
    const MAX_TEXT: usize = 200;
    let words: BTreeSet<&str> = statement.split(|c: char| !c.is_alphanumeric() && c != '_').collect();
    let mut found = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let Some(text) = TEXT.captures(line).filter(|c| words.contains(&c[1])) else { continue };
        found.push(line.as_str());
        let quote = &text[2];
        // Text over several lines ends at the same quote.
        if (quote.len() == 3 || quote == "`") && !line[text[0].len()..].contains(quote) {
            let rest = lines[i + 1..].iter().take(MAX_TEXT);
            for line in rest {
                found.push(line);
                if line.contains(quote) {
                    break;
                }
            }
        }
    }
    found.join("\n")
}

/// The arguments of the call `name` in `statement`.
fn arguments<'t>(statement: &'t str, name: &str) -> Vec<&'t str> {
    let last = name.rsplit(['.', ':', '/', '#', ' ', '>']).next().unwrap_or(name);
    let open = format!("{last}(");
    let Some(at) = statement.find(&open).filter(|_| !last.is_empty()) else { return Vec::new() };
    let text = &statement[at + open.len()..];
    let (mut found, mut from, mut deep, mut quote, mut escaped) = (Vec::new(), 0, 0, None, false);
    for (i, c) in text.char_indices() {
        match quote {
            Some(_) if escaped => escaped = false,
            Some(_) if c == '\\' => escaped = true,
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None => match c {
                '"' | '\'' | '`' => quote = Some(c),
                '(' | '[' | '{' => deep += 1,
                ')' | ']' | '}' if deep == 0 => {
                    found.push(text[from..i].trim());
                    return found;
                }
                ')' | ']' | '}' => deep -= 1,
                ',' if deep == 0 => {
                    found.push(text[from..i].trim());
                    from = i + 1;
                }
                _ => {}
            },
        }
    }
    found.push(text[from..].trim());
    found
}

/// Whether `code`, a call that starts with its name, is one conversion and nothing else.
fn is_whole_call(code: &str) -> bool {
    let end = code.rfind(')').unwrap_or(0);
    let mut deep = 0;
    for (i, c) in code.char_indices() {
        match c {
            '(' => deep += 1,
            ')' => deep -= 1,
            _ => continue,
        }
        if deep == 0 {
            return i == end && code[end + 1..].trim_matches([';', ',', ' ']).is_empty();
        }
    }
    false
}

/// The lines, counted from 0, of the statement that line `at`, counted from 1, belongs to.
fn statement(lines: &[String], at: usize) -> (usize, usize) {
    let Some(mut start) = at.checked_sub(1).filter(|i| *i < lines.len()) else { return (0, 0) };
    let continues = |i: usize| lines.get(i).is_some_and(|l| l.trim_start().starts_with('.'));
    while start > 0 && continues(start) && at - start < MAX_STATEMENT {
        start -= 1;
    }
    let mut end = start;
    let mut open = 0i32;
    while end < lines.len() && end - start < MAX_STATEMENT {
        open += depth(&lines[end]);
        end += 1;
        if end >= at && open <= 0 && !continues(end) {
            break;
        }
    }
    (start, end)
}

/// The lines of a file as they are looked at.
fn lines_of(text: &str) -> Rc<Vec<String>> {
    Rc::new(text.lines().map(|line| line.chars().take(MAX_LINE).collect()).collect())
}

/// The code of `text` from `file` without comments.
pub fn without_comments(text: &str, file: &str) -> String {
    let extension = file.rsplit('.').next().unwrap_or("");
    let hash = matches!(extension, "py" | "pyi" | "rb" | "php" | "sh");
    let slash = !matches!(extension, "py" | "pyi" | "rb" | "sh");
    let chars: Vec<char> = text.chars().collect();
    let next = |i: usize| chars.get(i).copied().unwrap_or('\n');
    let (mut out, mut i) = (String::with_capacity(text.len()), 0);
    // The quote of the text that `i` is in, and how many of them end it.
    let mut quote: Option<(char, usize)> = None;
    while i < chars.len() {
        let c = chars[i];
        let run = |q: char| (i..i + 3).take_while(|j| next(*j) == q).count();
        let mut width = 1;
        match quote {
            _ if c == '\\' => width = 2,
            Some((q, n)) if c == q && run(q) >= n => {
                quote = None;
                width = n;
            }
            // Text in single quotes ends with its line, so this one was no text.
            Some((q, 1)) if c == '\n' && q != '`' => quote = None,
            Some(_) => {}
            None if matches!(c, '"' | '\'' | '`') => {
                width = if c != '`' && run(c) == 3 { 3 } else { 1 };
                quote = Some((c, width));
            }
            None if hash && c == '#' && next(i + 1) != '[' || slash && c == '/' && next(i + 1) == '/' => {
                while next(i) != '\n' {
                    i += 1;
                }
                continue;
            }
            None if slash && c == '/' && next(i + 1) == '*' => {
                i += 2;
                while i < chars.len() && !(chars[i] == '*' && next(i + 1) == '/') {
                    i += 1;
                }
                i += 2;
                out.push(' ');
                continue;
            }
            None => {}
        }
        out.extend(chars[i..chars.len().min(i + width)].iter());
        i += width;
    }
    out
}

/// The brackets that a line opens, less those it closes. Text in quotes does not count.
fn depth(line: &str) -> i32 {
    let (mut open, mut quote, mut escaped) = (0, None, false);
    for c in line.chars() {
        match quote {
            Some(_) if escaped => escaped = false,
            Some(_) if c == '\\' => escaped = true,
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None => match c {
                '"' | '\'' | '`' => quote = Some(c),
                '(' | '[' => open += 1,
                ')' | ']' => open -= 1,
                _ => {}
            },
        }
    }
    open
}

/// The first line before `start` that is in the same block or deeper.
fn block_start(lines: &[String], start: usize) -> usize {
    let indent = |l: &str| l.len() - l.trim_start().len();
    let Some(own) = lines.get(start).map(|l| indent(l)) else { return start };
    let mut first = start;
    while first > 0 && start - first < MAX_BEFORE {
        let line = &lines[first - 1];
        if !line.trim().is_empty() && indent(line) < own {
            break;
        }
        first -= 1;
    }
    first
}

/// The name that a line gives a value: `path` in `const path = join(a, b)`.
fn assigned(line: &str) -> Option<String> {
    static ASSIGNED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^\s*(?:(?:[\w<>\[\]?.]+)\s+){0,3}\$?([A-Za-z_]\w*)(?:\s*,\s*\w+)*(?:\s*:\s*[\w<>?.&]+)?\s*:?=(?:[^=>]|$)").unwrap()
    });
    ASSIGNED.captures(line).map(|c| c[1].to_string())
}

/// The value of `x = value`, or all of `code` when it gives no name a value.
fn value(code: &str) -> &str {
    static NAMED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[\w$ ]+? :?= ").unwrap());
    let code = code.trim();
    NAMED.find(code).map_or(code, |m| &code[m.end()..])
}

/// The name in a step that is nothing but a name, or that gives a name a value.
fn name(code: &str) -> Option<String> {
    let code = code.split_once(" = ").map_or(code, |(name, _)| name);
    let code = code.rsplit(' ').next().unwrap_or(code).trim_start_matches('$');
    static NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z_]\w*$").unwrap());
    static COMMON: &[&str] = &["request", "req", "res", "response", "args", "this", "self", "ctx", "context", "return"];
    let code = code.trim();
    (NAME.is_match(code) && !COMMON.contains(&code) && !code.starts_with("tmp")).then(|| code.to_string())
}

fn matches(pattern: &'static LazyLock<Regex>, texts: &[&String]) -> bool {
    texts.iter().any(|t| pattern.is_match(t))
}

static SHELL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)["'](/[\w/]*/)?((ba|z|da|k|a)?sh|cmd(\.exe)?|powershell(\.exe)?|pwsh)["' ]"#).unwrap()
});
/// A call of Entity Framework whose text is fixed, has numbered placeholders and gets the values beside it.
static BOUND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\b(FromSqlRaw|FromSql|SqlQueryRaw|ExecuteSqlRaw(Async)?|ExecuteSqlCommand(Async)?)\s*(<[^>]*>)?\(\s*@?"[^"]*\{\d+\}[^"]*"\s*,"#)
        .unwrap()
});
/// A statement that starts a program and names it.
static PROGRAM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(Command::new|exec\.Command|exec\.CommandContext\([^,"']+,\s*|Process\.Start|ProcessStartInfo|ProcessBuilder|\.exec)\(?["']"#).unwrap()
});
/// A call that turns a template of a page into a function, or fills one in.
static TEMPLATE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b([Pp]ug|[Jj]ade|ejs|[Hh]andlebars|hbs|[Nn]unjucks|[Mm]ustache)\.(compile|compileFile|render)\(").unwrap()
});
static HTML: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)</?(html|head|body|div|span|p|h[1-6]|a|b|i|script|style|img|table|tr|td|th|ul|ol|li|title|pre|form|input|button|br|strong|em|svg|iframe|section|label|option|select|textarea)\b",
    )
    .unwrap()
});
static UNESCAPED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\|\s*safe\b|autoescape\s+false|autoescape\s*=\s*False|Markup\(").unwrap());
/// Text that starts with a host and a `/`, or with one `/`, and goes on with a value.
static FIXED_START: LazyLock<Regex> = LazyLock::new(|| {
    // `~/` starts a path of the application in ASP.NET.
    let start = r"https?://[\w.-]+(:\d+)?/|(?:redirect:)?/\w|~/\w";
    Regex::new(&format!(r#"(^|[^+\s])\s*[fbru$@]{{0,2}}["'`]({start})[^"'`]*(["'`]\s*[+%.]|[{{%])"#)).unwrap()
});

/// A condition with a function of the project that checks a value, going by its name.
static OWN_CHECK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:if|unless|assert|while)\b.*?\b((?i:(?:is|check|validate|verify|ensure|has|in)_?(?:\w*_?)?(?:safe|valid|allowed|permitted|trusted|white_?list(?:ed)?|allow_?list(?:ed)?|url|uri|host|domain|path)|_*allow(?:ed)?_?redirect))\s*\(").unwrap()
});

/// The path of the request in Python. Express matches a route such as `*` with `//host` too, so there the
/// path can name another host.
static OWN_PATH: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:self\.)?request\.path$").unwrap());
/// A part of that path, as code that removes a slash makes it, often before any route is matched.
static CUT_PATH: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"request\.path(?:\[|\.\w*(?:strip|replace|remove))").unwrap());

/// A header that names the target of a redirect.
static LOCATION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)["']\s*(location|refresh)\b"#).unwrap());
/// One that names the host itself, or a path of this site.
static FIXED_TARGET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)["']\s*location:\s*(https?://[\w.-]+(:\d+)?/|/?[\w.-]+(\.php|/|\?))"#).unwrap()
});
/// Input that a framework parses into objects and lists.
static OBJECT_INPUT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\.body\b|\.query\b|\breq(uest)?\.(json|data)\b|get_json\(|json\.loads\(|\$_(GET|POST|REQUEST|COOKIE)\b|\$request|RequestBody")
        .unwrap()
});

impl Around {
    /// The first of `settings` between the ends of the path, with its place.
    pub fn setting(&self, settings: &[&str]) -> Option<(String, String)> {
        let has = |line: &str| settings.iter().find(|s| line.contains(**s)).map(|s| s.to_string());
        self.between.iter().find_map(|(place, line)| Some((has(line)?, place.clone())))
    }

    /// Why the path does not have what the rule needs.
    pub fn unmet(&self, need: Need, argument: Option<&(i64, Option<String>)>, call: &str) -> Option<String> {
        let code: Vec<&String> = self.steps.iter().chain([&self.statement]).collect();
        let written: Vec<&String> = code.iter().copied().chain(&self.step_lines).collect();
        let reason = match need {
            Need::Nothing => return None,
            Need::Unclear(why) => why,
            Need::Shell => {
                let last = call.rsplit(['.', ':']).next().unwrap_or(call);
                // `Runtime.exec` splits its text into a program and arguments.
                // The context of Go comes before the program, and what `start` belongs to is no program.
                let first = if last == "CommandContext" { 1 } else { 0 };
                let program = matches!(last, "new" | "exec")
                    || (last != "start" && argument.is_some_and(|a| a.0 == first));
                let named = PROGRAM.is_match(&self.statement);
                let shell = |text: &str| SHELL.is_match(text);
                if program
                    || shell(&self.statement)
                    || (!named && (shell(&self.before) || shell(&self.constants)))
                {
                    return None;
                }
                if named {
                    "the value is an argument of a program that is started without a shell"
                } else {
                    "no shell is named near the call, so the value is probably an argument of another program"
                }
            }
            Need::Html if self.makes_markup || matches(&HTML, &written) => return None,
            Need::Html => "no markup is written on the path, so the answer may be data",
            Need::Unescaped if matches(&UNESCAPED, &written) || UNESCAPED.is_match(&self.constants) => {
                return None;
            }
            Need::Unescaped if written.iter().any(|t| t.contains("{{")) || self.constants.contains("{{") => {
                "the template escapes the value"
            }
            Need::Unescaped => "the template was not found, so it is not known whether it escapes the value",
            Need::Document => return self.no_document(call).map(String::from),
            Need::LocationHeader if !LOCATION.is_match(&self.statement) => "the header does not name a target",
            Need::LocationHeader if !FIXED_TARGET.is_match(&self.statement) => return None,
            Need::Statement if !(self.numbers_placeholders && self.statement.contains("...)")) || self.is_in_text() => {
                return None;
            }
            Need::Statement => "the statement gets its values separately, for placeholders that the program numbers",
            Need::Bound if !BOUND.is_match(&self.statement) => return None,
            Need::Bound => "the statement gets its values separately, for numbered placeholders in a fixed text",
            Need::Curl if !self.statement.contains("CURLOPT_URL") => "another option than the address is set",
            Need::Curl | Need::FreeStart if self.is_own_path(&written) => {
                "the value is the path of the request, which names a host only where a route takes any path"
            }
            Need::FreeStart if self.is_route(call) => "the program makes the address from the name of a route",
            Need::Curl if !self.has_fixed_start(call) => return None,
            Need::FreeStart if !self.has_fixed_start(call) => return None,
            Need::FreeStart | Need::LocationHeader | Need::Curl => "fixed text comes before the value, so it does not choose the host",
        };
        Some(reason.to_string())
    }

    /// Whether the value is the unchanged path of the request.
    fn is_own_path(&self, written: &[&String]) -> bool {
        let mut codes = self.steps.iter().map(String::as_str).chain(self.first_line.lines().next());
        codes.any(|s| OWN_PATH.is_match(s)) && !written.iter().any(|t| CUT_PATH.is_match(t))
    }

    /// Whether Go code near the call puts input, or a name that holds it, into a text.
    fn is_in_text(&self) -> bool {
        static INPUT: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"\.(?:FormValue|PostFormValue|PathValue|Query|Param|Vars|Cookie)\(|\.Header\.Get\(").unwrap());
        static TEXT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"Sprintf\((.*)|["`]\s*\+(.*)"#).unwrap());
        let near = self.before.lines().chain(self.statement.lines()).chain(self.between.iter().map(|(_, l)| l.as_str()));
        near.filter_map(|l| TEXT.captures(l)).any(|c| {
            let added = c.get(1).or(c.get(2)).map_or("", |m| m.as_str());
            INPUT.is_match(added)
                || added.split([',', '+']).any(|a| self.names.contains(a.trim().trim_end_matches(')').trim()))
        })
    }

    /// Why the value cannot change the structure of a query of a document database.
    fn no_document(&self, call: &str) -> Option<&'static str> {
        const CODE: [&str; 3] = ["$where", "$function", "$accumulator"];
        let written = [&self.statement, &self.constants];
        if CODE.iter().any(|w| written.iter().any(|t| t.contains(w)) || self.steps.iter().any(|s| s.contains(w))) {
            return None;
        }
        let first = arguments(&self.statement, call).first().copied().unwrap_or("").to_string();
        // The methods of lists have the same names.
        if !first.starts_with('[') && first.contains("=>") || first.starts_with("function") || first.starts_with("lambda") {
            return Some("the call looks something up in a list");
        }
        if first.contains("where") {
            return Some("the call is one of an SQL mapper, which binds the value");
        }
        // A mapper gets the new values of the object that the call belongs to.
        let last = call.rsplit(['.', '>', ' ']).next().unwrap_or(call);
        if last.starts_with("update") && arguments(&self.statement, call).len() < 2 {
            return Some("the call has no filter, only new values");
        }
        let is_query = first.starts_with(['{', '[']) || self.statement.to_lowercase().contains("collection");
        if !is_query {
            return Some("the call does not look like a query of a document database");
        }
        let text = |s: &String| {
            ["String(", ".toString()", "str(", "ObjectId(", "`", "(string)", "strval("].iter().any(|w| s.contains(w))
        };
        let last = format!("{}(", call.rsplit(['.', '>', ' ']).next().unwrap_or(call));
        if text(&first) || self.steps.iter().any(|s| !s.contains(&last) && text(s)) {
            return Some("the value is made a text before it gets into the query");
        }
        // Only parsed bodies and queries can hold an object where a text is expected.
        let sources = [&self.first_line];
        let has_object = |t: &&String| OBJECT_INPUT.is_match(t);
        (!sources.iter().any(has_object)).then_some("the input is a text there and cannot be an operator")
    }

    /// The call that the value should come out of, where the path only shows that it went into the whole
    /// object: analyzers that do not tell fields apart take every method for tainted from there on.
    pub fn leaves_object(&self) -> Option<String> {
        // `self.a.b(` reads a field, and a method without arguments probably returns one.
        static METHOD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:self\.|this\.|\$this->)\w+\(\s*[^)\s]").unwrap());
        let is_object = |s: &String| matches!(s.trim(), "self" | "this" | "$this");
        let last = self.steps.iter().rposition(is_object)?;
        let next = self.steps[last + 1..].iter().find(|s| METHOD.is_match(s))?;
        let names: BTreeSet<String> = self.steps.iter().filter_map(|s| name(s)).collect();
        let words = |text: &str| text.split(|c: char| !c.is_alphanumeric() && c != '_').any(|w| names.contains(w));
        // A field that is read after that can hold the value.
        let reads = self.steps[last + 1..].iter().any(|s| {
            let field = ["self.", "this.", "$this->"].iter().find_map(|o| s.strip_prefix(o));
            field.is_some_and(|f| !METHOD.is_match(s) || f.split('(').next().is_some_and(|f| f.contains(['.', '>'])))
        });
        let (_, rest) = next.split_once('(')?;
        (!reads && !words(rest)).then(|| next.split('(').next().unwrap_or(next).to_string())
    }

    /// Whether the framework makes the address from the name of a route, which has no host.
    fn is_route(&self, call: &str) -> bool {
        static ROUTE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"^(?:return\s+)?(?:(?:reverse|reverse_lazy|url_for|route)|(?:[\w$]+(?:->|\.))*url->to)\(").unwrap()
        });
        let is_route = |code: &str| ROUTE.is_match(value(code));
        if self.graph.is_some_and(|(_, route)| route) {
            return true;
        }
        if self.steps.iter().any(|s| is_route(s)) || arguments(&self.statement, call).first().is_some_and(|a| is_route(a)) {
            return true;
        }
        // `url = reverse(...)` and then `url += query`, with no other value in between.
        let lines = || self.between.iter().map(|(_, l)| l.trim());
        self.names.iter().any(|name| {
            let mut given = lines().filter(|l| assigned(l).as_ref() == Some(name)).peekable();
            given.peek().is_some() && given.all(is_route) && lines().any(|l| l.starts_with(&format!("{name} +=")))
        })
    }

    /// Whether the value comes after a `?` in a text, so that it is part of the query.
    fn is_in_query(&self, code: &str) -> bool {
        static QUERY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"["'`]\?[\w=&%-]*["'`]\s*[+.]"#).unwrap());
        let has = |text: &str| text.split(|c: char| !c.is_alphanumeric() && c != '_').any(|w| self.names.contains(w));
        QUERY.find(code).is_some_and(|m| has(&code[m.end()..]) && !has(&code[..m.start()]))
    }

    /// Whether fixed text comes before the value in the argument that has it, or where it is made.
    fn has_fixed_start(&self, call: &str) -> bool {
        if let Some((fixed, _)) = self.graph {
            return fixed;
        }
        let last = format!("{}(", call.rsplit(['.', ':', '/', '#', ' ', '>']).next().unwrap_or(call));
        // The code of the call itself has its other arguments too.
        if self.steps.iter().any(|s| !s.contains(&last) && (FIXED_START.is_match(s) || self.is_in_query(s))) {
            return true;
        }
        let arguments = arguments(&self.statement, call);
        if arguments.is_empty() {
            return FIXED_START.is_match(&self.statement);
        }
        let has_value = |text: &&&str| {
            text.split(|c: char| !c.is_alphanumeric() && c != '_').any(|w| self.names.contains(w))
        };
        // The first argument is the address when no name tells which one has the value.
        let with_value = arguments.iter().find(has_value).or(arguments.first());
        with_value.is_some_and(|a| FIXED_START.is_match(a))
    }

    /// The first check or conversion on the path, and its place.
    pub fn check(&self, checks: &[&str], call: &str) -> Option<(String, String)> {
        // The result of the conversion goes on: `int(x)` or `n = int(x)`.
        let on_lines = self.between.iter().filter(|(_, l)| assigned(l).is_some_and(|n| self.names.contains(&n)));
        for code in self.steps.iter().chain(on_lines.map(|(_, line)| line)) {
            let converts = |n: &&&str| value(code).strip_prefix(**n).is_some_and(|v| v.starts_with('(') && is_whole_call(v));
            if let Some(number) = TO_NUMBER.iter().find(converts) {
                return Some((number.to_string(), "it makes a number".into()));
            }
        }
        // A step that is the call of a check: the value goes through it.
        for (code, place) in self.steps.iter().zip(&self.step_places) {
            let Some((callee, _)) = value(code).split_once('(') else { continue };
            let callee = format!("{callee}(");
            if let Some(check) = checks.iter().find(|c| callee.ends_with(**c) && holds(&callee, c)) {
                return Some((check.trim_matches(['.', '(']).to_string(), place.clone()));
            }
        }
        // A `File` that is made from a path is often checked before it is opened.
        let made = assigned(self.statement.lines().next().unwrap_or(""));
        let made = made.filter(|_| call.ends_with("File") || call.ends_with("<init>"));
        let uses = |line: &str| {
            let words = |w: &str| Some(w) == made.as_deref();
            line.split(|c: char| !c.is_alphanumeric() && c != '_').any(words)
        };
        let after = self.after.iter().filter(|(_, line)| uses(line));
        let own = |line: &str| {
            line.split(|c: char| !c.is_alphanumeric() && c != '_').any(|word| self.names.contains(word))
        };
        for (place, line) in self.between.iter().filter(|(_, line)| own(line)).chain(after) {
            if let Some(check) = checks.iter().find(|c| holds(line, c)) {
                return Some((check.trim_matches(['.', '(']).to_string(), place.clone()));
            }
            if let Some(check) = OWN_CHECK.captures(line) {
                return Some((check[1].to_string(), place.clone()));
            }
        }
        None
    }
}

/// Whether `line` has the call `check`, and not only one whose name ends the same.
pub(super) fn holds(line: &str, check: &str) -> bool {
    line.match_indices(check).any(|(at, _)| {
        !check.starts_with(|c: char| c.is_alphanumeric())
            || !line[..at].ends_with(|c: char| c.is_alphanumeric())
    })
}
