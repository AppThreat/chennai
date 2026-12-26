//! For Go, which has no graph: whether the values of a call were checked, or made by the program,
//! before they get there, also when that happens in another function of the project.
//!
//! The arguments of the call are followed back through assignments, through functions of the project
//! and, for a parameter, through every caller. Each value on the way has to be proven: a literal, a
//! number, an entry of a fixed table, or a value that a condition checks. Anything that is not
//! understood leaves the call as it is, so a finding is only taken away when the whole way back is
//! known. A check that only logs, one of another value, one after the use and a list of what is
//! forbidden prove nothing. For the languages of an atom the graph is asked instead.

use super::files;
use super::source::{MAX_LINE, Sources};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::rc::Rc;
use std::sync::LazyLock;

/// The most functions that a value is followed through.
const MAX_DEPTH: usize = 6;
/// The most expressions that are looked at for one call.
const MAX_STEPS: usize = 300;
/// Projects with more files or more code than this are not searched for functions.
const MAX_FILES: usize = 4000;
const MAX_CODE: usize = 48 * 1024 * 1024;
/// The most checks that the reason names.
const MAX_NOTES: usize = 4;

/// What a value may do at the call, which decides what proves it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Class {
    /// It names where a browser or a request goes.
    Address,
    /// It names a file.
    Path,
    /// It becomes part of a command, a query or markup.
    Text,
}

/// The class of a rule, or None where a check of the value says nothing.
pub fn class(rule: &str) -> Option<Class> {
    Some(match rule {
        "open-redirect" | "ssrf" => Class::Address,
        "path-traversal" | "file-inclusion" => Class::Path,
        "command-injection" | "sql-injection" | "code-injection" | "cross-site-scripting" | "ldap-injection"
        | "xpath-injection" | "jndi-injection" | "template-injection" => Class::Text,
        _ => return None,
    })
}

/// A file with its lines, and the same lines without comments and with the content of texts blanked,
/// so that no word in them looks like code. Both have the same length line by line.
struct Code {
    lines: Rc<Vec<String>>,
    bare: Vec<String>,
    /// Whether a line starts inside a text.
    quoted: Vec<bool>,
    /// The brackets that are open where each line starts.
    open: Vec<i32>,
    /// The braces that are open where each line starts, and the fewest on the way through it.
    braces: Vec<(i32, i32)>,
}

/// Blank the comments and the content of texts.
fn mask(lines: &[String]) -> (Vec<String>, Vec<bool>) {
    // The quote that is open, or a comment over several lines.
    let mut quote: Option<u8> = None;
    let mut comment = false;
    let mut out = Vec::with_capacity(lines.len());
    let mut inside = Vec::with_capacity(lines.len());
    for line in lines {
        inside.push(quote.is_some());
        let bytes = line.as_bytes();
        let mut bare = bytes.to_vec();
        let at = |i: usize| bytes.get(i).copied().unwrap_or(0);
        let mut i = 0;
        while i < bytes.len() {
            let c = bytes[i];
            if comment {
                bare[i] = b' ';
                if c == b'*' && at(i + 1) == b'/' {
                    bare[i + 1] = b' ';
                    comment = false;
                    i += 1;
                }
            } else if let Some(q) = quote {
                if c == b'\\' {
                    bare[i] = b'_';
                    if i + 1 < bytes.len() {
                        bare[i + 1] = b'_';
                    }
                    i += 1;
                } else if c == q {
                    quote = None;
                } else {
                    bare[i] = b'_';
                }
            } else if matches!(c, b'"' | b'\'' | b'`') {
                quote = Some(c);
            } else if c == b'/' && at(i + 1) == b'/' {
                bare[i..].fill(b' ');
                break;
            } else if c == b'/' && at(i + 1) == b'*' {
                bare[i] = b' ';
                bare[i + 1] = b' ';
                comment = true;
                i += 1;
            }
            i += 1;
        }
        // Only texts in backquotes go on in the next line.
        if quote.is_some_and(|q| q != b'`') {
            quote = None;
        }
        out.push(String::from_utf8_lossy(&bare).into_owned());
    }
    (out, inside)
}

impl Code {
    fn new(lines: Rc<Vec<String>>) -> Code {
        let (bare, quoted) = mask(&lines);
        let mut depth = 0;
        let open = bare
            .iter()
            .map(|line| {
                let before = depth;
                for c in line.bytes() {
                    match c {
                        b'(' | b'[' => depth += 1,
                        b')' | b']' => depth -= 1,
                        _ => {}
                    }
                }
                depth = depth.max(0);
                before
            })
            .collect();
        let mut depth = 0;
        let count = |line: &String| {
            let start = depth;
            let mut least = depth;
            for c in line.bytes() {
                depth += i32::from(c == b'{') - i32::from(c == b'}');
                least = least.min(depth);
            }
            (start, least)
        };
        let braces = bare.iter().map(count).collect();
        Code { lines, bare, quoted, open, braces }
    }

    /// Whether no block that is open at the start of line `from` ends before the code of line `to`, and no
    /// other case of a `switch` starts.
    fn stays(&self, from: usize, to: usize) -> bool {
        static CASE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*(?:case\b|default\s*:)").unwrap());
        let deep = self.braces[from].0;
        let ends = self.bare[to].trim_start().bytes().take_while(|c| *c == b'}').count() as i32;
        (from..to).all(|i| self.braces[i].1 >= deep)
            && self.braces[to].0 - ends >= deep
            && !(from + 1..=to).any(|i| CASE.is_match(&self.bare[i]))
    }

    /// Whether line `at` is the one statement of a condition or a loop that has no braces.
    fn is_alone(&self, at: usize) -> bool {
        static HEAD: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^[\s}]*(?:else\s*)?(?:(?:if|for)\b.*\)|else)\s*$").unwrap());
        let Some(before) = (0..at).rev().find(|i| !self.is_blank(*i) && !self.lines[*i].starts_with('#')) else { return false };
        let start = self.start_of(before);
        HEAD.is_match(&self.bare[start..=before].join(" "))
    }

    /// Whether line `to` is in the block of the condition whose statement is on lines `at..end`.
    fn is_in_block(&self, at: usize, end: usize, body: &Text, to: usize) -> bool {
        let first = (end..=to).find(|i| !self.is_blank(*i));
        let on_next = first.filter(|i| body.bare.is_empty() && self.bare[*i].trim() == "{");
        if !body.bare.starts_with('{') && on_next.is_none() {
            return body.bare.is_empty() && first == Some(to);
        }
        let from = on_next.map_or(end, |i| i + 1);
        from <= to && self.braces[from].0 > self.braces[at].1 && self.stays(from, to)
    }

    /// Whether only the start of the line was read.
    fn is_cut(&self, at: usize) -> bool {
        self.lines[at].len() >= MAX_LINE
    }

    fn indent(&self, at: usize) -> usize {
        let line = &self.lines[at];
        line.len() - line.trim_start().len()
    }

    /// Whether a line holds no code, or goes on with a text, so that its indentation means nothing.
    fn is_blank(&self, at: usize) -> bool {
        self.quoted[at] || self.bare[at].trim().is_empty()
    }

    /// The statement that starts on line `at`, and its blanked form. `braces` counts `{` as open too.
    fn statement(&self, at: usize, braces: bool) -> (Text, usize) {
        let (mut text, mut depth, mut end) = (Text::default(), 0i32, at);
        while end < self.lines.len() && end - at < 40 {
            let bare = &self.bare[end];
            for c in bare.bytes() {
                match c {
                    b'(' | b'[' => depth += 1,
                    b')' | b']' => depth -= 1,
                    b'{' if braces => depth += 1,
                    b'}' if braces => depth -= 1,
                    _ => {}
                }
            }
            if end > at {
                text.push(" ", " ");
            }
            text.push(&self.lines[end][..bare.len().min(self.lines[end].len())], bare);
            end += 1;
            let tail = bare.trim_end();
            let goes_on = [" =", "+", " .", "&&", "||", "\\", "?"].iter().any(|e| tail.ends_with(e))
                || self.bare.get(end).is_some_and(|l| {
                    let next = l.trim_start();
                    [".", "+ ", "&&", "||", "?", "or ", "and "].iter().any(|s| next.starts_with(s))
                });
            if depth <= 0 && !goes_on {
                break;
            }
        }
        (text.trim(), end)
    }

    /// The first line of the statement that line `at` is part of.
    fn start_of(&self, mut at: usize) -> usize {
        let from = at;
        while at > 0 && from - at < 30 && (self.open[at] > 0 || self.bare[at].trim_start().starts_with('.')) {
            at -= 1;
        }
        at
    }
}

/// A piece of code with its blanked form, which has the same length.
#[derive(Default, Clone)]
struct Text {
    code: String,
    bare: String,
}

impl Text {
    fn push(&mut self, code: &str, bare: &str) {
        let n = code.len().min(bare.len());
        // Both forms have to stay as long as each other.
        if code.is_char_boundary(n) && bare.is_char_boundary(n) {
            self.code.push_str(&code[..n]);
            self.bare.push_str(&bare[..n]);
        }
    }

    fn part(&self, from: usize, to: usize) -> Text {
        match (self.code.get(from..to), self.bare.get(from..to)) {
            (Some(code), Some(bare)) => Text { code: code.to_string(), bare: bare.to_string() }.trim(),
            _ => Text::default(),
        }
    }

    fn trim(&self) -> Text {
        let from = self.bare.len() - self.bare.trim_start().len();
        let to = self.bare.trim_end().len().max(from);
        match (self.code.get(from..to), self.bare.get(from..to)) {
            (Some(code), Some(bare)) => Text { code: code.to_string(), bare: bare.to_string() },
            _ => Text::default(),
        }
    }

    /// Without brackets around all of it.
    fn unwrap_brackets(mut self) -> Text {
        while self.bare.starts_with('(') && closing(&self.bare, 0) == Some(self.bare.len() - 1) {
            self = self.part(1, self.bare.len() - 1);
        }
        self
    }

    /// The parts between the separators that are in no brackets.
    fn split(&self, separators: &[&str]) -> Vec<Text> {
        let (mut depth, mut from, mut i, mut found) = (0i32, 0, 0, Vec::new());
        let bytes = self.bare.as_bytes();
        while i < bytes.len() {
            match bytes[i] {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth -= 1,
                _ if depth == 0 => {
                    if let Some(s) = separators.iter().find(|s| bytes[i..].starts_with(s.as_bytes())) {
                        found.push(self.part(from, i));
                        i += s.len();
                        from = i;
                        continue;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        found.push(self.part(from, self.bare.len()));
        found
    }

    fn squeezed(&self) -> String {
        self.code.chars().filter(|c| !c.is_whitespace()).collect()
    }
}

/// The bracket that closes the one at `open`.
fn closing(bare: &str, open: usize) -> Option<usize> {
    let mut depth = 0;
    for (i, c) in bare.bytes().enumerate().skip(open) {
        match c {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

/// The arguments of a call, from its opening bracket.
fn arguments(text: &Text, open: usize) -> Option<Vec<Text>> {
    let close = closing(&text.bare, open)?;
    let inner = text.part(open + 1, close);
    Some(inner.split(&[","]).into_iter().filter(|a| !a.code.is_empty()).collect())
}

/// A call that is all of a text: what it is called on, its name and its arguments.
struct CallText {
    receiver: String,
    name: String,
    arguments: Vec<Text>,
}

fn whole_call(text: &Text) -> Option<CallText> {
    static HEAD: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^((?:[$\w]+(?:\(\))?\.)*)([A-Za-z_]\w*)\s*\(").unwrap()
    });
    let head = HEAD.captures(&text.bare)?;
    let open = head.get(0)?.end() - 1;
    (closing(&text.bare, open)? == text.bare.len() - 1).then(|| CallText {
        receiver: head[1].trim_end_matches('.').to_string(),
        name: head[2].to_string(),
        arguments: arguments(text, open).unwrap_or_default(),
    })
}

/// The content of a text in quotes.
fn literal(text: &Text) -> Option<String> {
    let at = text.bare.find(['"', '\'', '`'])?;
    if at > 0 {
        return None;
    }
    let quote = text.bare.chars().next()?;
    let inner = text.bare.get(1..text.bare.len().checked_sub(1)?)?;
    if !text.bare.ends_with(quote) || !inner.chars().all(|c| c == '_' || c == quote) {
        return None;
    }
    Some(text.code.get(1..text.code.len() - 1)?.trim_matches(quote).to_string())
}

/// What proves a value: whether a check of a host is part of it, and the checks that it names.
#[derive(Default, Clone)]
struct Seen {
    /// A check of the host holds for the start of the value only.
    host_checked: bool,
    notes: BTreeSet<String>,
}

impl Seen {
    fn note(note: String) -> Seen {
        Seen { host_checked: false, notes: BTreeSet::from([note]) }
    }

    fn and(mut self, other: Seen) -> Seen {
        self.host_checked |= other.host_checked;
        self.notes.extend(other.notes);
        self
    }
}

/// A function of the project.
#[derive(Clone)]
struct Def {
    file: String,
    /// The line of its name, and the first line after its body.
    head: usize,
    end: usize,
    name: String,
    parameters: Vec<String>,
    /// It takes any further arguments.
    rest: bool,
    method: bool,
}

/// The functions of the Go files, by name.
struct Index {
    files: Vec<String>,
    defs: HashMap<String, Vec<Def>>,
}

/// Where an expression is: a file, the line it is used on, and, inside a function that is followed,
/// the arguments it was called with.
struct Frame {
    file: String,
    line: usize,
    binding: Option<(Rc<Frame>, BTreeMap<String, Text>)>,
}

/// What the program knows of the project's functions, kept between the calls of one scan.
#[derive(Default)]
pub struct Project {
    code: HashMap<String, Option<Rc<Code>>>,
    index: Option<Option<Rc<Index>>>,
    proofs: HashMap<(String, u32, Class, String), Option<String>>,
}

/// The line, counted from 1, of the check in C that rules out the memory error that the rule `rule`
/// reports on line `line`, and what it says. `title` starts with the value that the report is about.
/// The graph of the atom shows whether the check covers the use.
pub fn bounded(sources: &mut Sources, file: &str, line: Option<u32>, rule: &str, title: &str) -> Option<(&'static str, u32)> {
    let (kind, why) = match rule {
        "MS-BOUND-002" => ("allocated", "the memory that it copies to was allocated for this length"),
        "MS-INT-001" => ("overflow", "the code leaves before when the sum overflows"),
        "MS-INT-002" => ("range", "the code leaves before when the value does not fit the type"),
        _ => return None,
    };
    let value = title.split_once(": ")?.0;
    sources.memory(kind, file, line?, value).map(|at| (why, at))
}

/// Why nothing that gets to the call can be dangerous, in words for the report.
pub fn proven(
    sources: &mut Sources,
    rule: &str,
    file: &str,
    line: u32,
    call: &str,
) -> Option<String> {
    let class = class(rule)?;
    if !file.ends_with(".go") {
        return None;
    }
    let key = (file.to_string(), line, class, call.to_string());
    if let Some(known) = sources.project.proofs.get(&key) {
        return known.clone();
    }
    let found = Search { sources, class, steps: 0, visited: BTreeSet::new() }.call(file, line, call);
    let found = found.map(|seen| {
        if seen.notes.is_empty() {
            return "the program makes every value of the call itself".to_string();
        }
        let notes: Vec<_> = seen.notes.into_iter().take(MAX_NOTES).collect();
        format!("every value of the call is checked or made by the program first, by {}", notes.join(" and "))
    });
    sources.project.proofs.insert(key, found.clone());
    found
}

struct Search<'s, 'a> {
    sources: &'s mut Sources<'a>,
    class: Class,
    steps: usize,
    /// The functions on the way, against loops.
    visited: BTreeSet<(String, usize)>,
}

/// How a line writes to a name.
enum Write {
    /// The name gets this value.
    Set(Text),
    /// The value is added after what the name has.
    Add(Text),
    /// Something else happens to it.
    Other,
}

impl Search<'_, '_> {
    fn code(&mut self, file: &str) -> Option<Rc<Code>> {
        if let Some(code) = self.sources.project.code.get(file) {
            return code.clone();
        }
        let code = file.ends_with(".go").then(|| Rc::new(Code::new(self.sources.lines(file))));
        let code = code.filter(|c| !c.lines.is_empty());
        self.sources.project.code.insert(file.to_string(), code.clone());
        code
    }

    /// The arguments of the call on `line`.
    fn call(&mut self, file: &str, line: u32, call: &str) -> Option<Seen> {
        let code = self.code(file)?;
        let at = (line as usize).checked_sub(1).filter(|i| *i < code.lines.len())?;
        let at = code.start_of(at);
        let (statement, _) = code.statement(at, false);
        let frame = Rc::new(Frame { file: file.to_string(), line: at, binding: None });
        let name = call.split(' ').next()?.rsplit(['.', ':', '/', '#', '>']).next()?;
        let pattern = Regex::new(&format!(r"(?:^|[^\w$]){}\s*\(", regex::escape(name))).ok()?;
        let mut found = pattern.find_iter(&statement.bare);
        let (first, second) = (found.next()?, found.next());
        if second.is_some() || name.is_empty() {
            return None;
        }
        let arguments = arguments(&statement, first.end() - 1)?;
        let (mut seen, mut carries) = (Seen::default(), false);
        for argument in &arguments {
            // The writer and the request that a handler passes along are not the value.
            if argument.bare.starts_with("http.Status") || self.is_handler_parameter(file, at, &argument.bare) {
                continue;
            }
            let constant = literal(argument).is_some() || is_constant(&argument.bare);
            let one = self.value(argument, &frame, 0)?;
            carries |= !constant;
            seen = seen.and(one);
        }
        // With constants only, the value that the analyzer means is somewhere else.
        carries.then_some(seen)
    }

    fn is_handler_parameter(&mut self, file: &str, at: usize, name: &str) -> bool {
        let Some(function) = self.function_at(file, at) else { return false };
        let Some(code) = self.code(file) else { return false };
        let Ok(typed) = Regex::new(&format!(r"\b{}\s+(?:http\.ResponseWriter|\*http\.Request)\b", regex::escape(name))) else {
            return false;
        };
        function.parameters.iter().any(|p| p == name) && typed.is_match(&code.statement(function.head, false).0.bare)
    }

    /// What proves the value of `text`, or None.
    fn value(&mut self, text: &Text, frame: &Rc<Frame>, depth: usize) -> Option<Seen> {
        self.steps += 1;
        if self.steps > MAX_STEPS || depth > MAX_DEPTH {
            return None;
        }
        let text = text.clone().unwrap_brackets();
        if text.code.is_empty() {
            return None;
        }
        if literal(&text).is_some() || is_constant(&text.bare) {
            return Some(Seen::default());
        }
        if let Some(seen) = self.guarded(&text, frame, depth) {
            return Some(seen);
        }
        // One of several.
        let either = text.split(&["||"]);
        if either.len() > 1 {
            return self.all(&either, frame, depth);
        }
        let added = text.split(&["+"]);
        if added.len() > 1 {
            return self.joined(&added, frame, depth);
        }
        if let Some(seen) = self.number(&text) {
            return Some(seen);
        }
        if let Some(seen) = self.lookup(&text, frame) {
            return Some(seen);
        }
        if let Some(call) = whole_call(&text) {
            return self.result(&call, frame, depth);
        }
        static NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\$?[A-Za-z_]\w*$").unwrap());
        NAME.is_match(&text.bare).then(|| self.name(&text.code, frame, depth))?
    }

    fn all(&mut self, parts: &[Text], frame: &Rc<Frame>, depth: usize) -> Option<Seen> {
        parts.iter().try_fold(Seen::default(), |seen, part| Some(seen.and(self.value(part, frame, depth + 1)?)))
    }

    /// Texts that are put together.
    fn joined(&mut self, parts: &[Text], frame: &Rc<Frame>, depth: usize) -> Option<Seen> {
        let mut seen = Seen::default();
        let mut started = false;
        for (at, part) in parts.iter().enumerate() {
            let fixed = literal(part);
            // After a `?` the value is in the query and chooses neither the host nor the file.
            if self.class == Class::Address && started && fixed.as_ref().is_some_and(|f| f.starts_with(['?', '#'])) {
                return Some(seen);
            }
            if self.class == Class::Address && at == 0 && fixed.as_deref().is_some_and(starts_fixed) {
                return Some(seen);
            }
            let one = self.value(part, frame, depth + 1)?;
            if one.host_checked && started {
                return None;
            }
            started |= !fixed.is_some_and(|f| f.is_empty());
            seen = seen.and(one);
        }
        Some(seen)
    }

    /// A value that is a number, whatever it came from.
    fn number(&mut self, text: &Text) -> Option<Seen> {
        static MADE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:int|float)\s*\(").unwrap());
        MADE.find(&text.bare)?;
        let close = closing(&text.bare, text.bare.find('(')?)?;
        (close == text.bare.len() - 1).then(Seen::default)
    }

    /// `TABLE[key]` of a table of fixed values.
    fn lookup(&mut self, text: &Text, frame: &Rc<Frame>) -> Option<Seen> {
        static INDEX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^([A-Za-z_]\w*)\[").unwrap());
        let found = INDEX.captures(&text.bare)?;
        let open = found.get(1)?.end();
        if closing(&text.bare, open)? != text.bare.len() - 1 {
            return None;
        }
        self.table(&found[1], frame)
    }

    /// Whether a name is, in all of its file, one table of fixed values that nothing adds to.
    fn table(&mut self, name: &str, frame: &Frame) -> Option<Seen> {
        static DENIES: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)block|black|deny|forbid|bad|unsafe").unwrap());
        let code = self.code(&frame.file)?;
        if DENIES.is_match(name) || self.function_at(&frame.file, frame.line).is_some_and(|f| f.parameters.iter().any(|p| p == name)) {
            return None;
        }
        let found = writes(&code, name, 0, code.lines.len());
        let [(at, Write::Set(value))] = found.as_slice() else { return None };
        is_fixed_table(value).then(|| Seen::note(format!("the fixed table `{name}` ({}:{})", frame.file, at + 1)))
    }

    /// The value that a name has where it is used.
    fn name(&mut self, name: &str, frame: &Rc<Frame>, depth: usize) -> Option<Seen> {
        let code = self.code(&frame.file)?;
        let function = self.function_at(&frame.file, frame.line);
        let (from, end) = function.as_ref().map_or((0, code.lines.len()), |f| (f.head + 1, f.end));
        if is_bound(&code, name, from, frame.line) {
            return None;
        }
        let found = writes(&code, name, from, end);
        let looped = in_loop(&code, frame.line, from);
        let mut seen = Seen::default();
        // The writes after the use come around again in a loop.
        let mut settled = None;
        let written: BTreeSet<usize> = found.iter().filter(|(_, w)| matches!(w, Write::Set(_))).map(|(at, _)| *at).collect();
        for (at, write) in found.iter().rev() {
            let at = *at;
            if at >= frame.line && !looped || settled.is_some_and(|s| at < s) {
                continue;
            }
            let here = Rc::new(Frame {
                file: frame.file.clone(),
                line: at,
                binding: frame.binding.as_ref().map(|(f, a)| (f.clone(), a.clone())),
            });
            match write {
                Write::Set(value) => {
                    // `x = clean(x)` reads the value from before.
                    seen = seen.and(self.value(value, &here, depth + 1)?);
                    if settled.is_none() && at < frame.line {
                        let branches = || every_branch(&code, at, &written).filter(|i| dominates(&code, *i, frame.line));
                        settled = dominates(&code, at, frame.line).then_some(at).or_else(branches);
                    }
                }
                Write::Add(value) => {
                    // What comes after a `?` is in the query.
                    let first = value.split(&["+"]).swap_remove(0);
                    let query = self.class == Class::Address
                        && literal(&first).is_some_and(|f| f.starts_with(['?', '#', '&']));
                    if !query {
                        let added = self.value(value, &here, depth + 1)?;
                        if added.host_checked {
                            return None;
                        }
                        seen = seen.and(added);
                    }
                }
                Write::Other => return None,
            }
        }
        if settled.is_some() {
            return Some(seen);
        }
        // Nothing gives the name a value before the use on every way, so it comes from outside.
        match &function {
            Some(f) if f.parameters.iter().any(|p| p == name) => {
                let outer = match &frame.binding {
                    Some((caller, arguments)) => self.value(arguments.get(name)?, caller, depth + 1)?,
                    None => self.callers(f, name, depth)?,
                };
                Some(seen.and(outer))
            }
            _ if found.is_empty() => self.constant(name, &code, frame, depth),
            _ => None,
        }
    }

    /// A name that is given one fixed value at the top of the file.
    fn constant(&mut self, name: &str, code: &Code, frame: &Rc<Frame>, depth: usize) -> Option<Seen> {
        let shouted = name.chars().any(|c| c.is_ascii_uppercase()) && !name.chars().any(|c| c.is_ascii_lowercase());
        let all = writes(code, name, 0, code.lines.len());
        let [(at, Write::Set(value))] = all.as_slice() else { return None };
        let fixed = shouted || code.bare[*at].trim_start().starts_with("const ");
        let plain = literal(value).is_some() || is_constant(&value.bare);
        (fixed && plain && depth <= MAX_DEPTH && *at < frame.line).then(Seen::default)
    }

    /// The function that line `at` is in.
    fn function_at(&mut self, file: &str, at: usize) -> Option<Def> {
        let code = self.code(file)?;
        (0..=at.min(code.lines.len() - 1))
            .rev()
            .filter_map(|head| definition(&code, file, head))
            .find(|f| at >= f.head && at < f.end)
    }

    /// The functions of all Go files. None when the project is too large to read.
    fn index(&mut self) -> Option<Rc<Index>> {
        if let Some(index) = &self.sources.project.index {
            return index.clone();
        }
        let index = self.read_index().map(Rc::new);
        self.sources.project.index = Some(index.clone());
        index
    }

    fn read_index(&mut self) -> Option<Index> {
        let root = Path::new(self.sources.root?).to_path_buf();
        let mut files = files::own_files(&root, &root.join(".chen"))?;
        files.retain(|f| f.ends_with(".go"));
        if files.len() > MAX_FILES {
            return None;
        }
        let mut size = 0;
        let mut defs: HashMap<String, Vec<Def>> = HashMap::new();
        for file in &files {
            // A file that cannot be read may have a second function of a name.
            let Some(code) = self.code(file) else {
                if std::fs::metadata(root.join(file)).is_ok_and(|m| m.len() == 0) {
                    continue;
                }
                return None;
            };
            size += code.lines.iter().map(String::len).sum::<usize>();
            if size > MAX_CODE {
                return None;
            }
            for head in 0..code.lines.len() {
                if let Some(def) = definition(&code, file, head) {
                    defs.entry(def.name.clone()).or_default().push(def);
                }
            }
        }
        Some(Index { files, defs })
    }

    /// The one function that a call can mean.
    fn resolve(&mut self, call: &CallText, file: &str) -> Option<Def> {
        let index = self.index()?;
        let own = matches!(call.receiver.as_str(), "self" | "this");
        let folder = |f: &str| f.rsplit('/').nth(1).unwrap_or("").to_string();
        let found: Vec<&Def> = index
            .defs
            .get(&call.name)?
            .iter()
            .filter(|d| match call.receiver.as_str() {
                _ if own => d.method,
                // A function without the name of a package is one of the same folder.
                "" => !d.method && folder(&d.file) == folder(file),
                r => folder(&d.file) == r,
            })
            .filter(|d| takes(d, &call.arguments))
            .collect();
        let [one] = found.as_slice() else { return None };
        Some((*one).clone())
    }

    /// What a call returns.
    fn result(&mut self, call: &CallText, frame: &Rc<Frame>, depth: usize) -> Option<Seen> {
        let function = self.resolve(call, &frame.file)?;
        if !self.visited.insert((function.file.clone(), function.head)) {
            return None;
        }
        let bound = bind(&function, &call.arguments);
        let seen = self.returns(&function, frame, bound, depth);
        self.visited.remove(&(function.file.clone(), function.head));
        let seen = seen?;
        let place = format!("`{}` ({}:{})", function.name, function.file, function.head + 1);
        Some(seen.and(Seen::note(place)))
    }

    /// Every value that a function can return.
    fn returns(&mut self, function: &Def, caller: &Rc<Frame>, bound: BTreeMap<String, Text>, depth: usize) -> Option<Seen> {
        let code = self.code(&function.file)?;
        let found = returns(&code, function)?;
        // Without one, the body was probably not read right.
        if found.is_empty() {
            return None;
        }
        let mut seen = Seen::default();
        for (line, value) in found {
            if value.code.is_empty() || is_constant(&value.bare) {
                continue;
            }
            let binding = Some((caller.clone(), bound.clone()));
            let frame = Rc::new(Frame { file: function.file.clone(), line, binding });
            seen = seen.and(self.value(&value, &frame, depth + 1)?);
        }
        Some(seen)
    }

    /// Every visible caller of a function passes a proven value for a parameter.
    fn callers(&mut self, function: &Def, parameter: &str, depth: usize) -> Option<Seen> {
        let index = self.index()?;
        // Other code can call a method by its name.
        if function.method || index.defs.get(&function.name)?.len() != 1 {
            return None;
        }
        if !self.visited.insert((function.file.clone(), function.head)) {
            return None;
        }
        let at = function.parameters.iter().position(|p| p == parameter)?;
        let word = Regex::new(&format!(r"(?:^|[^\w$])({})(?:$|[^\w$])", regex::escape(&function.name))).ok()?;
        let stem = function.file.rsplit('/').next().unwrap_or("").split('.').next().unwrap_or("").to_string();
        let mut seen = Seen::default();
        let mut calls = 0;
        for file in &index.files {
            // Only empty files cannot be read here: the index was made from all others.
            let Some(code) = self.code(file) else { continue };
            for line in 0..code.lines.len() {
                let bare = &code.bare[line];
                if code.is_cut(line) {
                    return None;
                }
                if !bare.contains(&function.name) {
                    continue;
                }
                let start = code.start_of(line);
                let first = code.bare[start].trim_start();
                if first.starts_with("import ") || (*file == function.file && line == function.head) {
                    continue;
                }
                for found in word.captures_iter(bare) {
                    let name = found.get(1)?;
                    // A reference that is no call may be called by anything.
                    if !bare[name.end()..].trim_start().starts_with('(') {
                        return None;
                    }
                    let before = bare[..name.start()].trim_end();
                    let receiver: String = match before.strip_suffix('.') {
                        Some(head) => {
                            let from = head.rfind(|c: char| !c.is_alphanumeric() && c != '_').map_or(0, |i| i + 1);
                            head[from..].to_string()
                        }
                        None => String::new(),
                    };
                    if !receiver.is_empty() && receiver != stem {
                        return None;
                    }
                    let offset: usize = (start..line).map(|i| code.lines[i].len().min(code.bare[i].len()) + 1).sum();
                    let (statement, _) = code.statement(start, false);
                    let open = (offset + name.end() + bare[name.end()..].find('(')?).checked_sub(code.indent(start))?;
                    let arguments = arguments(&statement, open)?;
                    let passed = bind(function, &arguments).remove(function.parameters.get(at)?)?;
                    let frame = Rc::new(Frame { file: file.clone(), line: start, binding: None });
                    seen = seen.and(self.value(&passed, &frame, depth + 1)?);
                    calls += 1;
                }
            }
        }
        self.visited.remove(&(function.file.clone(), function.head));
        let place = format!("every caller of `{}` ({}:{})", function.name, function.file, function.head + 1);
        (calls > 0).then(|| seen.and(Seen::note(place)))
    }

    /// Whether a condition keeps `text` from the use unless it passes a check.
    fn guarded(&mut self, text: &Text, frame: &Rc<Frame>, depth: usize) -> Option<Seen> {
        static VALUE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\$?[A-Za-z_]\w*)(?:\[[^\[\]]*\])?$").unwrap());
        let code = self.code(&frame.file)?;
        let base = VALUE.captures(&text.bare)?.get(1)?.as_str().to_string();
        let value = text.squeezed();
        let use_line = frame.line.min(code.lines.len().checked_sub(1)?);
        let floor = self.function_at(&frame.file, use_line).map_or(0, |f| f.head + 1);
        // In a loop, a change after the use comes around again.
        let end_of_function = self.function_at(&frame.file, use_line).map_or(code.lines.len(), |f| f.end);
        let unchanged = |from: usize| {
            let to = if in_loop(&code, use_line, from.min(use_line)) { end_of_function } else { use_line };
            from >= to || writes(&code, &base, from, to).is_empty()
        };
        let passed = |at: usize| !code.is_alone(at) && code.stays(at, use_line);
        let mut deep = code.indent(use_line);
        for at in (floor..use_line).rev() {
            if code.is_blank(at) || code.indent(at) > deep || code.open[at] > 0 {
                continue;
            }
            let encloses = code.indent(at) < deep;
            deep = code.indent(at);
            let (statement, end) = code.statement(at, false);
            if let Some((condition, body)) = if_statement(&statement) {
                if encloses {
                    // The use is inside the block of this condition.
                    let conjuncts = condition.unwrap_brackets().split(&["&&"]);
                    let found = conjuncts.into_iter().find_map(|c| self.check(&c, &value, frame, at, depth));
                    if let Some(seen) = found.filter(|_| unchanged(end) && code.is_in_block(at, end, &body, use_line)) {
                        return Some(seen);
                    }
                } else if statement.bare.starts_with("if") && passed(at) && leaves(&code, at, end, &body, false) {
                    let either = condition.unwrap_brackets().split(&["||"]);
                    let found = either.into_iter().find_map(|c| {
                        let held = negated(&c)?;
                        self.check(&held, &value, frame, at, depth)
                    });
                    if let Some(seen) = found.filter(|_| unchanged(end)) {
                        return Some(seen);
                    }
                }
            } else if !encloses
                && passed(at)
                && let Some(seen) = self.throws(&statement, &value, frame, depth)
                && unchanged(end)
            {
                return Some(seen);
            }
        }
        None
    }

    /// `check(value)` as a statement of its own, where the function throws for a bad value.
    fn throws(&mut self, statement: &Text, value: &str, frame: &Rc<Frame>, depth: usize) -> Option<Seen> {
        let mut text = statement.clone();
        if text.bare.ends_with(';') {
            text = text.part(0, text.bare.len() - 1);
        }
        let call = whole_call(&text)?;
        let at = call.arguments.iter().position(|a| a.squeezed() == value)?;
        let function = self.resolve(&call, &frame.file)?;
        if depth >= MAX_DEPTH {
            return None;
        }
        let parameter = function.parameters.get(at)?.clone();
        let code = self.code(&function.file)?;
        // A function that returns early tells its caller nothing.
        if returns(&code, &function)?.iter().any(|(..)| true) {
            return None;
        }
        let last = (function.head + 1..function.end).rev().find(|i| !code.is_blank(*i) && code.bare[*i].trim() != "}")?;
        let body = (function.head + 1..function.end).find(|i| !code.is_blank(*i))?;
        let deep = code.indent(body);
        // Only a check at the top of the body holds for every way through it.
        for at in (body..=last).filter(|i| !code.is_blank(*i) && code.indent(*i) == deep) {
            if code.is_alone(at) || !code.stays(body, at) || code.braces[at].0 != code.braces[body].0 {
                continue;
            }
            let (statement, end) = code.statement(at, false);
            let Some((condition, block)) = if_statement(&statement) else { continue };
            if !leaves(&code, at, end, &block, true) {
                continue;
            }
            let inner = Rc::new(Frame { file: function.file.clone(), line: at, binding: None });
            let either = condition.unwrap_brackets().split(&["||"]);
            let found = either.into_iter().find_map(|c| {
                let held = negated(&c)?;
                self.check(&held, &parameter, &inner, at, depth + 1)
            });
            if let Some(seen) = found.filter(|_| writes(&code, &parameter, function.head + 1, function.end).is_empty()) {
                let place = format!("`{}` ({}:{})", function.name, function.file, function.head + 1);
                return Some(seen.and(Seen::note(place)));
            }
        }
        None
    }

    /// Whether `condition` being true proves `value`.
    fn check(&mut self, condition: &Text, value: &str, frame: &Rc<Frame>, at: usize, depth: usize) -> Option<Seen> {
        let condition = condition.clone().unwrap_brackets();
        let found = |how: &str| Some(Seen::note(format!("{how} ({}:{})", frame.file, at + 1)));
        // Both sides of `||` would have to prove it.
        if condition.split(&["||"]).len() > 1 {
            return None;
        }
        // Equal to a fixed text.
        let sides = condition.split(&["=="]);
        if let [left, right] = sides.as_slice() {
            for (one, other) in [(left, right), (right, left)] {
                if one.squeezed() == value && literal(other).is_some() {
                    return found("a comparison with a fixed text");
                }
            }
        }
        // One of a fixed list.
        let named = |search: &mut Self, table: &Text| -> Option<Seen> {
            if is_fixed_table(table) {
                return Some(Seen::default());
            }
            search.table(&table.code, frame)
        };
        let list = whole_call(&condition).and_then(|call| {
            (call.name == "Contains" && call.receiver == "slices" && call.arguments.len() == 2)
                .then(|| (call.arguments[1].squeezed() == value).then(|| call.arguments[0].clone()))?
        });
        if let Some(seen) = list.and_then(|table| named(self, &table)) {
            return Some(seen.and(found("a fixed list")?));
        }
        // A function of the project that says whether a value is one of the program's own.
        let call = whole_call(&condition)?;
        let position = call.arguments.iter().position(|a| a.squeezed() == value)?;
        let function = self.resolve(&call, &frame.file)?;
        if depth >= MAX_DEPTH || !self.visited.insert((function.file.clone(), function.head)) {
            return None;
        }
        let seen = function.parameters.get(position).cloned().and_then(|p| self.says(&function, &p, depth + 1));
        self.visited.remove(&(function.file.clone(), function.head));
        let place = format!("`{}` ({}:{})", function.name, function.file, function.head + 1);
        Some(seen?.and(Seen::note(place)))
    }

    /// Whether a function returns true only for a value that is proven.
    fn says(&mut self, function: &Def, parameter: &str, depth: usize) -> Option<Seen> {
        let code = self.code(&function.file)?;
        let found = returns(&code, function)?;
        let mut seen = Seen::default();
        let mut some = false;
        for (line, value) in found {
            let text = value.clone().unwrap_brackets();
            if matches!(text.code.as_str(), "" | "false" | "nil") {
                continue;
            }
            let frame = Rc::new(Frame { file: function.file.clone(), line, binding: None });
            let proof = if text.code == "true" {
                let named = Text { code: parameter.to_string(), bare: parameter.to_string() };
                self.guarded(&named, &frame, depth)?
            } else {
                let conjuncts = text.split(&["&&"]);
                if text.split(&["||"]).len() > 1 {
                    return None;
                }
                conjuncts.into_iter().find_map(|c| {
                    self.same_host(&c, parameter, &code, function)
                        .or_else(|| self.check(&c, parameter, &frame, line, depth))
                })?
            };
            some = true;
            seen = seen.and(proof);
        }
        some.then_some(seen)
    }

    /// `parsed(value).Host == own.Host`, which holds for addresses of the same host only.
    fn same_host(&mut self, text: &Text, parameter: &str, code: &Code, function: &Def) -> Option<Seen> {
        if self.class != Class::Address {
            return None;
        }
        static HOST: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"^(.+?)\.(?:netloc|hostname|host|Host|getHost\(\))$").unwrap()
        });
        let sides = text.split(&["=="]);
        let [left, right] = sides.as_slice() else { return None };
        let word = |text: &str, name: &str| text.split(|c: char| !c.is_alphanumeric() && c != '_').any(|w| w == name);
        // Whether what a host is read from is made from the parameter: a call with it, or a name that is.
        let from_value = |object: &str| {
            word(object, parameter)
                || writes(code, object, function.head + 1, function.end)
                    .iter()
                    .any(|(_, w)| matches!(w, Write::Set(v) if word(&v.bare, parameter)))
        };
        let object = |side: &Text| HOST.captures(&side.bare).map(|c| c[1].to_string());
        let (one, other) = [(left, right), (right, left)]
            .into_iter()
            .find(|(one, _)| object(one).is_some_and(|o| from_value(&o)))?;
        let own = match object(other) {
            Some(o) => !from_value(&o),
            None => literal(other).is_some_and(|h| !h.is_empty()),
        };
        if !own {
            return None;
        }
        let mut seen = Seen::note(format!("a comparison of the host of `{}`", one.code));
        seen.host_checked = true;
        Some(seen)
    }
}

/// Numbers, booleans and nothing.
fn is_constant(bare: &str) -> bool {
    matches!(bare, "true" | "false" | "nil")
        || bare.starts_with(|c: char| c.is_ascii_digit()) && bare.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_')
}

/// Whether text after this fixed start cannot choose the host.
fn starts_fixed(start: &str) -> bool {
    static FIXED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:https?://[\w.-]+(?::\d+)?/|/[\w.-]+[/?]|[\w.-]+\?|\?|/\?)").unwrap()
    });
    FIXED.is_match(start)
}

/// Whether a blanked expression is a slice or map that is written out with fixed values only.
fn is_fixed_table(text: &Text) -> bool {
    let bare = text.bare.as_str();
    static WRAPPER: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\[\]string\b|\bmap\[string\]string\b").unwrap());
    static ENTRY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#""_*"|'_*'|`_*`|\b\d+\b|\b(?:true|false|nil)\b|\b\w+\s*:|[\[\](){},:\s;]"#).unwrap()
    });
    let opens = bare.starts_with(['[', '{', '(']) || WRAPPER.find(bare).is_some_and(|m| m.start() == 0);
    let inner = WRAPPER.replace_all(bare, "");
    opens && bare.contains(['"', '\'']) && ENTRY.replace_all(&inner, "").is_empty()
}

/// Every line of `from..to` that writes to `name`.
fn writes(code: &Code, name: &str, from: usize, to: usize) -> Vec<(usize, Write)> {
    let n = regex::escape(name);
    let before = r"(?:^|[^\w.$>])";
    let after = r"(?:$|[^\w$])";
    let assign = Regex::new(&format!(
        r"{before}{n}\s*(?::\s*[\w\[\]|.<>]+\s*)?(:=|=|\+=|\.=|-=|\*=|/=|%=|&=|\|=|\|\|=|&&=|\?\?=)(?:$|[^=>])"
    ));
    let other = Regex::new(&[
        format!(r"(?:^|[^&])&{n}{after}"),
        format!(r"{before}{n}\s*(?:\.|->)(?:append|appendleft|push|unshift|splice|extend|insert|add|addAll|put|putAll|update|setdefault|concat|write|WriteString)\s*\("),
        format!(r"{before}{n}\s*\[[^\]]*\]\s*\.?=(?:$|[^=])"),
        format!(r"{before}{n}(?:\.|->)[\w.]+\s*[-+.|&?]*=(?:$|[^=>])"),
        format!(r"{before}{n}\s*(?:\+\+|--)|(?:\+\+|--){n}{after}"),
        format!(r"^\s*[\w$\[{{(,*\s]*{before}{n}\s*[\])}}]?\s*,[\w$\s,\[\]{{}}()*.]*(?::=|=)(?:$|[^=>])"),
        format!(r"^\s*(?:(?:const|let|var)\s*)?[\w$\[{{(\s*][\w$\s,\[\]{{}}()*:]*,\s*{n}\s*[\])}}]?\s*(?::=|=)(?:$|[^=>])"),
    ]
    .join("|"));
    let (Ok(assign), Ok(other)) = (assign, other) else { return vec![(from, Write::Other)] };
    let mut found = Vec::new();
    for at in from..to.min(code.lines.len()) {
        let bare = &code.bare[at];
        // The rest of a very long line was not read.
        if code.is_cut(at) {
            found.push((at, Write::Other));
            continue;
        }
        if !bare.contains(name) {
            continue;
        }
        if other.is_match(bare) {
            found.push((at, Write::Other));
            continue;
        }
        let Some(matched) = assign.captures(bare).and_then(|c| c.get(1)) else { continue };
        let head = &bare[..matched.start()];
        let nested = code.open[at] + head.matches(['(', '[']).count() as i32 - head.matches([')', ']']).count() as i32;
        // Only a statement that starts with the name, or its type, is read as an assignment.
        static START: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^\s*(?:[\w$<>\[\]?.,]+\s+){0,8}\*?$").unwrap());
        let start = head.find(name).map(|i| &head[..i]);
        let first = head.split_whitespace().next().unwrap_or("");
        if nested > 0 || !start.is_some_and(|s| START.is_match(s)) || matches!(first, "return" | "else" | "case") {
            found.push((at, Write::Other));
            continue;
        }
        let (statement, _) = code.statement(at, true);
        // The statement starts without the space before the line.
        let mut value = statement.part(matched.end().saturating_sub(code.indent(at)), statement.bare.len());
        if value.bare.ends_with(';') {
            value = value.part(0, value.bare.len() - 1);
        }
        found.push((at, match matched.as_str() {
            "=" | ":=" => Write::Set(value),
            "+=" | ".=" => Write::Add(value),
            "||=" | "??=" | "&&=" => Write::Add(value),
            _ => Write::Other,
        }));
    }
    found
}

/// Whether an inner function has a parameter `name` before `at`.
fn is_bound(code: &Code, name: &str, from: usize, at: usize) -> bool {
    let pattern = format!(r"\bfunc\b[^(]*\([^)]*{}(?:$|[^\w$])", regex::escape(name));
    let Ok(pattern) = Regex::new(&pattern) else { return true };
    // Parameters can be written over several lines.
    let to = (at + 1).min(code.bare.len());
    pattern.is_match(&code.bare[from.min(to)..to].join(" "))
}

/// Whether the write on line `write` happens on every way to line `at`.
fn dominates(code: &Code, write: usize, at: usize) -> bool {
    let deep = code.indent(write);
    deep <= code.indent(at)
        && !code.is_alone(write)
        && code.stays(write, at)
        && (write + 1..=at).all(|i| {
            code.is_blank(i) || code.open[i] > 0 || code.indent(i) >= deep || code.bare[i].trim_start().starts_with('#')
        })
}

/// The line of the `if` of which the write on line `at` is in the `else`, when each branch writes.
fn every_branch(code: &Code, at: usize, written: &BTreeSet<usize>) -> Option<usize> {
    static ELSE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*(?:\}\s*)?else\s*[:{]?\s*$").unwrap());
    static MORE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*(?:\}\s*)?else\s*if\b").unwrap());
    static FIRST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*if\b").unwrap());
    let inner = code.indent(at);
    let header = (0..at).rev().find(|i| !code.is_blank(*i) && code.indent(*i) < inner)?;
    if !ELSE.is_match(&code.bare[header]) {
        return None;
    }
    let outer = code.indent(header);
    let outer_line = header;
    if code.braces[at].0 - code.braces[header].1 > 1 {
        return None;
    }
    let (mut wrote, mut i) = (false, header);
    while i > 0 {
        i -= 1;
        let line = &code.bare[i];
        if code.is_blank(i) || code.open[i] > 0 || matches!(line.trim(), "{" | "}") {
            continue;
        }
        if code.indent(i) > outer {
            // Not in another block inside of the branch.
            let braces = code.braces[i].0 - code.braces[outer_line].1;
            wrote |= written.contains(&i) && code.indent(i) == inner && (braces == 1 && !code.is_alone(i) || braces == 0);
        } else if code.indent(i) == outer && (FIRST.is_match(line) || MORE.is_match(line)) && wrote {
            if FIRST.is_match(line) {
                return Some(i);
            }
            wrote = false;
        } else {
            return None;
        }
    }
    None
}

fn in_loop(code: &Code, at: usize, from: usize) -> bool {
    static LOOP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[\s}]*for\b").unwrap());
    let mut deep = code.indent(at.min(code.lines.len() - 1));
    for i in (from..at).rev() {
        if !code.is_blank(i) && code.indent(i) < deep {
            deep = code.indent(i);
            if LOOP.is_match(&code.bare[i]) {
                return true;
            }
        }
    }
    false
}

/// The condition of an `if` and what follows it in the same statement.
fn if_statement(statement: &Text) -> Option<(Text, Text)> {
    static IF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:\}\s*)?(?:else\s*if|if)\b\s*").unwrap());
    let head = IF.find(&statement.bare)?.end();
    let rest = statement.part(head, statement.bare.len());
    let open = rest.bare.find('{')?;
    let condition = rest.part(0, open).split(&[";"]).pop()?;
    Some((condition, rest.part(open, rest.bare.len())))
}

/// Whether the block of the `if` on lines `at..end` always leaves. With `throws`, only by throwing.
fn leaves(code: &Code, at: usize, end: usize, rest: &Text, throws: bool) -> bool {
    static ANY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^[\s{]*(?:return|continue|break|panic)\b").unwrap()
    });
    static THROW: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^[\s{]*panic\b").unwrap());
    let leave = if throws { &THROW } else { &ANY };
    let inline = rest.bare.trim_start_matches(['{', ' ']);
    if !inline.is_empty() {
        return leave.is_match(inline);
    }
    let deep = code.indent(at);
    let mut block = (end..code.lines.len())
        .filter(|i| !code.is_blank(*i) && code.bare[*i].trim() != "{")
        .take_while(|i| code.indent(*i) > deep)
        .peekable();
    let Some(inner) = block.peek().map(|i| code.indent(*i)) else { return false };
    let first = block.peek().copied().unwrap_or(end);
    // Without braces the block is one statement.
    let has_braces = code.braces[first].0 > code.braces[at].0;
    block.any(|i| {
        let every_way = i == first
            || has_braces && code.braces[i].0 == code.braces[first].0 && !code.is_alone(i);
        every_way && code.indent(i) == inner && leave.is_match(&code.bare[i])
    })
}

/// What holds after `if condition { leave }`.
fn negated(condition: &Text) -> Option<Text> {
    let condition = condition.clone().unwrap_brackets();
    let bare = &condition.bare;
    (bare.starts_with('!') && !bare.starts_with("!=")).then(|| condition.part(1, bare.len()))
}

/// The values that a function returns, with their lines.
fn returns(code: &Code, function: &Def) -> Option<Vec<(usize, Text)>> {
    static RETURN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:^|[^\w$.>])return\b").unwrap());
    let mut found = Vec::new();
    // A body on the line of the head.
    let head = &code.bare[function.head];
    if head.find('{').is_some_and(|i| RETURN.is_match(&head[i..])) {
        return None;
    }
    for at in function.head + 1..function.end.min(code.lines.len()) {
        let bare = &code.bare[at];
        if code.is_cut(at) {
            return None;
        }
        if let Some(matched) = RETURN.find(bare) {
            let (statement, _) = code.statement(at, true);
            let mut value = statement.part(statement.bare.find("return").map_or(matched.end(), |i| i + 6), statement.bare.len());
            // A one line block ends the statement.
            if value.bare.ends_with('}') && closing_count(&value.bare) < 0 {
                value = value.part(0, value.bare.len() - 1);
            }
            found.push((at, value));
        }
    }
    Some(found)
}

fn closing_count(bare: &str) -> i32 {
    bare.matches('{').count() as i32 - bare.matches('}').count() as i32
}

/// The function whose head is on line `head`.
fn definition(code: &Code, file: &str, head: usize) -> Option<Def> {
    static HEAD: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^func\s+(?:\([^)]*\)\s*)?(\w+)\s*(?:\[[^\]]*\])?\(").unwrap());
    let bare = &code.bare[head];
    let name = HEAD.captures(bare)?.get(1)?;
    let (statement, _) = code.statement(head, false);
    // The statement starts without the space before the line.
    let open = (name.end() + bare[name.end()..].find('(')?).checked_sub(code.indent(head))?;
    let listed = arguments(&statement, open)?;
    let close = closing(&statement.bare, open)?;
    let mut parameters = Vec::new();
    let mut rest = false;
    for parameter in &listed {
        let text = parameter.bare.trim();
        if text.contains("...") {
            rest = true;
            continue;
        }
        let named = text.split(|c: char| !c.is_alphanumeric() && c != '_').find(|w| !w.is_empty());
        parameters.push(named?.to_string());
    }
    let (mut depth, mut opened, mut end) = (0, false, head);
    while end < code.lines.len() {
        let from = if end == head { (close + code.indent(head)).min(code.bare[end].len()) } else { 0 };
        for c in code.bare[end].get(from..).unwrap_or("").bytes() {
            match c {
                b'{' => {
                    depth += 1;
                    opened = true;
                }
                b'}' => depth -= 1,
                _ => {}
            }
        }
        end += 1;
        if opened && depth <= 0 {
            break;
        }
    }
    if !opened {
        return None;
    }
    let method = bare.starts_with("func (");
    Some(Def { file: file.to_string(), head, end, name: name.as_str().to_string(), parameters, rest, method })
}

/// Whether a call with these arguments can be one of `function`.
fn takes(function: &Def, arguments: &[Text]) -> bool {
    function.rest || arguments.len() <= function.parameters.len()
}

/// What each parameter gets.
fn bind(function: &Def, arguments: &[Text]) -> BTreeMap<String, Text> {
    let mut bound = BTreeMap::new();
    for (at, argument) in arguments.iter().enumerate() {
        // What is spread over the parameters cannot be told apart.
        if argument.bare.ends_with("...") {
            return BTreeMap::new();
        }
        if let Some(name) = function.parameters.get(at) {
            bound.insert(name.clone(), argument.clone());
        }
    }
    bound
}
