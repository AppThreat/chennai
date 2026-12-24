//! The calls in the code of a project that render its templates, the names that they pass, and where the
//! value of a name comes from. A value is followed inside the function that renders, and no further.

use super::syntax::split;
use super::value::{Names, Origin, Step, inside, origin};
use crate::agent::proof::FlowStep;
use crate::scan::rules::Input;
use crate::scan::source::Sources;
use regex::Regex;
use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::sync::LazyLock;

/// The most calls that render a template.
const MAX_RENDERS: usize = 5000;
/// The most lines of a function that are searched for the value of a name.
const MAX_FUNCTION: usize = 300;
/// The most names that one object passes.
const MAX_BOUND: usize = 200;
/// The most characters of one expression.
const MAX_EXPR: usize = 4000;
/// The most names that are looked up for one value.
pub const MAX_LOOKUPS: u32 = 500;

/// A source file, with its comments blanked so that the lines stay where they are.
pub struct Code {
    pub file: String,
    pub text: String,
    /// The offset of the start of each line.
    starts: Vec<usize>,
}

fn blank_comments(text: &str, hash: bool, slash: bool) -> String {
    let mut out = String::with_capacity(text.len());
    let (mut quote, mut escaped, mut comment): (Option<char>, bool, Option<char>) = (None, false, None);
    let mut chars = text.chars().peekable();
    let mut before = '\n';
    while let Some(c) = chars.next() {
        let next = chars.peek().copied().unwrap_or('\n');
        let keep = if let Some(kind) = comment {
            if kind == '/' && c == '\n' {
                comment = None;
            } else if kind == '*' && c == '/' && before == '*' {
                comment = None;
                before = ' ';
                out.push(' ');
                continue;
            }
            c == '\n'
        } else if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == q || c == '\n' && q != '`' {
                quote = None;
            }
            true
        } else if matches!(c, '"' | '\'' | '`') {
            quote = Some(c);
            true
        } else if hash && c == '#' || slash && c == '/' && next == '/' {
            comment = Some('/');
            false
        } else if slash && c == '/' && next == '*' {
            comment = Some('*');
            false
        } else {
            true
        };
        out.push(if keep { c } else { ' ' });
        before = c;
    }
    out
}

pub fn extension(file: &str) -> &str {
    file.rsplit_once('.').map_or("", |(_, end)| end)
}

impl Code {
    pub fn new(file: String, text: &str) -> Self {
        let end = extension(&file);
        let text = blank_comments(text, matches!(end, "py" | "rb" | "php"), !matches!(end, "py" | "rb"));
        let starts = std::iter::once(0).chain(text.match_indices('\n').map(|(i, _)| i + 1)).collect();
        Code { file, text, starts }
    }

    pub fn line_of(&self, offset: usize) -> u32 {
        self.starts.partition_point(|s| *s <= offset) as u32
    }

    fn start_of(&self, line: u32) -> usize {
        self.starts.get(line.saturating_sub(1) as usize).copied().unwrap_or(self.text.len())
    }

    fn end_of(&self, line: u32) -> usize {
        self.start_of(line + 1)
    }

    fn line(&self, line: u32) -> &str {
        &self.text[self.start_of(line)..self.end_of(line)]
    }

    /// The expression that starts at `from` and ends with its statement.
    fn expression(&self, from: usize) -> &str {
        self.until(from, true)
    }

    /// What starts at `from` and ends where its brackets close, or with the statement.
    fn until(&self, from: usize, statement: bool) -> &str {
        let (mut deep, mut quote, mut escaped) = (0i32, None, false);
        for (i, c) in self.text[from..].char_indices() {
            if i > MAX_EXPR {
                break;
            }
            if let Some(q) = quote {
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == q {
                    quote = None;
                }
                continue;
            }
            match c {
                '"' | '\'' | '`' => quote = Some(c),
                '(' | '[' | '{' => deep += 1,
                ')' | ']' | '}' => {
                    deep -= 1;
                    if deep < 0 {
                        return &self.text[from..from + i];
                    }
                }
                ';' | '\n' if statement && deep <= 0 && i > 0 => {
                    // A statement can go on with a method on the next line.
                    if c == ';' || !self.text[from + i + 1..].trim_start().starts_with('.') {
                        return &self.text[from..from + i];
                    }
                }
                _ => {}
            }
        }
        let mut end = self.text.len().min(from + MAX_EXPR);
        while !self.text.is_char_boundary(end) {
            end -= 1;
        }
        &self.text[from..end]
    }

    /// The arguments of the call whose `(` is at `open`, and the offset after its `)`.
    fn arguments(&self, open: usize) -> (Vec<&str>, usize) {
        let inner = self.until(open + 1, false);
        let arguments = split(inner, ',').into_iter().map(str::trim).filter(|a| !a.is_empty()).collect();
        (arguments, open + 1 + inner.len() + 1)
    }

    /// The first line of the function that `line` is in.
    fn function(&self, line: u32) -> u32 {
        static FUNCTION: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(concat!(
                r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:def|func|function)\b|\bfunction\s*\w*\s*\(|=>\s*\{\s*$",
                r"|^\s*(?:(?:public|protected|private|static|final)\s+)+[\w<>\[\], ?.]+\s+\w+\s*\(",
                r"|^\s*(?:async\s+)?\w+\s*\([^)]*\)\s*\{\s*$",
            ))
            .unwrap()
        });
        static BLOCK: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^\s*(?:\}\s*)?(?:else\s+)?(?:if|for|while|switch|catch|with)\b").unwrap());
        static HANDLER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(?:req|request|ctx|res|response)\b").unwrap());
        let is_script = matches!(extension(&self.file), "js" | "ts" | "jsx" | "tsx" | "mjs" | "cjs");
        let indent = |l: &str| l.len() - l.trim_start().len();
        let mut deep = indent(self.line(line));
        let first = line.saturating_sub(MAX_FUNCTION as u32).max(1);
        for n in (first..line).rev() {
            let text = self.line(n).trim_end();
            if text.trim().is_empty() || indent(text) >= deep {
                continue;
            }
            // A line that only closes the parameters of a function says nothing about its indent.
            if !text.trim_start().starts_with(')') {
                deep = indent(text);
            }
            if FUNCTION.is_match(text) && !BLOCK.is_match(text) && (!is_script || HANDLER.is_match(text)) {
                return n;
            }
        }
        first
    }
}

/// A value of a name, and the line where it is written.
#[derive(Debug, Clone)]
pub struct Bound {
    pub name: String,
    pub expr: String,
    pub line: u32,
}

/// A call that renders templates.
#[derive(Debug, Default)]
pub struct Render {
    /// The index of the file of the call.
    pub file: usize,
    pub line: u32,
    /// The names that the call gives for its templates.
    pub templates: Vec<String>,
    pub bound: Vec<Bound>,
    /// Objects whose every name the template can use.
    pub spreads: Vec<(String, u32)>,
    /// The engine does not escape values of this call.
    pub plain: bool,
    /// What is rendered is sent as a page.
    pub page: bool,
}

/// A name that every template of the project can use.
#[derive(Debug)]
pub struct Global {
    pub file: usize,
    pub bound: Bound,
}

/// The code of a project.
pub struct Project<'r> {
    pub files: Vec<Code>,
    pub sources: RefCell<Sources<'r>>,
    /// The names that were looked up for the value that is judged, which bounds code whose names each
    /// come from many others.
    pub lookups: Cell<u32>,
    /// Functions of Go templates that give markup.
    pub markup: BTreeSet<String>,
}

impl Project<'_> {
    pub fn here(&self, file: usize, line: u32) -> Step {
        Step { file: self.files[file].file.clone(), line }
    }

    /// Where the value of `expr` on `line` of a file comes from.
    pub fn origin(&self, file: usize, line: u32, expr: &str) -> Origin {
        origin(expr, &InFunction { project: self, file, line, start: self.files[file].function(line) }, 0)
    }
}

struct InFunction<'a, 'r> {
    project: &'a Project<'r>,
    file: usize,
    /// The line that the name is used on.
    line: u32,
    /// The first line of the function.
    start: u32,
}

/// Where a name gets a value.
enum Given<'t> {
    Value(&'t str),
    /// A part of a value, such as `b` of `const {b} = a`.
    Part(&'t str, String),
    /// A parameter of a function that the call `before` it gets.
    Callback(&'t str),
}

impl InFunction<'_, '_> {
    /// The last place before the use that gives `name` a value, with its line.
    fn definition<'t>(&self, code: &'t Code, name: &str) -> Option<(Given<'t>, u32)> {
        static ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(concat!(
                r"(?m)^[ \t]*(?:(?:const|let|var|final|static|val)\s+)?(?:[\w<>\[\]?.]+[ \t]+)?",
                r"([$@]?\w+(?:[ \t]*,[ \t]*[$@]?\w+)*)(?:[ \t]*:[ \t]*[\w<>\[\]. |]+?)?[ \t]*(?::=|=)",
            ))
            .unwrap()
        });
        static PARTS: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"(?:const|let|var)\s*[\{\[]([^{}\[\]]*)[\}\]]\s*=").unwrap());
        static LOOP: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(concat!(
                r"\bfor\s*\(?\s*(?:(?:const|let|var|final)\s+)?(?:[\w<>.]+\s+)?([$\w]+(?:\s*,\s*[$\w]+)*)\s*(?:\bin\b|\bof\b|:=\s*range\b|:)",
                r"|\bforeach\s*\(\s*(\$\w+)\s+as\s+(?:\$\w+\s*=>\s*)?(\$\w+)",
            ))
            .unwrap()
        });
        static CALLBACK: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(concat!(
                r"(?:function\s*\w*\s*)?\(\s*(?:err|error|e)\w*\s*,\s*(\w+)\s*\)\s*(?:=>\s*)?\{",
                r"|\.then\(\s*(?:async\s*)?(?:function\s*)?\(?\s*(\w+)\s*\)?\s*(?:=>|\{)",
            ))
            .unwrap()
        });
        let from = code.start_of(self.start);
        let to = code.end_of(self.line).max(from);
        let text = &code.text[from..to];
        let mut found: Option<(Given<'t>, usize)> = None;
        let mut offer = |given: Given<'t>, at: usize| {
            if found.as_ref().is_none_or(|(_, best)| at >= *best) {
                found = Some((given, at));
            }
        };
        let named = |list: &str| list.split(',').any(|n| n.trim().trim_start_matches(['$', '@']) == name);
        for m in ASSIGN.captures_iter(text) {
            let end = from + m.get(0).map_or(0, |a| a.end());
            // `==` and `=>` give no value.
            if code.text[end..].starts_with(['=', '>']) || !named(&m[1]) {
                continue;
            }
            // Not the statement that the use is a part of, such as `x = x.strip()`.
            let line = code.line_of(end);
            if line >= self.line && self.line != 0 {
                continue;
            }
            let start = end + (code.text[end..].len() - code.text[end..].trim_start().len());
            offer(Given::Value(code.expression(start)), end);
        }
        for m in PARTS.captures_iter(text) {
            let end = from + m.get(0).map_or(0, |a| a.end());
            for part in m[1].split(',') {
                let (key, new) = part.split_once(':').unwrap_or((part, part));
                if new.trim().trim_start_matches("...") == name {
                    let start = end + (code.text[end..].len() - code.text[end..].trim_start().len());
                    let key = if key.trim().starts_with("...") { String::new() } else { key.trim().to_string() };
                    offer(Given::Part(code.expression(start), key), end);
                }
            }
        }
        for m in LOOP.captures_iter(text) {
            let end = from + m.get(0).map_or(0, |a| a.end());
            let rest = code.text[end..].lines().next().unwrap_or("");
            let rest = rest.trim().trim_end_matches(['{', ':', ')', ' ']);
            if m.get(1).is_some_and(|names| named(names.as_str())) {
                offer(Given::Value(rest), end);
            } else if m.get(3).is_some_and(|n| named(n.as_str())) {
                offer(Given::Value(m.get(2).map_or("", |m| m.as_str())), end);
            }
        }
        for m in CALLBACK.captures_iter(text) {
            if m.get(1).or(m.get(2)).is_some_and(|p| p.as_str() == name) {
                let at = from + m.get(0).map_or(0, |a| a.start());
                let line = code.line_of(at);
                let before = &code.text[code.start_of(line.saturating_sub(2).max(self.start))..at];
                offer(Given::Callback(before), at);
            }
        }
        found.map(|(given, at)| (given, code.line_of(at)))
    }

    /// Where a parameter of the function comes from.
    fn parameter(&self, code: &Code, name: &str) -> Option<Origin> {
        // The text up to the body, with the annotations above the function.
        let from = code.start_of(self.start);
        let end = code.text[from..].find(['{', '\n']).map_or(code.text.len(), |i| from + i);
        let open = code.text[from..].find('(').map(|i| from + i)?;
        let signature = code.until(open + 1, false);
        let end = end.max(open + 1 + signature.len());
        let mut first = self.start;
        while first > 1 && code.line(first - 1).trim_start().starts_with('@') {
            first -= 1;
        }
        let head = &code.text[code.start_of(first)..end];
        let parameter = split(signature, ',').into_iter().find(|p| {
            let p = p.split(['=', ':']).next().unwrap_or(p);
            p.split(|c: char| !c.is_alphanumeric() && c != '_').rfind(|w| !w.is_empty()) == Some(name)
        })?;
        let here = Step { file: code.file.clone(), line: self.start };
        match extension(&code.file) {
            "py" => {
                if matches!(name, "request" | "self") {
                    return None;
                }
                static ROUTE: LazyLock<Regex> = LazyLock::new(|| {
                    Regex::new(r"@[\w.]*\b(?:route|get|post|put|patch|delete|api_view)\b").unwrap()
                });
                static DEF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"def\s+(\w+)").unwrap());
                let function = DEF.captures(code.line(self.start)).map(|c| c[1].to_string())?;
                // A view of Django has no decorator, and the addresses name it.
                let is_named = || {
                    let used = Regex::new(&format!(r"\.{function}\b|[(,]\s*{function}\s*[,)]")).ok();
                    let urls = self.project.files.iter().filter(|f| f.file.ends_with("urls.py"));
                    used.is_some_and(|used| urls.into_iter().any(|f| used.is_match(&f.text)))
                };
                if !ROUTE.is_match(head) && !is_named() {
                    return Some(Origin::Unknown(format!("is a parameter of `{function}`, which no route names")));
                }
                let step = FlowStep {
                    file: code.file.clone(),
                    line: Some(self.start),
                    method: function.clone(),
                    code: format!("{function}("),
                };
                match self.project.sources.borrow_mut().confirm(&step, "framework-input") {
                    Input::Remote => Some(Origin::Request(here)),
                    _ => Some(Origin::Unknown(format!("is a parameter of `{function}`"))),
                }
            }
            "java" | "kt" => {
                static NUMBER: LazyLock<Regex> = LazyLock::new(|| {
                    Regex::new(r"\b(?:int|long|short|boolean|Integer|Long|Boolean|UUID)\s+\w+\s*$").unwrap()
                });
                static INPUT: LazyLock<Regex> = LazyLock::new(|| {
                    Regex::new(r"@(?:RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|ModelAttribute|MatrixVariable)\b").unwrap()
                });
                if NUMBER.is_match(parameter.trim()) {
                    return Some(Origin::Cleaned("a number".into()));
                }
                let text = parameter.contains("String ") && head.contains("Mapping");
                (INPUT.is_match(parameter) || text).then_some(Origin::Request(here))
            }
            _ => None,
        }
    }
}

impl Names for InFunction<'_, '_> {
    fn name(&self, name: &str, path: &str, depth: usize) -> Origin {
        self.project.lookups.set(self.project.lookups.get() + 1);
        if self.project.lookups.get() > MAX_LOOKUPS {
            return Origin::Unknown("comes from too many names to follow".into());
        }
        let code = &self.project.files[self.file];
        let with = |expr: &str, path: &str| match path {
            "" => expr.to_string(),
            path => format!("{expr}.{path}"),
        };
        // A request that was given another name, such as `body` in `body.name`.
        let Some((given, line)) = self.definition(code, name) else {
            return self
                .parameter(code, name)
                .unwrap_or_else(|| Origin::Unknown(format!("`{name}` gets its value outside of the function")));
        };
        let there = InFunction { project: self.project, file: self.file, line, start: self.start };
        match given {
            // A key of an object that is written out.
            Given::Value(expr) if expr.starts_with('{') && !path.is_empty() => {
                let (key, rest) = path.split_once('.').unwrap_or((path, ""));
                let mut inside = Render::default();
                pass(code, &mut inside, expr, line, 0);
                match inside.bound.iter().find(|b| b.name == key) {
                    Some(bound) => origin(&with(&bound.expr, rest), &there, depth),
                    None if !inside.spreads.is_empty() => origin(expr, &there, depth),
                    None => Origin::Absent,
                }
            }
            Given::Value(expr) => origin(&with(expr, path), &there, depth),
            Given::Part(expr, key) => origin(&with(&with(expr, &key), path), &there, depth),
            Given::Callback(before) => {
                static DATA: LazyLock<Regex> = LazyLock::new(|| {
                    Regex::new(r"(?i)(?:dao|db|model|repository|collection)\b|\b(?:find\w*|getBy\w+|getAll\w*|query|select)\(").unwrap()
                });
                match DATA.is_match(before) {
                    true => Origin::Stored(Step { file: code.file.clone(), line }),
                    false => Origin::Unknown(format!("`{name}` is given to a callback")),
                }
            }
        }
    }

    fn here(&self) -> Step {
        self.project.here(self.file, self.line)
    }
}

/// What the settings of the project say about its engines.
#[derive(Default)]
pub struct Settings {
    /// Families of code (`js`, `py` and `php`) whose engine does not escape values.
    plain: BTreeSet<&'static str>,
    /// Functions of Go templates that give markup.
    pub markup: BTreeSet<String>,
    pub rails: bool,
}

fn family(file: &str) -> &'static str {
    match extension(file) {
        "js" | "ts" | "jsx" | "tsx" | "mjs" | "cjs" => "js",
        "py" => "py",
        "php" => "php",
        "rb" => "rb",
        "go" => "go",
        _ => "",
    }
}

impl Settings {
    pub fn read(&mut self, code: &Code) {
        static OFF: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(concat!(
                r"(?:swig\.setDefaults|swig\.Swig|nunjucks\.configure)\([^;]*?\bautoescape\s*:\s*false\b",
                r"|jinja_env\.autoescape\s*=\s*False\b|['\x22]autoescape['\x22]\s*:\s*False\b|['\x22]autoescape['\x22]\s*=>\s*false\b",
                r"|\bnoEscape\s*:\s*true\b",
            ))
            .unwrap()
        });
        static MARKUP: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#""(\w+)"\s*:\s*func\s*\([^)]*\)\s*template\.(?:HTML|HTMLAttr|JS|URL|CSS)\b"#).unwrap()
        });
        static MARKUP_NAMED: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"func\s+(\w+)\s*\([^)]*\)\s*template\.(?:HTML|HTMLAttr|JS|URL|CSS)\b").unwrap()
        });
        let family = family(&code.file);
        if !family.is_empty() && OFF.is_match(&code.text) {
            self.plain.insert(family);
        }
        if family == "go" {
            self.markup.extend(MARKUP.captures_iter(&code.text).map(|c| c[1].to_string()));
            for named in MARKUP_NAMED.captures_iter(&code.text) {
                let in_map = Regex::new(&format!(r#""(\w+)"\s*:\s*{}\b"#, &named[1])).ok();
                let names = in_map.iter().flat_map(|r| r.captures_iter(&code.text));
                self.markup.extend(names.map(|c| c[1].to_string()));
            }
        }
        let rails = ["app/controllers/", "config/application.rb"].iter().any(|p| code.file.contains(p));
        self.rails |= rails;
    }
}

/// The names and objects that the argument `expr` of a render call passes.
fn pass(code: &Code, render: &mut Render, expr: &str, line: u32, depth: usize) {
    let mut expr = expr.trim().trim_start_matches('&');
    let full = render.bound.len() > MAX_BOUND || render.spreads.len() > MAX_BOUND;
    if depth > 3 || full || expr.is_empty() {
        return;
    }
    // `gin.H{…}`, `map[string]any{…}`, `Page{…}` and `dict(…)`.
    if let Some(at) = expr.find('{')
        && at > 0
        && expr[..at].chars().all(|c| c.is_alphanumeric() || matches!(c, '.' | '[' | ']' | '_' | ' '))
    {
        expr = &expr[at..];
    }
    let inner = match expr.chars().next() {
        Some('{' | '[') => Some(inside(expr, 0, expr.len())),
        _ => expr.strip_prefix("dict(").and_then(|e| e.strip_suffix(')')),
    };
    let bind = |render: &mut Render, name: &str, value: &str| {
        let name = name.trim().trim_matches(['"', '\'']).trim_start_matches(['$', '@', ':']);
        if !name.is_empty() {
            render.bound.push(Bound { name: name.to_string(), expr: value.trim().to_string(), line });
        }
    };
    if let Some(inner) = inner {
        for part in split(inner, ',').into_iter().map(str::trim).filter(|p| !p.is_empty()) {
            if let Some(spread) = part.strip_prefix("...").or_else(|| part.strip_prefix("**")) {
                pass(code, render, spread, line, depth + 1);
            } else if let Some((name, value)) = part.split_once("=>") {
                bind(render, name, value);
            } else {
                let pair = split(part, ':');
                match pair.as_slice() {
                    [name, value] => bind(render, name, value),
                    _ => match part.split_once('=') {
                        Some((name, value)) if expr.starts_with("dict(") => bind(render, name, value),
                        _ => bind(render, part, part),
                    },
                }
            }
        }
        return;
    }
    if let Some(names) = expr.strip_prefix("compact(") {
        for name in split(names.trim_end_matches(')'), ',') {
            let name = name.trim().trim_matches(['"', '\'']);
            bind(render, name, name);
        }
        return;
    }
    if expr == "locals()" {
        render.spreads.push(("*locals".to_string(), line));
        return;
    }
    render.spreads.push((expr.to_string(), line));
    if !expr.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '$') {
        return;
    }
    // What the function puts into the object: `x = {…}`, `x['a'] = …` and `x.update({…})`.
    let from = code.start_of(code.function(line));
    let text = &code.text[from..code.end_of(line).max(from)];
    let name = regex::escape(expr);
    let Ok(given) = Regex::new(&format!(
        r#"(?m)(?:^|[^\w.$]){name}(?:\.(\w+)|\[\s*["'](\w+)["']\s*\])?\s*(?::=|=)\s*|(?:^|[^\w.$]){name}\.update\("#
    )) else {
        return;
    };
    for found in given.captures_iter(text) {
        let end = from + found.get(0).map_or(0, |m| m.end());
        if code.text[end..].starts_with(['=', '>']) {
            continue;
        }
        let value = code.expression(end);
        let at = code.line_of(end);
        match found.get(1).or(found.get(2)) {
            Some(key) => render.bound.push(Bound { name: key.as_str().to_string(), expr: value.to_string(), line: at }),
            None if value.starts_with(['{', '[']) || value.starts_with("dict(") || found[0].ends_with("update(")
                // A value of a type of Go: `Page{…}` and `gin.H{…}`.
                || value.find(['{', '(']).is_some_and(|at| value[at..].starts_with('{')) =>
            {
                pass(code, render, value, at, depth + 1)
            }
            None => {}
        }
    }
}

/// The text of a literal in quotes.
fn literal(text: &str) -> Option<&str> {
    let text = text.trim();
    let quote = text.chars().next().filter(|c| matches!(c, '"' | '\'' | '`'))?;
    let inner = text.strip_prefix(quote)?.strip_suffix(quote)?;
    (!inner.contains(quote) && !inner.contains("${")).then_some(inner)
}

/// Whether what the call at `at` renders is sent to the client: it is returned or put into a response.
fn is_sent(code: &Code, at: usize) -> bool {
    static SENT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\breturn\b|\b(?:Http|HTML)?Response\(|make_response\(|\.send\(").unwrap());
    static NAMED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*([\w.]+)\s*=").unwrap());
    let line = code.line_of(at);
    // The line of the call and the one that opens the brackets around it.
    let around = &code.text[code.start_of(line.saturating_sub(1).max(1))..code.end_of(line)];
    if SENT.is_match(around) {
        return true;
    }
    let Some(name) = NAMED.captures(code.line(line)).map(|c| c[1].to_string()) else { return false };
    let used = Regex::new(&format!(r"(?m)^\s*return\b.*\b{}\b|Response\(\s*{0}\b", regex::escape(&name))).ok();
    let end = code.end_of(line + 30).min(code.text.len());
    used.is_some_and(|used| used.is_match(&code.text[code.end_of(line)..end.max(code.end_of(line))]))
}

/// The calls of one file that render templates.
pub fn renders(project: &Project, file: usize, settings: &Settings, found: &mut Vec<Render>) {
    let code = &project.files[file];
    let family = family(&code.file);
    let plain = settings.plain.contains(family);
    let new = |at: usize, templates: Vec<String>| Render {
        file,
        line: code.line_of(at),
        templates,
        plain,
        page: true,
        ..Default::default()
    };
    match extension(&code.file) {
        "py" => python(code, &new, found),
        "js" | "ts" | "mjs" | "cjs" | "jsx" | "tsx" => script(code, &new, found),
        "java" | "kt" => java(code, &new, found),
        "go" => go(code, &new, found),
        "php" => php(code, &new, found),
        "rb" => ruby(code, &new, found),
        "cs" => dotnet(code, &new, found),
        _ => {}
    }
    found.truncate(MAX_RENDERS);
}

type New<'a> = dyn Fn(usize, Vec<String>) -> Render + 'a;

fn python(code: &Code, new: &New, found: &mut Vec<Render>) {
    static CALL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\b(render_template|render_to_response|render_to_string|TemplateResponse|get_template|render)\s*\(").unwrap()
    });
    static ENVIRONMENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bEnvironment\(").unwrap());
    // Jinja escapes nothing unless it is asked to.
    let unescaped_environment = ENVIRONMENT.find_iter(&code.text).any(|m| {
        !code.expression(m.end()).contains("autoescape")
    });
    for call in CALL.captures_iter(&code.text) {
        let at = call.get(0).map_or(0, |m| m.start());
        let open = call.get(0).map_or(0, |m| m.end()) - 1;
        let (arguments, end) = code.arguments(open);
        let function = &call[1];
        // The first argument that names a template, after the request of Django and FastAPI.
        let Some(index) = arguments.iter().take(2).position(|a| literal(a).is_some()) else { continue };
        let name = literal(arguments[index]).unwrap_or_default();
        if function == "render" && (index != 1 || !arguments[0].contains("request")) {
            continue;
        }
        let mut render = new(at, vec![name.to_string()]);
        // Flask escapes by the ending of the name.
        render.plain |= [".j2", ".jinja", ".jinja2"].iter().any(|e| name.ends_with(e));
        let mut passed: Vec<&str> = arguments[index + 1..].to_vec();
        if function == "get_template" {
            // `env.get_template("x").render(…)`, at once or later by its name.
            let line = code.line(render.line);
            let chained = code.text.get(end..).filter(|t| t.trim_start().starts_with(".render("));
            let later = || {
                let name = line.split_once('=')?.0.trim();
                let used = Regex::new(&format!(r"\b{}\.render\(", regex::escape(name))).ok()?;
                used.find(&code.text[at..]).map(|m| at + m.end() - 1)
            };
            let open = chained.and_then(|t| Some(end + t.find('(')?)).or_else(later);
            let Some(open) = open else { continue };
            passed = code.arguments(open).0;
            render.line = code.line_of(open);
            render.plain |= unescaped_environment;
            render.page = is_sent(code, open);
        } else if matches!(function, "render_template" | "render_to_string") {
            render.page = is_sent(code, at);
        }
        let line = render.line;
        for argument in passed {
            match split(argument, '=').as_slice() {
                [name, value] if name.trim().chars().all(|c| c.is_alphanumeric() || c == '_') => {
                    if *name != "status" && *name != "content_type" {
                        let name = name.trim();
                        if matches!(name, "context") {
                            pass(code, &mut render, value, line, 0);
                        } else {
                            render.bound.push(Bound { name: name.into(), expr: value.trim().into(), line });
                        }
                    }
                }
                _ if argument == "request" => {}
                _ => pass(code, &mut render, argument, line, 0),
            }
        }
        found.push(render);
    }
}

fn script(code: &Code, new: &New, found: &mut Vec<Render>) {
    static CALL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\b(?:res|response|reply|ctx|h)\b(?:\s*\.\s*(?:status|code|type)\([^()]*\))?\s*\.\s*(?:render|view)\s*\(").unwrap()
    });
    for call in CALL.find_iter(&code.text) {
        let (arguments, _) = code.arguments(call.end() - 1);
        let Some(name) = arguments.first().and_then(|a| literal(a)) else { continue };
        let mut render = new(call.start(), vec![name.to_string()]);
        if let Some(data) = arguments.get(1).filter(|a| !a.starts_with("function") && !a.contains("=>")) {
            let line = render.line;
            pass(code, &mut render, data, line, 0);
        }
        found.push(render);
    }
}

fn java(code: &Code, new: &New, found: &mut Vec<Render>) {
    static VIEW: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(return\s+)"([\w./-]+)"\s*;|(?:new\s+ModelAndView\(|setViewName\(|getRequestDispatcher\()\s*"([\w./-]+)""#)
            .unwrap()
    });
    static PUT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"\.(?:addAttribute|addObject|addFlashAttribute|setAttribute|put)\(\s*"(\w+)"\s*,"#).unwrap()
    });
    let is_controller = code.text.contains("@Controller") && !code.text.contains("@RestController");
    for view in VIEW.captures_iter(&code.text) {
        let at = view.get(0).map_or(0, |m| m.start());
        let Some(name) = view.get(2).or(view.get(3)) else { continue };
        let line = code.line_of(at);
        let start = code.function(line);
        if view.get(1).is_some() {
            let above = &code.text[code.start_of(start.saturating_sub(3).max(1))..code.start_of(start)];
            if !is_controller || above.contains("@ResponseBody") {
                continue;
            }
        }
        let mut render = new(at, vec![name.as_str().to_string()]);
        // The names that the function gives the model, also after the view is made.
        let from = code.start_of(start);
        let indent = |l: &str| l.len() - l.trim_start().len();
        let own = indent(code.line(start));
        let end = (start + 1..start + MAX_FUNCTION as u32)
            .find(|n| code.start_of(*n) >= code.text.len() || code.line(*n).starts_with('}') || indent(code.line(*n)) == own && code.line(*n).trim() == "}")
            .unwrap_or(start + MAX_FUNCTION as u32);
        let body = &code.text[from..code.end_of(end).max(from)];
        for put in PUT.captures_iter(body) {
            let after = from + put.get(0).map_or(0, |m| m.end());
            let value = code.expression(after).trim();
            render.bound.push(Bound { name: put[1].to_string(), expr: value.to_string(), line: code.line_of(after) });
        }
        let open = code.text[at..].find('(').map(|i| at + i);
        if view.get(3).is_some()
            && let Some(open) = open
        {
            let (arguments, _) = code.arguments(open);
            if let [_, key, value] = arguments.as_slice()
                && let Some(key) = literal(key)
            {
                render.bound.push(Bound { name: key.into(), expr: value.to_string(), line });
            }
        }
        found.push(render);
    }
}

fn go(code: &Code, new: &New, found: &mut Vec<Render>) {
    static CALL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\.(ExecuteTemplate|Execute|HTML|Render)\s*\(").unwrap());
    static PARSED: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#""([\w./*-]+\.(?:html|htm|tmpl|gohtml|tpl))""#).unwrap());
    let plain = code.text.contains("\"text/template\"") && !code.text.contains("\"html/template\"");
    let parsed: Vec<String> = PARSED.captures_iter(&code.text).map(|c| c[1].to_string()).collect();
    for call in CALL.captures_iter(&code.text) {
        let at = call.get(0).map_or(0, |m| m.start());
        let (arguments, _) = code.arguments(call.get(0).map_or(0, |m| m.end()) - 1);
        let (names, data) = match (&call[1], arguments.as_slice()) {
            ("ExecuteTemplate" | "HTML" | "Render", [_, name, data]) => {
                let Some(name) = literal(name) else { continue };
                let mut names = vec![name.to_string()];
                names.extend(parsed.iter().cloned());
                (names, data)
            }
            ("Execute", [_, data]) if !parsed.is_empty() => (parsed.clone(), data),
            _ => continue,
        };
        let mut render = new(at, names);
        render.plain |= plain;
        let line = render.line;
        pass(code, &mut render, data, line, 0);
        found.push(render);
    }
}

fn php(code: &Code, new: &New, found: &mut Vec<Render>) {
    static CALL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:->render|\bview)\s*\(").unwrap());
    static WITH: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"^\s*->with\(\s*['"](\w+)['"]\s*,"#).unwrap());
    for call in CALL.find_iter(&code.text) {
        let (arguments, mut end) = code.arguments(call.end() - 1);
        let Some(name) = arguments.first().and_then(|a| literal(a)) else { continue };
        let dotted = (!name.contains('/') && !name.ends_with(".twig")).then(|| name.replace('.', "/"));
        let mut render = new(call.start(), vec![dotted.unwrap_or_else(|| name.to_string())]);
        let line = render.line;
        if let Some(data) = arguments.get(1) {
            pass(code, &mut render, data, line, 0);
        }
        while let Some(with) = code.text.get(end..).and_then(|t| WITH.captures(t)) {
            let after = end + with.get(0).map_or(0, |m| m.end());
            let value = code.expression(after);
            render.bound.push(Bound { name: with[1].to_string(), expr: value.trim().to_string(), line });
            end = after + value.len() + 1;
        }
        found.push(render);
    }
}

fn ruby(code: &Code, new: &New, found: &mut Vec<Render>) {
    static SINATRA: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(?:erb)\s+:(\w+)").unwrap());
    static ACTION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^(\s*)def\s+(\w+)").unwrap());
    static NAMED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"\brender\s*\(?\s*(?:template:\s*|action:\s*|partial:\s*)?[:'"]([\w/]+)"#).unwrap()
    });
    static FIELD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^\s*@(\w+)\s*=\s*").unwrap());
    for call in SINATRA.captures_iter(&code.text) {
        let at = call.get(0).map_or(0, |m| m.start());
        let mut render = new(at, vec![call[1].to_string()]);
        let line = render.line;
        let start = code.start_of(line.saturating_sub(30).max(1));
        for field in FIELD.captures_iter(&code.text[start..at]) {
            let after = start + field.get(0).map_or(0, |m| m.end());
            render.bound.push(Bound { name: field[1].into(), expr: code.expression(after).into(), line: code.line_of(after) });
        }
        found.push(render);
    }
    let Some(controller) = code.file.split_once("app/controllers/").and_then(|(_, f)| f.strip_suffix("_controller.rb"))
    else {
        return;
    };
    let actions: Vec<_> = ACTION.captures_iter(&code.text).collect();
    for (i, action) in actions.iter().enumerate() {
        let from = action.get(0).map_or(0, |m| m.start());
        let to = actions.get(i + 1).and_then(|a| a.get(0)).map_or(code.text.len(), |m| m.start());
        let body = &code.text[from..to];
        let names: Vec<String> = NAMED
            .captures_iter(body)
            .map(|c| if c[1].contains('/') { c[1].to_string() } else { format!("{controller}/{}", &c[1]) })
            .collect();
        let implicit = names.is_empty() && !body.contains("redirect_to");
        let names = if implicit { vec![format!("{controller}/{}", &action[2])] } else { names };
        if names.is_empty() {
            continue;
        }
        let at = NAMED.find(body).map_or(from, |m| from + m.start());
        let mut render = new(at, names);
        for field in FIELD.captures_iter(body) {
            let after = from + field.get(0).map_or(0, |m| m.end());
            render.bound.push(Bound { name: field[1].into(), expr: code.expression(after).into(), line: code.line_of(after) });
        }
        found.push(render);
    }
}

/// `return View(model)` of a controller of ASP.NET.
fn dotnet(code: &Code, new: &New, found: &mut Vec<Render>) {
    static CLASS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"class\s+(\w+)Controller\b").unwrap());
    static VIEW: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\breturn\s+(?:Partial)?View\s*\(").unwrap());
    static ACTION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s(\w+)\s*\(").unwrap());
    static BAG: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?:ViewBag\.(\w+)|ViewData\["(\w+)"\])\s*=\s*"#).unwrap());
    let Some(controller) = CLASS.captures(&code.text).map(|c| c[1].to_string()) else { return };
    for call in VIEW.find_iter(&code.text) {
        let (arguments, _) = code.arguments(call.end() - 1);
        let line = code.line_of(call.start());
        let start = code.function(line);
        let action = ACTION.captures(code.line(start)).map(|c| c[1].to_string()).unwrap_or_default();
        let named = arguments.first().and_then(|a| literal(a));
        let mut render = new(call.start(), vec![format!("{controller}/{}", named.unwrap_or(&action))]);
        let from = code.start_of(start);
        for bag in BAG.captures_iter(&code.text[from..call.start()]) {
            let after = from + bag.get(0).map_or(0, |m| m.end());
            let name = bag.get(1).or(bag.get(2)).map_or("", |m| m.as_str());
            render.bound.push(Bound { name: name.into(), expr: code.expression(after).into(), line: code.line_of(after) });
        }
        if named.is_none()
            && let Some(model) = arguments.first()
        {
            render.spreads.push((model.to_string(), line));
        }
        found.push(render);
    }
}

/// The names that the code gives to every template.
pub fn globals(project: &Project, file: usize, found: &mut Vec<Global>) {
    static GLOBAL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"\b(?:res\.locals|app\.locals|ctx\.state|\bg)\.(\w+)\s*=\s*"#).unwrap()
    });
    static PROCESSOR: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?ms)^\s*@[\w.]*context_processor\b.*?^\s+return\s+").unwrap()
    });
    let code = &project.files[file];
    for global in GLOBAL.captures_iter(&code.text) {
        let after = global.get(0).map_or(0, |m| m.end());
        if code.text[after..].starts_with('=') || found.len() > MAX_BOUND {
            continue;
        }
        let bound = Bound { name: global[1].into(), expr: code.expression(after).into(), line: code.line_of(after) };
        found.push(Global { file, bound });
    }
    for processor in PROCESSOR.find_iter(&code.text) {
        let value = code.expression(processor.end());
        let mut render = Render::default();
        pass(code, &mut render, value, code.line_of(processor.end()), 0);
        found.extend(render.bound.into_iter().map(|bound| Global { file, bound }));
    }
}

/// Where the value of `name`, of which `path` is taken, comes from in what `render` passes.
pub fn passed(project: &Project, render: &Render, globals: &[Global], name: &str, path: &str) -> Option<Origin> {
    let code = &project.files[render.file];
    let mut found: Option<Origin> = None;
    let add = |found: &mut Option<Origin>, origin: Origin| {
        *found = Some(match found.take() {
            Some(old) => old.or(origin),
            None => origin,
        });
    };
    for bound in render.bound.iter().filter(|b| b.name == name) {
        // A key of a literal that is passed under the name.
        let part = path.split('.').next().unwrap_or("");
        let inner = (bound.expr.starts_with('{') && !part.is_empty()).then(|| {
            let mut inside = Render::default();
            pass(code, &mut inside, &bound.expr, bound.line, 0);
            inside.bound.into_iter().find(|b| b.name == part)
        });
        let expr = inner.flatten().map_or(bound.expr.clone(), |b| b.expr);
        add(&mut found, project.origin(render.file, bound.line, &expr));
    }
    if found.is_some() {
        return found;
    }
    for (spread, line) in &render.spreads {
        if spread == "*locals" {
            add(&mut found, project.origin(render.file, *line, name));
            continue;
        }
        let taken = match path {
            "" => format!("{spread}.{name}"),
            path => format!("{spread}.{name}.{path}"),
        };
        add(&mut found, project.origin(render.file, *line, &taken));
    }
    if found.is_some() {
        return found;
    }
    globals
        .iter()
        .filter(|g| g.bound.name == name)
        .map(|g| project.origin(g.file, g.bound.line, &g.bound.expr))
        .reduce(Origin::or)
}
