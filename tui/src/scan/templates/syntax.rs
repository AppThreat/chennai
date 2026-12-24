//! A small reader for each template language. It says which values a template writes, whether they are
//! escaped, and which other templates and names the template uses.

use super::html::{ADDRESSES, Context, Page};
use regex::Regex;
use std::sync::LazyLock;

/// The most values that are read from one template.
const MAX_VALUES: usize = 2000;
/// The most characters of one tag.
const MAX_TAG: usize = 4000;
/// The most names that one template gives to others.
const MAX_ALIASES: usize = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    /// Jinja, Django, Twig, Nunjucks, Swig and Pebble.
    Jinja,
    Ejs,
    /// Handlebars and Mustache.
    Handlebars,
    Pug,
    Thymeleaf,
    Jsp,
    Erb,
    Go,
    Blade,
    Razor,
}

/// The language of a template, by its name and what is in it. None for a file that is no template.
pub fn language(file: &str, text: &str, go_project: bool) -> Option<Lang> {
    let lower = file.to_ascii_lowercase();
    if lower.ends_with(".blade.php") {
        return Some(Lang::Blade);
    }
    static GO: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\{\{-?\s*(\.\w|define\s|template\s|range\s|with\s+[.$]|if\s+[.$])").unwrap());
    static THYMELEAF: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\bth:\w+\s*=|\bdata-th-\w+\s*=|xmlns:th\b").unwrap());
    Some(match lower.rsplit_once('.')?.1 {
        "ejs" => Lang::Ejs,
        "hbs" | "handlebars" | "mustache" => Lang::Handlebars,
        "pug" | "jade" => Lang::Pug,
        "jsp" | "jspx" | "jspf" => Lang::Jsp,
        "erb" => Lang::Erb,
        "gohtml" => Lang::Go,
        "cshtml" | "razor" => Lang::Razor,
        "twig" | "jinja" | "jinja2" | "j2" | "njk" | "swig" => Lang::Jinja,
        "tmpl" | "tpl" if go_project && GO.is_match(text) => Lang::Go,
        "tmpl" | "tpl" => Lang::Jinja,
        "html" | "htm" if THYMELEAF.is_match(text) => Lang::Thymeleaf,
        "html" | "htm" if go_project && GO.is_match(text) => Lang::Go,
        "html" | "htm" => Lang::Jinja,
        _ => return None,
    })
}

/// One value that a template writes.
#[derive(Debug, Clone)]
pub struct Value {
    /// The expression, without its filters.
    pub expr: String,
    /// The filters or functions that the template puts the value through.
    pub filters: Vec<String>,
    pub line: u32,
    pub context: Context,
    /// Whether the template itself writes it as it is.
    pub raw: bool,
}

/// A name that the template gives a value of another one, such as the variable of a loop.
#[derive(Debug, Clone)]
pub struct Alias {
    /// Empty for `.` of Go and the items of a section of Handlebars.
    pub name: String,
    pub of: String,
    /// The lines that it holds for.
    pub from: u32,
    pub to: u32,
}

#[derive(Debug, Default)]
pub struct Template {
    pub values: Vec<Value>,
    /// The templates that this one includes or extends.
    pub uses: Vec<String>,
    pub aliases: Vec<Alias>,
}

impl Template {
    /// The expression of the template for `name` on `line`, when the template gives the name a value.
    pub fn alias(&self, name: &str, line: u32) -> Option<&Alias> {
        self.aliases.iter().rfind(|a| a.name == name && a.from <= line && line <= a.to)
    }
}

pub fn read(lang: Lang, text: &str) -> Template {
    let mut reader = Reader { out: Template::default(), page: Page::default(), line: 1 };
    match lang {
        Lang::Jinja => reader.jinja(text),
        Lang::Ejs => reader.asp(text, false),
        Lang::Erb => reader.asp(text, true),
        Lang::Jsp => reader.jsp(text),
        Lang::Handlebars => reader.handlebars(text),
        Lang::Go => reader.go(text),
        Lang::Pug => reader.pug(text),
        Lang::Thymeleaf => reader.thymeleaf(text),
        Lang::Blade => reader.blade(text),
        Lang::Razor => reader.razor(text),
    }
    reader.out.values.truncate(MAX_VALUES);
    reader.out
}

/// The position of `close` in `text`, not counting one in a text in quotes.
fn end_of(text: &str, close: &str, quotes: bool) -> Option<usize> {
    let mut quote = None;
    let mut escaped = false;
    for (i, c) in text.char_indices().take(MAX_TAG) {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == q {
                quote = None;
            }
        } else if text[i..].starts_with(close) {
            return Some(i);
        } else if quotes && matches!(c, '"' | '\'' | '`') {
            quote = Some(c);
        }
    }
    None
}

/// The parts of `text` between `separator`, where it is not in brackets or quotes.
pub fn split(text: &str, separator: char) -> Vec<&str> {
    let (mut parts, mut from, mut deep, mut quote, mut escaped) = (Vec::new(), 0, 0i32, None, false);
    for (i, c) in text.char_indices() {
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
            ')' | ']' | '}' => deep -= 1,
            // `||` is no filter.
            '|' if separator == '|' && (text[i + 1..].starts_with('|') || text[..i].ends_with('|')) => {}
            c if c == separator && deep <= 0 => {
                parts.push(&text[from..i]);
                from = i + c.len_utf8();
            }
            _ => {}
        }
    }
    parts.push(&text[from..]);
    parts
}

/// The text of a literal without its quotes.
fn literal(text: &str) -> Option<&str> {
    let t = text.trim();
    let q = t.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    t[1..].split(q).next()
}

fn filter_name(filter: &str) -> String {
    let filter = filter.trim();
    filter.split(['(', ':', ' ']).next().unwrap_or(filter).to_string()
}

struct Reader {
    out: Template,
    page: Page,
    line: u32,
}

impl Reader {
    /// Markup between two tags of the template.
    fn markup(&mut self, text: &str) {
        self.page.read(text);
        self.line += text.matches('\n').count() as u32;
    }

    fn value(&mut self, expr: &str, filters: Vec<String>, raw: bool) {
        let expr = expr.trim();
        let context = self.page.context();
        self.page.wrote();
        if !expr.is_empty() && self.out.values.len() < MAX_VALUES {
            self.out.values.push(Value { expr: expr.to_string(), filters, line: self.line, context, raw });
        }
    }

    fn alias(&mut self, name: &str, of: &str) {
        let name = name.trim().trim_start_matches('$').to_string();
        let of = of.trim().to_string();
        if self.out.aliases.len() >= MAX_ALIASES {
            return;
        }
        self.out.aliases.push(Alias { name, of, from: self.line, to: u32::MAX });
    }

    /// End the last open alias, as the end of a loop or a section does.
    fn close(&mut self, open: &mut Vec<usize>) {
        if let Some(n) = open.pop() {
            for alias in self.out.aliases.iter_mut().skip(n).filter(|a| a.to == u32::MAX) {
                alias.to = self.line;
            }
        }
    }

    fn uses(&mut self, name: Option<&str>) {
        if let Some(name) = name.filter(|n| !n.is_empty()) {
            self.out.uses.push(name.to_string());
        }
    }

    /// Call `tag` for each `open … close` of `text`, and read what is between as markup.
    fn tags<'t>(&mut self, text: &'t str, opens: &[(&str, &str)], mut tag: impl FnMut(&mut Self, &str, &'t str)) {
        let mut rest = text;
        // Where each opening is next in the whole text, so that a large template is not searched again
        // for every tag.
        let mut found: Vec<Option<usize>> = opens.iter().map(|(o, _)| text.find(o)).collect();
        loop {
            let done = text.len() - rest.len();
            for (at, (open, _)) in found.iter_mut().zip(opens) {
                if at.is_some_and(|at| at < done) {
                    *at = rest.find(open).map(|i| done + i);
                }
            }
            let next = found.iter().zip(opens).filter_map(|(at, (o, c))| Some(((*at)? - done, *o, *c)));
            let Some((at, open, close)) = next.min_by_key(|n| (n.0, usize::MAX - n.1.len())) else { break };
            self.markup(&rest[..at]);
            let inner = &rest[at + open.len()..];
            // Quotes do not count in a comment.
            let is_comment = open.ends_with('#') || open.ends_with("--") || open.ends_with('*') || open.ends_with('!');
            let Some(end) = end_of(inner, close, !is_comment) else {
                self.markup(open);
                rest = inner;
                continue;
            };
            tag(self, open, &inner[..end]);
            self.line += inner[..end].matches('\n').count() as u32;
            rest = &inner[end + close.len()..];
        }
        self.markup(rest);
    }

    fn jinja(&mut self, text: &str) {
        // Whether values are escaped, innermost last.
        let mut escaping: Vec<bool> = Vec::new();
        let mut open = Vec::new();
        let mut verbatim = false;
        let mut in_macro: Option<usize> = None;
        self.tags(text, &[("{{", "}}"), ("{%", "%}"), ("{#", "#}")], |reader, tag, inner| {
            let inner = inner.trim_matches(['-', '+']).trim();
            let (word, rest) = inner.split_once(char::is_whitespace).unwrap_or((inner, ""));
            if verbatim {
                verbatim = !(tag == "{%" && matches!(word, "endraw" | "endverbatim"));
                return;
            }
            match (tag, word) {
                ("{{", _) => {
                    let mut parts = split(inner, '|').into_iter();
                    let expr = parts.next().unwrap_or("");
                    let filters: Vec<String> = parts.map(filter_name).collect();
                    let raw = filters.iter().any(|f| matches!(f.as_str(), "safe" | "raw" | "safeseq"))
                        || expr.trim_start().starts_with("Markup(")
                        || escaping.last() == Some(&false);
                    reader.value(expr, filters, raw);
                }
                ("{%", "raw" | "verbatim") => verbatim = true,
                ("{%", "autoescape") => escaping.push(!matches!(rest.trim(), "false" | "off" | "False")),
                ("{%", "endautoescape") => {
                    escaping.pop();
                }
                ("{%", "include" | "extends") => {
                    let name = rest.trim().trim_start_matches('[');
                    reader.uses(literal(name));
                }
                ("{%", "set") => {
                    if let Some((name, of)) = rest.split_once('=') {
                        reader.alias(name, of);
                    }
                }
                ("{%", "for") => {
                    open.push(reader.out.aliases.len());
                    if let Some((names, of)) = rest.split_once(" in ") {
                        let of = split(of, '|')[0].split(" if ").next().unwrap_or("");
                        let of = of.trim().trim_end_matches("()");
                        let of = of.trim_end_matches(".items").trim_end_matches(".all").trim_end_matches(".values");
                        for name in names.trim_matches(['(', ')']).split(',') {
                            reader.alias(name, of);
                        }
                    }
                }
                ("{%", "with") => {
                    open.push(reader.out.aliases.len());
                    if let Some((of, name)) = rest.split_once(" as ") {
                        reader.alias(name, of);
                    } else {
                        static PAIR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(\w+)\s*=\s*([^\s,]+)").unwrap());
                        for pair in PAIR.captures_iter(rest) {
                            reader.alias(&pair[1], &pair[2]);
                        }
                    }
                }
                ("{%", "endfor" | "endwith") => reader.close(&mut open),
                ("{%", "macro") => {
                    in_macro = Some(reader.out.aliases.len());
                    let arguments = rest.split_once('(').map_or("", |(_, a)| a);
                    for name in arguments.split(',') {
                        let name = name.split('=').next().unwrap_or("").trim().trim_end_matches(')');
                        if !name.is_empty() {
                            reader.alias(name, "an argument of a macro()");
                        }
                    }
                }
                ("{%", "endmacro") => {
                    if let Some(n) = in_macro.take() {
                        reader.close(&mut vec![n]);
                    }
                }
                _ => {}
            }
        });
    }

    /// EJS and ERB.
    fn asp(&mut self, text: &str, ruby: bool) {
        static LOOP: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(concat!(
                r"\bfor\s*\(\s*(?:var|let|const)?\s*(\w+)\s+(?:of|in)\s+([\w.]+)",
                r"|([\w.@]+)\.(?:forEach|map|each|each_with_index)\s*(?:\(\s*(?:function\s*)?\(?\s*(\w+)|(?:do|\{)\s*\|\s*(\w+))",
            ))
            .unwrap()
        });
        static ASSIGN: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^\s*(?:(?:var|let|const)\s+)?(\w+)\s*=\s*([^=;][^;]*)").unwrap());
        static INCLUDE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r#"\b(?:include\s*\(?|render\s*\(?\s*(?:partial:\s*)?)\s*["']([\w./-]+)["']"#).unwrap());
        self.tags(text, &[("<%%", "%>"), ("<%#", "%>"), ("<%==", "%>"), ("<%=", "%>"), ("<%-", "%>"), ("<%_", "%>"), ("<%", "%>")], |reader, tag, inner| {
            let code = inner.trim().trim_end_matches(['-', '_']).trim().trim_end_matches(';');
            for include in INCLUDE.captures_iter(code) {
                reader.uses(Some(&include[1]));
            }
            // `<%- x` of ERB only trims the line.
            let writes = match tag {
                "<%=" => Some(false),
                "<%==" => Some(true),
                "<%-" if !ruby => Some(true),
                _ => None,
            };
            let Some(raw) = writes else {
                if tag != "<%#" && tag != "<%%" {
                    for found in LOOP.captures_iter(code) {
                        let name = found.get(1).or(found.get(4)).or(found.get(5));
                        let of = found.get(2).or(found.get(3));
                        if let (Some(name), Some(of)) = (name, of) {
                            reader.alias(name.as_str(), of.as_str().trim_start_matches('@'));
                        }
                    }
                    if let Some(found) = ASSIGN.captures(code) {
                        reader.alias(&found[1], &found[2]);
                    }
                }
                return;
            };
            if code.starts_with("include(") || code.starts_with("include ") {
                reader.page.wrote();
                return;
            }
            // Rails escapes, unless the value is marked as markup.
            let marked = ruby && (code.starts_with("raw ") || code.starts_with("raw(") || code.ends_with(".html_safe"));
            reader.value(code, Vec::new(), raw || marked);
        });
    }

    fn jsp(&mut self, text: &str) {
        static ATTRIBUTE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r#"([\w:.-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')"#).unwrap());
        static ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"(?:^|;)\s*(?:final\s+)?[\w<>\[\], .]+?\s+(\w+)\s*=\s*([^;]+)").unwrap()
        });
        let ignored = text.contains("isELIgnored=\"true\"");
        let attributes = |tag: &str| -> Vec<(String, String)> {
            ATTRIBUTE
                .captures_iter(tag)
                .map(|c| (c[1].to_string(), c.get(2).or(c.get(3)).map_or("", |m| m.as_str()).to_string()))
                .collect()
        };
        let el = |value: &str| {
            let inner = value.trim().strip_prefix("${")?.strip_suffix('}')?;
            Some(inner.trim().to_string())
        };
        // A tag of a library is read whole, since its attributes are not written into the page.
        let opens = [("<%--", "--%>"), ("<%@", "%>"), ("<%=", "%>"), ("<%!", "%>"), ("<%", "%>"), ("${", "}"),
            ("<c:", ">"), ("<jsp:", ">"), ("<fmt:", ">"), ("<form:", ">"), ("<spring:", ">"), ("<s:", ">"), ("<html:", ">"),
            ("<bean:", ">"), ("<logic:", ">"), ("</", ">")];
        self.tags(text, &opens, |reader, tag, inner| {
            let get = |name: &str| attributes(inner).into_iter().find(|a| a.0 == name).map(|a| a.1);
            match tag {
                "<%=" => reader.value(inner, Vec::new(), true),
                "${" if !ignored => reader.value(inner, Vec::new(), true),
                "<%" => {
                    for found in ASSIGN.captures_iter(inner) {
                        reader.alias(&found[1], &found[2]);
                    }
                }
                "<%@" => reader.uses(get("file").as_deref()),
                "<jsp:" => reader.uses(get("page").as_deref()),
                "<c:" => match inner.split([' ', '\n', '\t']).next().unwrap_or("") {
                    "out" => {
                        if let Some(expr) = get("value").and_then(|v| el(&v)) {
                            let raw = get("escapeXml").is_some_and(|v| v == "false");
                            reader.value(&expr, Vec::new(), raw);
                        }
                    }
                    "set" => {
                        if let (Some(name), Some(of)) = (get("var"), get("value").and_then(|v| el(&v))) {
                            reader.alias(&name, &of);
                        }
                    }
                    "forEach" => {
                        if let (Some(name), Some(of)) = (get("var"), get("items").and_then(|v| el(&v))) {
                            reader.alias(&name, &of);
                        }
                    }
                    "import" => reader.uses(get("url").as_deref()),
                    _ => {}
                },
                "</" => reader.markup(&format!("</{inner}>")),
                _ => {}
            }
        });
    }

    fn handlebars(&mut self, text: &str) {
        let mut open = Vec::new();
        self.tags(text, &[("{{!--", "--}}"), ("{{!", "}}"), ("{{{", "}}}"), ("{{", "}}")], |reader, tag, inner| {
            if tag.starts_with("{{!") {
                return;
            }
            let inner = inner.trim_matches('~').trim();
            let raw = tag == "{{{" || inner.starts_with('&');
            let inner = inner.trim_start_matches('&').trim();
            if let Some(partial) = inner.strip_prefix('>') {
                let name = partial.split_whitespace().next().unwrap_or("").trim_matches(['"', '\'']);
                reader.uses(Some(name));
            } else if let Some(block) = inner.strip_prefix('#') {
                let (word, rest) = block.split_once(char::is_whitespace).unwrap_or((block, ""));
                open.push(reader.out.aliases.len());
                let of = rest.split(" as ").next().unwrap_or("").trim();
                match word {
                    "each" | "with" => {
                        reader.alias("", of);
                        if let Some(names) = rest.split_once(" as |").map(|(_, n)| n.trim_end_matches('|')) {
                            for name in names.split_whitespace() {
                                reader.alias(name, of);
                            }
                        }
                    }
                    "if" | "unless" => {}
                    // A section of Mustache.
                    name if rest.is_empty() => reader.alias("", name),
                    _ => {}
                }
            } else if inner.starts_with('^') {
                open.push(reader.out.aliases.len());
            } else if inner.starts_with('/') {
                reader.close(&mut open);
            } else if inner != "else" && !inner.starts_with("else ") {
                let mut words = inner.split_whitespace();
                let first = words.next().unwrap_or("");
                let rest: Vec<&str> = words.collect();
                if rest.is_empty() {
                    reader.value(first, Vec::new(), raw);
                } else {
                    // A helper with its arguments.
                    reader.value(&format!("{first}({})", rest.join(", ")), Vec::new(), raw);
                }
            }
        });
    }

    fn go(&mut self, text: &str) {
        let mut open = Vec::new();
        self.tags(text, &[("{{/*", "*/}}"), ("{{- /*", "*/ -}}"), ("{{", "}}")], |reader, tag, inner| {
            if tag != "{{" {
                return;
            }
            let inner = inner.trim_start_matches('-').trim_end_matches('-').trim();
            let (word, rest) = inner.split_once(char::is_whitespace).unwrap_or((inner, ""));
            match word {
                "range" | "with" => {
                    open.push(reader.out.aliases.len());
                    let (names, of) = rest.split_once(":=").unwrap_or(("", rest));
                    for name in names.split(',').filter(|n| !n.trim().is_empty()) {
                        reader.alias(name, of);
                    }
                    reader.alias("", of);
                }
                "if" | "block" | "define" => {
                    open.push(reader.out.aliases.len());
                    if word == "block" {
                        reader.uses(literal(rest));
                    }
                }
                "end" => reader.close(&mut open),
                "template" => reader.uses(literal(rest)),
                "else" | "break" | "continue" => {}
                _ => {
                    if let Some((name, of)) = inner.split_once(":=").or_else(|| {
                        inner.starts_with('$').then(|| inner.split_once(" = ")).flatten()
                    }) {
                        reader.alias(name, of);
                        return;
                    }
                    let mut parts = split(inner, '|').into_iter();
                    let expr = parts.next().unwrap_or("").trim();
                    let filters = parts.map(filter_name).collect();
                    let words: Vec<&str> = split(expr, ' ').into_iter().filter(|w| !w.is_empty()).collect();
                    match words.as_slice() {
                        [function, arguments @ ..] if !arguments.is_empty() => {
                            reader.value(&format!("{function}({})", arguments.join(", ")), filters, false)
                        }
                        _ => reader.value(expr, filters, false),
                    }
                }
            }
        });
    }

    fn blade(&mut self, text: &str) {
        static DIRECTIVE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"@(?:(?:include\w*|extends|component)\s*\(\s*['"]([\w.:-]+)['"]|foreach\s*\(\s*\$([\w>-]+)\s+as\s+(?:\$\w+\s*=>\s*)?\$(\w+))"#).unwrap()
        });
        for found in DIRECTIVE.captures_iter(text) {
            if let Some(name) = found.get(1) {
                self.uses(Some(&name.as_str().replace('.', "/")));
            } else if let (Some(of), Some(name)) = (found.get(2), found.get(3)) {
                self.alias(name.as_str(), of.as_str());
            }
        }
        self.tags(text, &[("{{--", "--}}"), ("{!!", "!!}"), ("@{{", "}}"), ("{{", "}}")], |reader, tag, inner| {
            match tag {
                "{!!" => reader.value(inner, Vec::new(), true),
                "{{" => reader.value(inner, Vec::new(), false),
                _ => {}
            }
        });
    }

    fn razor(&mut self, text: &str) {
        static LOOP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"foreach\s*\(\s*(?:var|[\w<>.]+)\s+(\w+)\s+in\s+([\w.]+)").unwrap());
        for found in LOOP.captures_iter(text) {
            self.alias(&found[1], &found[2]);
        }
        self.tags(text, &[("@*", "*@"), ("Html.Raw(", ")"), ("(MarkupString)", ")")], |reader, tag, inner| {
            if tag != "@*" {
                // The end of the call, which can have brackets of its own.
                let open = inner.matches('(').count().saturating_sub(inner.matches(')').count());
                reader.value(&format!("{inner}{}", ")".repeat(open)), Vec::new(), true);
            }
        });
    }

    fn thymeleaf(&mut self, text: &str) {
        static TAG: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r#"<[A-Za-z][\w:-]*(?:\s+[^\s"'<>/=]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'<>]+))?)*\s*/?>"#).unwrap());
        static ATTRIBUTE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r#"(?:data-)?th[:-]([\w-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')"#).unwrap());
        static VARIABLE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[$*]\{([^{}]+)\}").unwrap());
        // The tags with their attributes, then what is written inline.
        let mut from = 0;
        for tag in TAG.find_iter(text) {
            self.markup(&text[from..tag.start()]);
            from = tag.start();
            for attribute in ATTRIBUTE.captures_iter(tag.as_str()) {
                let value = attribute.get(2).or(attribute.get(3)).map_or("", |m| m.as_str());
                match &attribute[1] {
                    "utext" => {
                        for variable in VARIABLE.captures_iter(value) {
                            let context = self.page.context();
                            self.value(&variable[1], Vec::new(), true);
                            if let Some(last) = self.out.values.last_mut() {
                                last.context = context;
                            }
                        }
                    }
                    "each" => {
                        if let Some((name, of)) = value.split_once(':') {
                            let name = name.split(',').next().unwrap_or(name);
                            for variable in VARIABLE.captures_iter(of) {
                                self.alias(name, &variable[1]);
                            }
                        }
                    }
                    "with" | "object" => {
                        for pair in split(value, ',') {
                            let (name, of) = pair.split_once('=').unwrap_or(("*", pair));
                            for variable in VARIABLE.captures_iter(of) {
                                self.alias(name, &variable[1]);
                            }
                        }
                    }
                    "replace" | "insert" | "include" => {
                        let name = value.trim_start_matches("~{").split("::").next().unwrap_or("");
                        self.uses(Some(name.trim().trim_end_matches('}').trim_matches(['\'', '/'])));
                    }
                    _ => {}
                }
            }
        }
        self.markup(&text[from..]);
        let (mut line, mut at) = (1, 0);
        // The page is read once, up to each value that is written inline.
        let (mut page, mut read) = (Page::default(), 0);
        static INLINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[\(\s*[$*]\{([^{}]+)\}\s*\)\]").unwrap());
        for found in INLINE.captures_iter(text) {
            let start = found.get(0).map_or(0, |m| m.start());
            line += text[at..start].matches('\n').count() as u32;
            at = start;
            page.read(&text[read..start]);
            read = start;
            let value = Value { expr: found[1].trim().to_string(), filters: Vec::new(), line, context: page.context(), raw: true };
            self.out.values.push(value);
        }
    }

    fn pug(&mut self, text: &str) {
        static EACH: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^(?:-\s*)?(?:each|for)\s+(\w+)(?:\s*,\s*\w+)?\s+(?:in|of)\s+([\w.]+)").unwrap());
        static ASSIGN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^-\s*(?:var|let|const)\s+(\w+)\s*=\s*([^;]+)").unwrap());
        static HEAD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:[A-Za-z][\w:-]*)?(?:[.#][\w-]+)*").unwrap());
        // The indent of a block that is a script or a comment, and whether it is a script.
        let mut block: Option<(usize, bool)> = None;
        let lines: Vec<&str> = text.lines().collect();
        let mut i = 0;
        while i < lines.len() {
            let line = lines[i];
            let indent = line.len() - line.trim_start().len();
            let code = line.trim();
            self.line = i as u32 + 1;
            i += 1;
            if let Some((outer, script)) = block {
                if code.is_empty() || indent > outer {
                    if script {
                        self.interpolated(code, Context::Script);
                    }
                    continue;
                }
                block = None;
            }
            if code.starts_with("//") {
                block = Some((indent, false));
            } else if let Some(found) = EACH.captures(code) {
                self.alias(&found[1], &found[2]);
            } else if code.starts_with('-') {
                if let Some(found) = ASSIGN.captures(code) {
                    self.alias(&found[1], &found[2]);
                }
            } else if let Some(name) = code.strip_prefix("include ").or_else(|| code.strip_prefix("extends ")) {
                self.uses(name.split_whitespace().last());
            } else if let Some(expr) = code.strip_prefix("!=") {
                self.written(expr, Context::Text, true);
            } else if let Some(expr) = code.strip_prefix('=') {
                self.written(expr, Context::Text, false);
            } else if let Some(text) = code.strip_prefix('|') {
                self.interpolated(text, Context::Text);
            } else {
                let head = HEAD.find(code).map_or(0, |m| m.end());
                let tag = code[..head].split(['.', '#']).next().unwrap_or("");
                let script = tag == "script";
                let mut rest = code[head..].to_string();
                if rest.starts_with('(') {
                    // The attributes can go on over several lines.
                    while end_of(&rest[1..], ")", true).is_none() && i < lines.len() && rest.len() < MAX_TAG {
                        rest.push('\n');
                        rest.push_str(lines[i]);
                        i += 1;
                    }
                    let mut deep = 0;
                    let end = rest.char_indices().find(|(_, c)| {
                        deep += i32::from(*c == '(') - i32::from(*c == ')');
                        deep == 0
                    });
                    let Some((end, _)) = end else { continue };
                    self.pug_attributes(&rest[1..end]);
                    rest = rest[end + 1..].to_string();
                }
                let context = if script { Context::Script } else { Context::Text };
                let dot = code[..head].ends_with('.') && rest.is_empty() || rest.starts_with('.');
                if dot {
                    block = Some((indent, script));
                } else if let Some(expr) = rest.strip_prefix("!=") {
                    self.written(expr, context, true);
                } else if let Some(expr) = rest.strip_prefix('=') {
                    self.written(expr, context, false);
                } else {
                    self.interpolated(&rest, context);
                }
            }
        }
    }

    fn written(&mut self, expr: &str, context: Context, raw: bool) {
        // What follows `//` is a comment of JavaScript.
        let expr = end_of(expr, "//", true).map_or(expr, |end| &expr[..end]);
        self.value(expr, Vec::new(), raw);
        if let Some(last) = self.out.values.last_mut().filter(|v| v.line == self.line) {
            last.context = context;
        }
    }

    /// `#{x}` and `!{x}` in the text of Pug.
    fn interpolated(&mut self, text: &str, context: Context) {
        let mut rest = text;
        while let Some(at) = rest.find(['#', '!']) {
            let raw = rest[at..].starts_with('!');
            let inner = &rest[at + 1..];
            if let Some(inner) = inner.strip_prefix('{')
                && let Some(end) = end_of(inner, "}", true)
            {
                // A script can read the text before it: a quote before the value makes it a text.
                let in_text = context == Context::Script && rest[..at].ends_with(['"', '\'', '`']);
                self.written(&inner[..end], if in_text { Context::ScriptText } else { context }, raw);
                rest = &inner[end + 1..];
            } else {
                rest = inner;
            }
        }
    }

    fn pug_attributes(&mut self, attributes: &str) {
        for part in split(attributes, ',').into_iter().flat_map(|p| p.split('\n')) {
            let Some((name, expr)) = part.split_once('=') else { continue };
            let raw = name.ends_with('!');
            let name = name.trim_end_matches('!').split_whitespace().last().unwrap_or("");
            let expr = expr.trim();
            let address = ADDRESSES.contains(&name);
            if !expr.starts_with(['"', '\'']) && (raw || address) {
                let context = if address { Context::Url } else { Context::Attribute };
                self.written(expr, context, raw);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Context, Lang, read};

    /// The lines with a value that is written as it is.
    fn raw(lang: Lang, text: &str) -> Vec<(u32, String)> {
        read(lang, text).values.into_iter().filter(|v| v.raw).map(|v| (v.line, v.expr)).collect()
    }

    #[test]
    fn each_language_says_which_values_are_not_escaped() {
        type Case = (Lang, &'static str, &'static [(u32, &'static str)]);
        let cases: [Case; 10] = [
            (Lang::Jinja, "{{ a }}\n{{ b|safe }}\n{# {{ c|safe }} #}\n{% autoescape off %}\n{{ d }}\n{% endautoescape %}\n{{ e }}\n{% raw %}{{ f|safe }}{% endraw %}", &[(2, "b"), (5, "d")]),
            (Lang::Ejs, "<%= a %>\n<%- b %>\n<%- include('x') %>\n<%# <%- c %>", &[(2, "b")]),
            (Lang::Erb, "<%= a %>\n<%== b %>\n<%- c -%>", &[(2, "b")]),
            (Lang::Handlebars, "{{a}}\n{{{b}}}\n{{! {{{c}}} }}\n{{& d}}", &[(2, "b"), (4, "d")]),
            (Lang::Pug, "p= a\np!= b\np Hello !{c} and #{d}\n// p!= e\nbody\n  != f", &[(2, "b"), (3, "c"), (6, "f")]),
            (Lang::Thymeleaf, "<p th:text=\"${a}\">x</p>\n<p th:utext=\"${b}\">x</p>\n<p>[(${c})]</p>\n<p>[[${d}]]</p>", &[(2, "b"), (3, "c")]),
            (Lang::Jsp, "<p>${a}</p>\n<c:out value=\"${b}\"/>\n<%= c %>\n<c:if test=\"${d}\">x</c:if>\n<%-- ${e} --%>", &[(1, "a"), (3, "c")]),
            (Lang::Go, "{{ .A }}\n{{/* {{ .B }} */}}", &[]),
            (Lang::Blade, "{{ $a }}\n{!! $b !!}\n{{-- {!! $c !!} --}}", &[(2, "$b")]),
            (Lang::Razor, "@Model.A\n@Html.Raw(Model.B)", &[(2, "Model.B")]),
        ];
        for (lang, text, expected) in cases {
            let found = raw(lang, text);
            let found: Vec<(u32, &str)> = found.iter().map(|(l, e)| (*l, e.as_str())).collect();
            assert_eq!(found, expected, "{lang:?}");
        }
    }

    #[test]
    fn the_context_of_a_value_is_where_it_is_written() {
        let text = "<p>{{a}}</p>\n<a href=\"{{b}}\" title='{{c}}'>x</a>\n<a href=\"/p/{{d}}\">x</a>\n\
            <script>var x = {{e}}; var y = \"{{f}}\"; // {{g}}\n</script>\n<script type=\"application/json\">{{h}}</script>\n<p>{{i}}</p>";
        let contexts: Vec<Context> = read(Lang::Jinja, text).values.iter().map(|v| v.context).collect();
        use Context::{Attribute, Script, ScriptText, Text, Url};
        assert_eq!(contexts, [Text, Url, Attribute, Attribute, Script, ScriptText, Text, Text, Text]);
    }
}
