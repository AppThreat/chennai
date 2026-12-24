//! Where the value of an expression comes from, as far as the expression and the names in it show.
//! The same reading is used for the code that renders a page and for the template.

use super::syntax::split;
use crate::scan::rules::TO_NUMBER;
use regex::Regex;
use std::sync::LazyLock;

/// The most names and parts that are followed for one expression.
const MAX_DEPTH: usize = 8;

/// A place in the code that a value goes through.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Step {
    pub file: String,
    pub line: u32,
}

/// Where a value comes from. The order says which of two origins of one value counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// The name is not passed, so nothing is written for it.
    Absent,
    /// A fixed text or a number.
    Constant,
    /// The value is escaped or cleaned by the call or filter that is named.
    Cleaned(String),
    /// Nothing is known, and why.
    Unknown(String),
    /// A query of the program.
    Stored(Step),
    /// A request.
    Request(Step),
}

impl Origin {
    fn rank(&self) -> u8 {
        match self {
            Origin::Absent => 0,
            Origin::Constant => 1,
            Origin::Cleaned(_) => 2,
            Origin::Unknown(_) => 3,
            Origin::Stored(_) => 4,
            Origin::Request(_) => 5,
        }
    }

    /// The one of two origins of one value that counts.
    pub fn or(self, other: Origin) -> Origin {
        if other.rank() > self.rank() { other } else { self }
    }
}

/// Says where a name comes from.
pub trait Names {
    /// The origin of `name`, of which `path` is taken, such as `b.c` of `a.b.c`.
    fn name(&self, name: &str, path: &str, depth: usize) -> Origin;
    /// The place to give a request that the expression reads itself.
    fn here(&self) -> Step;
}

/// An expression that reads the request, in any of the languages.
static REQUEST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^(?:(?:self|this)\.)?request\.(?:args|form|GET|POST|values|json|data|files|cookies|headers|query_params|path_params|META|body|COOKIES|get_json|path|full_path|url|query_string|referrer)\b",
        r"|^self\.kwargs\b",
        r"|^(?:req|request)\.(?:body|query|params|headers|cookies|get\(|header\(|param\()",
        r"|^ctx\.(?:query|params|request)\b",
        r"|^\w*(?:[rR]eq|[rR]equest)\.(?:getParameter|getParameterValues|getHeader|getQueryString|getCookies|getRequestURI|getPathInfo)\(",
        r"|^(?:r|req|request)\.(?:FormValue|PostFormValue|PathValue|Cookie|Referer|UserAgent)\(",
        r"|^(?:r|req|request)\.(?:URL\.(?:Query\(\)|Path|RawQuery)|Header\.Get\(|Form\b|PostForm\b)",
        r"|^(?:c|ctx)\.(?:Query|Param|PostForm|DefaultQuery|FormValue|QueryParam|Params)\(",
        r"|^\$_(?:GET|POST|REQUEST|COOKIE)\b|^\$request->(?:query|request|cookies|headers|input|get|post|all)\b",
        r"|^request\(\)?(?:->|\(|$)",
        r"|^params(?:\[|$)|^cookies\[",
        r"|^(?:param|paramValues|header|cookie)(?:\.\w|\[)",
    ))
    .unwrap()
});
/// A chain that asks a database or the objects that stand for one.
static QUERY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\.objects\b|\.query\.|\bget_object_or_404\(|\bget_list_or_404\(|(?i:\w*(?:repository|repo|dao|mapper))\.\w+\(",
        r"|\b(?:find|findOne|findById|findAll|findBy\w+|findOneBy\w+|fetch|fetchone|fetchall|fetchAll|execute|aggregate|getBy\w+|getAll\w*|queryForObject|queryForList|QueryRow|QueryContext|getResultList|getSingleResult)\(",
    ))
    .unwrap()
});
/// Calls that make a value safe for a page, or a text that cannot carry markup.
const CLEANERS: &[&str] = &[
    "escape", "escapeHtml", "escape_html", "escapeHtml4", "htmlEscape", "escapeXml", "encodeForHTML",
    "encodeForHtml", "encodeForHTMLAttribute", "encodeForJavaScript", "encodeForURL", "forHtml", "forHtmlContent",
    "forHtmlAttribute", "forJavaScript", "sanitize", "sanitizeHtml", "sanitize_html", "sanitizeHTML", "clean",
    "clean_html", "htmlspecialchars", "htmlentities", "conditional_escape", "format_html", "HTMLEscapeString",
    "HTMLEscape", "JSEscapeString", "EscapeString", "QueryEscape", "PathEscape", "encodeURIComponent",
    "encodeURI", "urlencode", "quote_plus", "h", "e", "xss", "tojson", "toJson", "serialize_javascript",
    "len", "count", "size", "length", "isoformat", "strftime", "toISOString", "toLocaleDateString", "uuid4",
];
/// Calls that give what they get, changed in its form.
const PASSED: &[&str] = &[
    "String", "str", "toString", "ToString", "toLowerCase", "toUpperCase", "ToLower", "ToUpper", "lower", "upper",
    "title", "capitalize", "strip", "lstrip", "rstrip", "trim", "Trim", "TrimSpace", "replace", "replaceAll",
    "ReplaceAll", "sub", "split", "Split", "join", "Join", "concat", "format", "slice", "substring", "substr",
    "decodeURIComponent", "decodeURI", "unquote", "unescape", "marked", "markdown", "mark_safe", "Markup",
    "html_safe", "raw", "nl2br", "linebreaks", "linebreaksbr", "Sprintf", "Sprint", "stringify", "dict", "list",
    "parse", "loads", "decode", "HTML", "JS", "Attr", "URL", "valueOf",
];
/// Calls that give a part of what they are called on. Their arguments only say which part.
const PICKED: &[&str] = &["get", "getlist", "getOrDefault", "orElse", "first", "last"];

fn is_name(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$' || c == '@'
}

/// The end of the bracket that starts at `from`, after it.
fn closing(text: &str, from: usize) -> usize {
    let (mut deep, mut quote, mut escaped) = (0i32, None, false);
    for (i, c) in text[from..].char_indices() {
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
                if deep == 0 {
                    return from + i + 1;
                }
            }
            _ => {}
        }
    }
    text.len()
}

/// What is in the bracket that starts at `open` and ends at `end`, or up to the end of a text that does not
/// close it.
pub fn inside(text: &str, open: usize, end: usize) -> &str {
    let inner = &text[open + 1..end];
    inner.strip_suffix([')', ']', '}']).unwrap_or(inner)
}

/// The parts of an expression that are put together with an operator, when there is more than one.
fn operands(text: &str) -> Vec<&str> {
    let (mut parts, mut from, mut deep, mut quote, mut escaped) = (Vec::new(), 0, 0i32, None, false);
    let bytes = text.as_bytes();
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
        let before = if i > 0 { bytes[i - 1] } else { 0 };
        let after = bytes.get(i + 1).copied().unwrap_or(0);
        let cut = match c {
            '"' | '\'' | '`' => {
                quote = Some(c);
                false
            }
            '(' | '[' | '{' => {
                deep += 1;
                false
            }
            ')' | ']' | '}' => {
                deep -= 1;
                false
            }
            '+' | '~' => true,
            // `||`, `??` and the branches of `a ? b : c`.
            '|' => after == b'|' || before == b'|',
            '?' => after != b'.' && before != b'<',
            ':' => after != b':' && before != b':',
            // The dot that PHP puts texts together with.
            '.' => before == b' ' && after == b' ',
            '%' => before == b' ',
            ' ' => [" or ", " and ", " if ", " else "].iter().any(|w| text[i..].starts_with(w)),
            _ => false,
        };
        if cut && deep <= 0 {
            parts.push(&text[from..i]);
            let word = [" or ", " and ", " if ", " else "].iter().find(|w| c == ' ' && text[i..].starts_with(**w));
            from = i + word.map_or(c.len_utf8(), |w| w.len());
        }
    }
    parts.push(&text[from..]);
    parts.retain(|p| !p.trim().is_empty());
    parts
}

/// The names that `text` puts into a text: `${a}` of JavaScript and `{a}` of an f-string.
fn interpolated(text: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let (mark, inner) = text.strip_prefix('`').map_or(("{", text), |inner| ("${", inner));
    let mut from = 0;
    while let Some(at) = inner[from..].find(mark) {
        let open = from + at + mark.len() - 1;
        let end = closing(inner, open);
        if end > open + 1 {
            found.push(inside(inner, open, end));
        }
        from = end.max(open + 1);
    }
    found
}

/// Where the value of `expr` comes from.
pub fn origin(expr: &str, names: &dyn Names, depth: usize) -> Origin {
    let mut expr = expr.trim().trim_end_matches([';', ',']);
    if depth > MAX_DEPTH {
        return Origin::Unknown("goes through too many names to follow".into());
    }
    for word in ["await ", "new ", "yield ", "&", "*", "!"] {
        expr = expr.strip_prefix(word).unwrap_or(expr).trim_start();
    }
    let all = |parts: Vec<&str>| parts.into_iter().fold(Origin::Constant, |a, p| a.or(origin(p, names, depth + 1)));
    let parts = operands(expr);
    if parts.len() > 1 {
        return all(parts);
    }
    let Some(first) = expr.chars().next() else { return Origin::Constant };
    if matches!(first, '"' | '\'' | '`') {
        return all(if first == '`' { interpolated(expr) } else { Vec::new() });
    }
    // `f"…"`, `r'…'` and `$"…"`.
    if let Some(rest) = expr.strip_prefix(['f', 'r', 'b', 'u', '$']).filter(|r| r.starts_with(['"', '\''])) {
        return all(if matches!(first, 'f' | '$') { interpolated(rest) } else { Vec::new() });
    }
    if first.is_ascii_digit() || first == '-' || matches!(expr, "true" | "false" | "null" | "None" | "True" | "False" | "nil" | "undefined") {
        return Origin::Constant;
    }
    if matches!(first, '(' | '[' | '{') && closing(expr, 0) == expr.len() {
        let inner = inside(expr, 0, expr.len());
        let values = split(inner, ',').into_iter().map(|part| {
            let pair = split(part, ':');
            let value = if pair.len() == 2 { pair[1] } else { part.split_once("=>").map_or(part, |p| p.1) };
            value.trim().trim_start_matches("...").trim_start_matches("**")
        });
        return all(values.collect());
    }
    chain(expr, names, depth)
}

/// A name with what is taken from it and called on it: `a.b(c)[d]`.
fn chain(expr: &str, names: &dyn Names, depth: usize) -> Origin {
    let root_end = expr.find(|c| !is_name(c)).unwrap_or(expr.len());
    let root = &expr[..root_end];
    if root.is_empty() {
        return Origin::Unknown("is an expression that was not read".into());
    }
    let reads_request = REQUEST.is_match(expr);
    // The calls of the chain, with their arguments, and the names taken from the value.
    let (mut calls, mut fields) = (Vec::new(), Vec::new());
    let (mut at, mut last) = (root_end, root);
    while at < expr.len() {
        let rest = &expr[at..];
        if rest.starts_with('(') {
            let end = closing(expr, at);
            calls.push((last, inside(expr, at, end)));
            at = end;
        } else if rest.starts_with('[') {
            let end = closing(expr, at);
            let key = inside(expr, at, end).trim();
            if let Some(key) = key.strip_prefix(['"', '\'']).and_then(|k| k.strip_suffix(['"', '\''])) {
                fields.push(key);
            }
            at = end;
        } else {
            // `a.b`, `a->b`, `a::b`, `a?.b` and `a!.b`.
            let Some(skip) = ["->", "::", "?.", "!.", "."].iter().find(|s| rest.starts_with(**s)).map(|s| s.len()) else {
                break;
            };
            let from = at + skip;
            let end = expr[from..].find(|c| !is_name(c)).map_or(expr.len(), |n| from + n);
            last = &expr[from..end];
            if !expr[end..].starts_with('(') && !last.is_empty() {
                fields.push(last);
            }
            at = end;
        }
    }
    // What a call makes of its value stops the reading, from the outside in.
    for (name, _) in calls.iter().rev() {
        if CLEANERS.contains(name) || TO_NUMBER.iter().any(|n| n.rsplit('.').next() == Some(*name)) {
            return Origin::Cleaned(format!("{name}()"));
        }
        if !PASSED.contains(name) && !PICKED.contains(name) {
            break;
        }
    }
    if reads_request {
        return Origin::Request(names.here());
    }
    if QUERY.is_match(expr) {
        return Origin::Stored(names.here());
    }
    if calls.is_empty() {
        let path = fields.join(".");
        if matches!(fields.last(), Some(&"length")) {
            return Origin::Constant;
        }
        return names.name(root.trim_start_matches(['$', '@']), &path, depth + 1);
    }
    // Every call of the chain has to give back what it gets.
    // Anything else is a function of the project or of a library, and what it returns is not known.
    let unknown = calls.iter().find(|(name, _)| !PASSED.contains(name) && !PICKED.contains(name));
    if let Some((name, _)) = unknown {
        return Origin::Unknown(format!("is what `{name}()` returns"));
    }
    let called_on_name = calls.first().is_some_and(|(name, _)| *name != root);
    let mut found = match called_on_name {
        true => names.name(root.trim_start_matches(['$', '@']), "", depth + 1),
        false => Origin::Constant,
    };
    for (_, arguments) in calls.into_iter().filter(|(name, _)| !PICKED.contains(name)) {
        for argument in split(arguments, ',') {
            let value = argument.split_once('=').filter(|(n, v)| n.trim().chars().all(is_name) && !v.starts_with('='));
            found = found.or(origin(value.map_or(argument, |v| v.1), names, depth + 1));
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::{Names, Origin, Step, origin};

    struct Given;

    impl Names for Given {
        fn name(&self, name: &str, _: &str, _: usize) -> Origin {
            match name {
                "q" => Origin::Request(self.here()),
                "row" => Origin::Stored(self.here()),
                _ => Origin::Unknown(name.into()),
            }
        }
        fn here(&self) -> Step {
            Step { file: "a".into(), line: 1 }
        }
    }

    #[test]
    fn an_expression_says_where_its_value_comes_from() {
        let kind = |e: &str| match origin(e, &Given, 0) {
            Origin::Absent | Origin::Constant => "constant",
            Origin::Cleaned(_) => "cleaned",
            Origin::Unknown(_) => "unknown",
            Origin::Stored(_) => "stored",
            Origin::Request(_) => "request",
        };
        for (expr, expected) in [
            ("request.args.get('q')", "request"),
            ("req.body.name || 'x'", "request"),
            ("'<b>' + q.strip() + '</b>'", "request"),
            ("`hello ${q}`", "request"),
            ("f\"hello {q}\"", "request"),
            ("User.objects.get(id=request.GET['id'])", "stored"),
            ("row.name", "stored"),
            ("escape(q)", "cleaned"),
            ("ESAPI.encoder().encodeForHTML(q)", "cleaned"),
            ("DOMPurify.sanitize(q)", "cleaned"),
            ("int(q)", "cleaned"),
            ("re.sub(p, '', q)", "request"),
            ("cache.get(q)", "unknown"),
            ("q.get('a', '')", "request"),
            ("lookup(q)", "unknown"),
            ("\"hello\"", "constant"),
            ("{ isAdmin: true }", "constant"),
        ] {
            assert_eq!(kind(expr), expected, "{expr}");
        }
    }
}
