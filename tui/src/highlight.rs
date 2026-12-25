//! Which parts of a line of source code are strings, comments, numbers and keywords, for the
//! languages that chennai analyzes. The language is told by the file extension.
//!
//! This is not a parser. It follows strings and comments from line to line, which is what a
//! reader needs, and leaves everything it does not know as plain text.

use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Keyword,
    String,
    Number,
    Comment,
}

/// A part of a line, as byte positions in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mark {
    pub start: usize,
    pub end: usize,
    pub kind: Kind,
}

/// The marks of every line of a file, in the order of the line. What has no mark is plain.
pub type Marks = Vec<Vec<Mark>>;

/// A string that begins with `open` and ends with `close`.
struct Quote {
    open: &'static str,
    close: &'static str,
    /// Whether `\` takes the meaning of the next character.
    escapes: bool,
    /// Whether it may go on in the next line.
    lines: bool,
}

const fn quote(open: &'static str) -> Quote {
    Quote { open, close: open, escapes: true, lines: false }
}

const fn long(open: &'static str, close: &'static str, escapes: bool) -> Quote {
    Quote { open, close, escapes, lines: true }
}

struct Language {
    extensions: &'static [&'static str],
    line_comments: &'static [&'static str],
    block_comments: &'static [(&'static str, &'static str)],
    /// Whether block comments can hold block comments.
    nests: bool,
    /// The longer openings come first.
    quotes: &'static [Quote],
    keywords: &'static [&'static str],
}

const C_COMMENTS: &[(&str, &str)] = &[("/*", "*/")];
const PLAIN_QUOTES: &[Quote] = &[quote("\""), quote("'")];
const TEXT_BLOCKS: &[Quote] = &[long("\"\"\"", "\"\"\"", true), quote("\""), quote("'")];

const LANGUAGES: &[Language] = &[
    Language {
        extensions: &["java"],
        line_comments: &["//"],
        block_comments: C_COMMENTS,
        nests: false,
        quotes: TEXT_BLOCKS,
        keywords: &[
            "abstract", "assert", "boolean", "break", "byte", "case", "catch", "char", "class", "continue", "default",
            "do", "double", "else", "enum", "extends", "false", "final", "finally", "float", "for", "if", "implements",
            "import", "instanceof", "int", "interface", "long", "native", "new", "null", "package", "private",
            "protected", "public", "record", "return", "short", "static", "super", "switch", "synchronized", "this",
            "throw", "throws", "true", "try", "var", "void", "volatile", "while", "yield",
        ],
    },
    Language {
        extensions: &["kt", "kts"],
        line_comments: &["//"],
        block_comments: C_COMMENTS,
        nests: true,
        quotes: TEXT_BLOCKS,
        keywords: &[
            "as", "break", "class", "companion", "continue", "data", "do", "else", "false", "for", "fun", "if", "import",
            "in", "interface", "internal", "is", "null", "object", "override", "package", "private", "protected",
            "public", "return", "sealed", "super", "suspend", "this", "throw", "true", "try", "typealias", "val", "var",
            "when", "while",
        ],
    },
    Language {
        extensions: &["scala", "sc"],
        line_comments: &["//"],
        block_comments: C_COMMENTS,
        nests: true,
        quotes: &[long("\"\"\"", "\"\"\"", false), quote("\"")],
        keywords: &[
            "abstract", "case", "catch", "class", "def", "do", "else", "enum", "extends", "false", "final", "finally",
            "for", "given", "if", "implicit", "import", "lazy", "match", "new", "null", "object", "override", "package",
            "private", "protected", "return", "sealed", "super", "then", "this", "throw", "trait", "true", "try", "type",
            "val", "var", "while", "with", "yield",
        ],
    },
    Language {
        extensions: &["js", "jsx", "mjs", "cjs", "ts", "tsx", "mts", "cts", "vue"],
        line_comments: &["//"],
        block_comments: C_COMMENTS,
        nests: false,
        quotes: &[long("`", "`", true), quote("\""), quote("'")],
        keywords: &[
            "async", "await", "break", "case", "catch", "class", "const", "continue", "debugger", "default", "delete",
            "do", "else", "enum", "export", "extends", "false", "finally", "for", "from", "function", "if", "implements",
            "import", "in", "instanceof", "interface", "let", "new", "null", "of", "private", "protected", "public",
            "readonly", "return", "static", "super", "switch", "this", "throw", "true", "try", "type", "typeof",
            "undefined", "var", "void", "while", "with", "yield",
        ],
    },
    Language {
        extensions: &["py", "pyi", "pyw"],
        line_comments: &["#"],
        block_comments: &[],
        nests: false,
        quotes: &[long("\"\"\"", "\"\"\"", true), long("'''", "'''", true), quote("\""), quote("'")],
        keywords: &[
            "False", "None", "True", "and", "as", "assert", "async", "await", "break", "case", "class", "continue", "def",
            "del", "elif", "else", "except", "finally", "for", "from", "global", "if", "import", "in", "is", "lambda",
            "match", "nonlocal", "not", "or", "pass", "raise", "return", "try", "while", "with", "yield",
        ],
    },
    Language {
        extensions: &["go"],
        line_comments: &["//"],
        block_comments: C_COMMENTS,
        nests: false,
        quotes: &[long("`", "`", false), quote("\""), quote("'")],
        keywords: &[
            "break", "case", "chan", "const", "continue", "default", "defer", "else", "fallthrough", "false", "for",
            "func", "go", "goto", "if", "import", "interface", "map", "nil", "package", "range", "return", "select",
            "struct", "switch", "true", "type", "var",
        ],
    },
    Language {
        extensions: &["rs"],
        line_comments: &["//"],
        block_comments: C_COMMENTS,
        nests: true,
        // A single quote is a character or a lifetime, which `mark` tells apart.
        quotes: &[long("r##\"", "\"##", false), long("r#\"", "\"#", false), long("\"", "\"", true)],
        keywords: &[
            "Self", "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum", "extern",
            "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref",
            "return", "self", "static", "struct", "super", "trait", "true", "type", "unsafe", "use", "where", "while",
        ],
    },
    Language {
        extensions: &["c", "h", "cc", "cpp", "cxx", "hh", "hpp", "hxx", "m", "mm"],
        line_comments: &["//"],
        block_comments: C_COMMENTS,
        nests: false,
        quotes: PLAIN_QUOTES,
        keywords: &[
            "auto", "bool", "break", "case", "catch", "char", "class", "const", "constexpr", "continue", "default",
            "delete", "do", "double", "else", "enum", "extern", "false", "float", "for", "goto", "if", "inline", "int",
            "long", "namespace", "new", "nullptr", "private", "protected", "public", "return", "short", "signed",
            "sizeof", "static", "struct", "switch", "template", "this", "throw", "true", "try", "typedef", "typename",
            "union", "unsigned", "using", "virtual", "void", "volatile", "while", "NULL",
        ],
    },
    Language {
        extensions: &["cs"],
        line_comments: &["//"],
        block_comments: C_COMMENTS,
        nests: false,
        quotes: &[long("\"\"\"", "\"\"\"", false), long("@\"", "\"", false), quote("\""), quote("'")],
        keywords: &[
            "abstract", "as", "async", "await", "base", "bool", "break", "byte", "case", "catch", "char", "class",
            "const", "continue", "decimal", "default", "delegate", "do", "double", "else", "enum", "event", "false",
            "finally", "float", "for", "foreach", "if", "in", "int", "interface", "internal", "is", "lock", "long",
            "namespace", "new", "null", "object", "out", "override", "params", "private", "protected", "public",
            "readonly", "record", "ref", "return", "sealed", "static", "string", "struct", "switch", "this", "throw",
            "true", "try", "typeof", "using", "var", "virtual", "void", "while", "yield",
        ],
    },
    Language {
        extensions: &["php"],
        line_comments: &["//", "#"],
        block_comments: C_COMMENTS,
        nests: false,
        quotes: &[long("\"", "\"", true), long("'", "'", true)],
        keywords: &[
            "abstract", "array", "as", "break", "case", "catch", "class", "const", "continue", "declare", "default", "do",
            "echo", "else", "elseif", "empty", "enum", "extends", "false", "final", "finally", "fn", "for", "foreach",
            "function", "global", "if", "implements", "include", "include_once", "instanceof", "interface", "isset",
            "match", "namespace", "new", "null", "print", "private", "protected", "public", "readonly", "require",
            "require_once", "return", "static", "switch", "throw", "trait", "true", "try", "unset", "use", "var", "while",
            "yield",
        ],
    },
    Language {
        extensions: &["rb", "rake"],
        line_comments: &["#"],
        block_comments: &[("=begin", "=end")],
        nests: false,
        quotes: PLAIN_QUOTES,
        keywords: &[
            "BEGIN", "END", "alias", "and", "begin", "break", "case", "class", "def", "do", "else", "elsif", "end",
            "ensure", "false", "for", "if", "in", "module", "next", "nil", "not", "or", "redo", "require", "rescue",
            "retry", "return", "self", "super", "then", "true", "undef", "unless", "until", "when", "while", "yield",
        ],
    },
    Language {
        extensions: &["swift"],
        line_comments: &["//"],
        block_comments: C_COMMENTS,
        nests: true,
        quotes: &[long("\"\"\"", "\"\"\"", true), quote("\"")],
        keywords: &[
            "as", "async", "await", "break", "case", "catch", "class", "continue", "default", "defer", "do", "else",
            "enum", "extension", "false", "for", "func", "guard", "if", "import", "in", "init", "is", "let", "nil",
            "private", "protocol", "public", "return", "self", "static", "struct", "switch", "throw", "throws", "true",
            "try", "var", "where", "while",
        ],
    },
];

/// Markup has comments, and strings only as the values of attributes.
const MARKUP: &[&str] = &["html", "htm", "xml", "xhtml", "gohtml", "hbs", "erb", "ejs", "jsp", "twig", "svg"];

fn extension(path: &str) -> String {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    name.rsplit_once('.').map_or_else(String::new, |(_, e)| e.to_ascii_lowercase())
}

/// Mark the lines of the file at `path`. A file of an unknown kind gets no marks.
pub fn highlight<S: AsRef<str>>(path: &str, lines: &[S]) -> Marks {
    let extension = extension(path);
    if MARKUP.contains(&extension.as_str()) {
        return markup(lines);
    }
    let Some(language) = LANGUAGES.iter().find(|l| l.extensions.contains(&extension.as_str())) else {
        return vec![Vec::new(); lines.len()];
    };
    let mut state = State::Code;
    lines.iter().map(|line| mark(language, line.as_ref(), &mut state)).collect()
}

/// What a line ends in.
enum State {
    Code,
    /// A block comment, how deep, and which of the language's pairs.
    Comment(usize, usize),
    /// A string, by the number of its quote.
    String(usize),
}

/// The position behind `close` at or after `from`, when the string ends in this line.
fn string_end(line: &str, from: usize, close: &str, escapes: bool) -> Option<usize> {
    let mut chars = line[from..].char_indices();
    while let Some((i, c)) = chars.next() {
        if escapes && c == '\\' {
            chars.next();
        } else if line[from + i..].starts_with(close) {
            return Some(from + i + close.len());
        }
    }
    None
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// The position behind the number that begins at `from`.
fn number_end(line: &str, from: usize) -> usize {
    let mut end = from;
    let mut chars = line[from..].char_indices().peekable();
    let mut last = ' ';
    while let Some((i, c)) = chars.next() {
        let goes_on = is_word(c)
            || (c == '.' && chars.peek().is_some_and(|(_, next)| next.is_ascii_digit()))
            || (matches!(c, '+' | '-') && matches!(last, 'e' | 'E') && !line[from..].starts_with("0x"));
        if !goes_on {
            break;
        }
        last = c;
        end = from + i + c.len_utf8();
    }
    end
}

/// The position behind the character literal of Rust at `from`, which a lifetime is not.
fn char_end(line: &str, from: usize) -> Option<usize> {
    let rest = &line[from + 1..];
    let first = rest.chars().next()?;
    if first == '\\' {
        return string_end(line, from + 1, "'", true);
    }
    rest[first.len_utf8()..].starts_with('\'').then(|| from + first.len_utf8() + 2)
}

fn mark(language: &Language, line: &str, state: &mut State) -> Vec<Mark> {
    let mut marks = Vec::new();
    let mut at = 0;
    // What the line begins in.
    match *state {
        State::Code => {}
        State::Comment(depth, pair) => {
            at = comment_end(language, line, 0, depth, pair, state);
            marks.push(Mark { start: 0, end: at, kind: Kind::Comment });
        }
        State::String(q) => {
            let quote = &language.quotes[q];
            let end = string_end(line, 0, quote.close, quote.escapes);
            at = end.unwrap_or(line.len());
            if end.is_some() {
                *state = State::Code;
            }
            marks.push(Mark { start: 0, end: at, kind: Kind::String });
        }
    }
    while at < line.len() {
        let rest = &line[at..];
        let Some(c) = rest.chars().next() else { break };
        if let Some(pair) = language.block_comments.iter().position(|(open, _)| rest.starts_with(open)) {
            let start = at;
            at = comment_end(language, line, at + language.block_comments[pair].0.len(), 1, pair, state);
            marks.push(Mark { start, end: at, kind: Kind::Comment });
        } else if language.line_comments.iter().any(|open| rest.starts_with(open)) {
            marks.push(Mark { start: at, end: line.len(), kind: Kind::Comment });
            break;
        } else if let Some(q) = language.quotes.iter().position(|q| {
            // A letter before it makes `r"` or `@"` part of a word.
            rest.starts_with(q.open) && !(q.open.starts_with('r') && line[..at].ends_with(is_word))
        }) {
            let quote = &language.quotes[q];
            let end = string_end(line, at + quote.open.len(), quote.close, quote.escapes);
            if end.is_none() && quote.lines {
                *state = State::String(q);
            }
            let end = end.unwrap_or(line.len());
            marks.push(Mark { start: at, end, kind: Kind::String });
            at = end;
        } else if c == '\'' && language.extensions == ["rs"] {
            match char_end(line, at) {
                Some(end) => {
                    marks.push(Mark { start: at, end, kind: Kind::String });
                    at = end;
                }
                None => at += 1,
            }
        } else if c.is_ascii_digit() && !line[..at].ends_with(is_word) {
            let end = number_end(line, at);
            marks.push(Mark { start: at, end, kind: Kind::Number });
            at = end;
        } else if is_word(c) {
            let end = rest.find(|c| !is_word(c)).map_or(line.len(), |n| at + n);
            // `$class` and `x.type` are names, not keywords.
            let member = line[..at].ends_with('$') || (line[..at].ends_with('.') && !line[..at].ends_with(".."));
            if !member && language.keywords.contains(&&line[at..end]) {
                marks.push(Mark { start: at, end, kind: Kind::Keyword });
            }
            at = end;
        } else {
            at += c.len_utf8();
        }
    }
    marks
}

/// Follow a block comment from `from`, and say where in the line it ends.
fn comment_end(
    language: &Language,
    line: &str,
    from: usize,
    mut depth: usize,
    pair: usize,
    state: &mut State,
) -> usize {
    let (open, close) = language.block_comments[pair];
    let mut at = from;
    while at < line.len() {
        let rest = &line[at..];
        if rest.starts_with(close) {
            at += close.len();
            depth -= 1;
            if depth == 0 {
                *state = State::Code;
                return at;
            }
        } else if language.nests && rest.starts_with(open) {
            at += open.len();
            depth += 1;
        } else {
            at += rest.chars().next().map_or(1, char::len_utf8);
        }
    }
    *state = State::Comment(depth, pair);
    line.len()
}

fn markup<S: AsRef<str>>(lines: &[S]) -> Marks {
    let mut in_comment = false;
    lines
        .iter()
        .map(|line| {
            let line = line.as_ref();
            let mut marks = Vec::new();
            let mut at = 0;
            while at < line.len() {
                let rest = &line[at..];
                if in_comment || rest.starts_with("<!--") {
                    let from = if in_comment { at } else { at + 4 };
                    let end = line[from..].find("-->").map(|n| from + n + 3);
                    in_comment = end.is_none();
                    let end = end.unwrap_or(line.len());
                    marks.push(Mark { start: at, end, kind: Kind::Comment });
                    at = end;
                    continue;
                }
                let Some(c) = rest.chars().next() else { break };
                if matches!(c, '"' | '\'') && line[..at].trim_end().ends_with('=') {
                    let end = string_end(line, at + 1, if c == '"' { "\"" } else { "'" }, false).unwrap_or(line.len());
                    marks.push(Mark { start: at, end, kind: Kind::String });
                    at = end;
                    continue;
                }
                at += c.len_utf8();
            }
            marks
        })
        .collect()
}

/// The marks of the files that were looked at last, so that a file is read through once and not
/// for every frame.
#[derive(Default)]
pub struct Cache {
    /// The newest is last.
    files: Vec<(String, Stamp, Arc<Marks>)>,
}

/// What tells the lines of a file apart from those read from it later.
type Stamp = (usize, usize);

/// The most files that are kept.
const KEPT: usize = 8;

impl Cache {
    /// The marks of `lines`, which are those of the file at `path` and stay where they are while
    /// they are shown.
    pub fn of(&mut self, path: &str, lines: &[String]) -> Arc<Marks> {
        let stamp = (lines.as_ptr() as usize, lines.len());
        let kept = self.files.iter().position(|(p, s, _)| p == path && *s == stamp);
        let entry = match kept {
            Some(i) => self.files.remove(i),
            None => {
                self.files.retain(|(p, ..)| p != path);
                (path.to_string(), stamp, Arc::new(highlight(path, lines)))
            }
        };
        let marks = entry.2.clone();
        self.files.push(entry);
        if self.files.len() > KEPT {
            self.files.remove(0);
        }
        marks
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each marked part with its kind, line by line.
    fn marked(path: &str, code: &str) -> Vec<Vec<(Kind, String)>> {
        let lines: Vec<&str> = code.split('\n').collect();
        highlight(path, &lines)
            .iter()
            .zip(&lines)
            .map(|(marks, line)| marks.iter().map(|m| (m.kind, line[m.start..m.end].to_string())).collect())
            .collect()
    }

    fn of(path: &str, code: &str, kind: Kind) -> Vec<String> {
        marked(path, code).into_iter().flatten().filter(|(k, _)| *k == kind).map(|(_, s)| s).collect()
    }

    #[test]
    fn keywords_strings_numbers_and_comments_of_java_are_told_apart() {
        let line = r#"public int f(String a) { return a + "x\"//y" + 0x1F + 1.5e-3; } // "no""#;
        assert_eq!(of("A.java", line, Kind::Keyword), ["public", "int", "return"]);
        assert_eq!(of("A.java", line, Kind::String), [r#""x\"//y""#]);
        assert_eq!(of("A.java", line, Kind::Number), ["0x1F", "1.5e-3"]);
        assert_eq!(of("A.java", line, Kind::Comment), [r#"// "no""#]);
    }

    #[test]
    fn a_block_comment_and_a_text_block_go_on_over_lines() {
        let code = "int a; /* one\nint b;\n*/ int c;\nString s = \"\"\"\n  int d; //\n  \"\"\"; int e;";
        let lines = marked("A.java", code);
        assert_eq!(lines[1], [(Kind::Comment, "int b;".to_string())]);
        assert_eq!(lines[2], [(Kind::Comment, "*/".to_string()), (Kind::Keyword, "int".to_string())]);
        assert_eq!(lines[4], [(Kind::String, "  int d; //".to_string())]);
        assert_eq!(lines[5], [(Kind::String, "  \"\"\"".to_string()), (Kind::Keyword, "int".to_string())]);
    }

    #[test]
    fn an_unfinished_string_ends_with_its_line() {
        let lines = marked("a.js", "const a = 'it\nconst b = 1;");
        assert_eq!(lines[1][0], (Kind::Keyword, "const".to_string()));
    }

    #[test]
    fn each_language_has_its_own_comments_and_strings() {
        assert_eq!(of("a.py", "x = '#' # y\n\"\"\"\n# not\n\"\"\"", Kind::Comment), ["# y"]);
        assert_eq!(of("a.go", "s := `a // b\nc` // d", Kind::String), ["`a // b", "c`"]);
        assert_eq!(of("a.rs", "fn f<'a>(x: &'a str) -> char { '\\'' }", Kind::String), ["'\\''"]);
        assert_eq!(of("a.rs", "/* a /* b */ c */ let", Kind::Comment), ["/* a /* b */ c */"]);
        assert_eq!(of("a.rs", "let p = r#\"a \" //\"#; // z", Kind::Comment), ["// z"]);
        assert_eq!(of("a.cs", "var p = @\"c:\\\"; // z", Kind::Comment), ["// z"]);
        assert_eq!(of("a.php", "$class = 'a'; # z", Kind::Comment), ["# z"]);
        assert!(of("a.php", "$class = 1;", Kind::Keyword).is_empty());
        assert_eq!(of("a.html", "<a href=\"x\">it's</a> <!-- y\nz --> ok", Kind::Comment), ["<!-- y", "z -->"]);
        assert_eq!(of("a.html", "<a href=\"x\">it's</a>", Kind::String), ["\"x\""]);
    }

    #[test]
    fn marks_fall_between_characters_and_an_unknown_file_has_none() {
        for path in ["a.java", "a.py", "a.rs", "a.html"] {
            let line = "é = \"ü\\é\" 'ß' // ñ 1ü <!-- ö";
            for m in &highlight(path, &[line])[0] {
                assert!(line.is_char_boundary(m.start) && line.is_char_boundary(m.end), "{path}");
            }
        }
        assert!(highlight("notes.txt", &["if \"x\" 1"])[0].is_empty());
    }

    #[test]
    fn a_file_is_marked_once_while_its_lines_stay() {
        let mut cache = Cache::default();
        let lines = vec!["int a;".to_string()];
        let first = cache.of("A.java", &lines);
        assert!(Arc::ptr_eq(&first, &cache.of("A.java", &lines)));
        let other = vec!["int a;".to_string()];
        assert!(!Arc::ptr_eq(&first, &cache.of("A.java", &other)));
        for i in 0..20 {
            cache.of(&format!("{i}.java"), &lines);
        }
        assert_eq!(cache.files.len(), KEPT);
    }
}
