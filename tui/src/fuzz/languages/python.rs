//! Python, with the packages of the virtual environment that the project has.

use super::{Driver, Method, Plain, by_name, closing, indented, plain, split};
use regex::Regex;
use std::sync::LazyLock;

pub const DRIVER: Driver = Driver {
    file: "driver.py",
    text: include_str!("../drivers/python.py"),
    harness: "harness.py",
    generator: "main.py",
    runs: "python3",
    endings: &[".py"],
    title: "Python",
    fetch: "python3 -m venv .venv && .venv/bin/pip install -r requirements.txt",
};

static DEF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^([ \t]*)(async\s+)?def\s+(\w+)\s*\(").expect("the pattern is valid"));
static CLASS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^([ \t]*)class\s+(\w+)").expect("the pattern is valid"));

/// The name and the type of a parameter, without its default.
fn parts(parameter: &str) -> (&str, &str) {
    let bare = parameter.split('=').next().unwrap_or(parameter);
    let (name, kind) = bare.split_once(':').unwrap_or((bare, ""));
    (name.trim(), kind.trim())
}

fn kind_of(parameter: &str) -> Option<&'static str> {
    let (name, kind) = parts(parameter);
    let has = |words: &[&str]| words.iter().any(|w| kind.split(|c: char| !c.is_alphanumeric()).any(|k| k == *w));
    if kind.is_empty() {
        by_name(name)
    } else if has(&["bytes", "bytearray", "memoryview", "Buffer", "ReadableBuffer"]) {
        Some("bytes")
    } else if has(&["IO", "BinaryIO", "TextIO", "BytesIO", "StringIO", "BufferedReader", "BufferedIOBase", "RawIOBase"]) {
        Some("stream")
    } else if has(&["Path", "PathLike", "StrPath"]) {
        Some("path")
    } else if has(&["str", "AnyStr"]) {
        Some(if by_name(name) == Some("path") { "path" } else { "string" })
    } else {
        None
    }
}

pub fn methods(text: &str) -> Vec<Method> {
    let mut out = Vec::new();
    for c in DEF.captures_iter(text) {
        let (Some(whole), Some(indent), Some(name)) = (c.get(0), c.get(1), c.get(3)) else { continue };
        let Some(end) = closing(&text[whole.end()..]) else { continue };
        let all = split(&text[whole.end()..whole.end() + end]);
        let deep = indent.len();
        // The line with the class that it is in, or with the function, where nobody can call it.
        let around = text[..whole.start()].lines().rev().find(|l| !l.trim().is_empty() && !l.trim_start().starts_with(['#', ')']) && l.len() - l.trim_start().len() < deep);
        let class = match around.map(|l| CLASS.captures(l)) {
            Some(Some(class)) => Some(class[2].to_string()),
            Some(None) if deep > 0 => continue,
            _ => None,
        };
        if name.as_str().starts_with('_') || class.as_ref().is_some_and(|c| c.starts_with('_')) {
            continue;
        }
        let marks: String = text[..whole.start()].lines().rev().take_while(|l| l.trim_start().starts_with('@')).collect();
        let free = class.is_none() || marks.contains("staticmethod");
        let of_class = marks.contains("classmethod");
        let parameters = &all[usize::from(!free).min(all.len())..];
        let (qualified, call) = match &class {
            None => (name.as_str().to_string(), format!("target.{}", name.as_str())),
            Some(class) if free || of_class => (format!("{class}.{}", name.as_str()), format!("target.{class}.{}", name.as_str())),
            Some(class) => {
                // Where the object needs something to be made, a person or a model has to say what.
                let code = text.split(&format!("class {class}")).nth(1).unwrap_or_default();
                let code = code.split("\nclass ").next().unwrap_or(code);
                let made = code.split("def __init__(").nth(1).and_then(|c| Some(split(&c[..closing(c)?]))).unwrap_or_default();
                let plain = made.iter().skip(1).all(|p| p.contains('=') || p.starts_with('*')) && code.starts_with([':', '(']) && !code.starts_with("(");
                (format!("{class}.{}", name.as_str()), if plain { format!("target.{class}().{}", name.as_str()) } else { String::new() })
            }
        };
        out.push(Method {
            name: qualified,
            at: whole.start() + deep,
            input: parameters.first().and_then(|p| kind_of(p)),
            parameters: parameters.join(", "),
            body: indented(text, whole.end() + end, deep),
            call: if c.get(2).is_some() && !call.is_empty() { format!("await {call}") } else { call },
        });
    }
    out
}

fn value(parameter: &str, is_input: bool) -> Option<String> {
    let (name, kind) = parts(parameter);
    if is_input {
        let text = kind.contains("TextIO") || kind.contains("StringIO");
        return Some(match kind_of(parameter)? {
            "bytes" => "data",
            "stream" if text => "io.StringIO(data.decode(\"utf-8\", \"replace\"))",
            "stream" => "io.BytesIO(data)",
            "path" if kind.contains("Path") => "pathlib.Path(path)",
            "path" => "path",
            _ => "data.decode(\"utf-8\", \"replace\")",
        }.into());
    }
    let first = kind.split(|c: char| !c.is_alphanumeric()).find(|k| !k.is_empty()).unwrap_or_default();
    let value = match first {
        "str" => "\"a\"",
        "int" | "float" => "0",
        "bool" => "False",
        "dict" | "Dict" | "Mapping" => "{}",
        "list" | "List" | "Sequence" | "Iterable" => "[]",
        "Optional" => "None",
        "" => match plain(name)? {
            Plain::Map => "{}",
            Plain::List => "[]",
            Plain::Path => "path",
            Plain::Folder => "\"/tmp\"",
            Plain::No => "False",
            Plain::Number => "0",
            Plain::Word => "\"a\"",
        },
        _ if kind.contains("None") => "None",
        _ => return None,
    };
    Some(value.into())
}

/// The harness for a method of `file`, which is relative to the folder that `import` starts from.
pub fn template(method: &Method, file: &str) -> Option<String> {
    let module = file.trim_end_matches(".py").trim_end_matches("/__init__").replace('/', ".");
    if module.is_empty() || method.call.is_empty() || !module.split('.').all(|p| !p.is_empty() && p.chars().all(|c| c.is_alphanumeric() || c == '_')) {
        return None;
    }
    let optional = |p: &str| p.contains('=') || p.starts_with('*') || p == "/";
    let given = super::arguments(&split(&method.parameters), value, optional)?;
    let call = format!("{}({given})", method.call);
    let imports: String = ["io", "pathlib"].iter().filter(|m| call.contains(&format!("{m}."))).map(|m| format!("import {m}\n")).collect();
    let call = match call.strip_prefix("await ") {
        Some(call) => format!("asyncio.run({call})"),
        None => call,
    };
    let imports = if call.starts_with("asyncio") { format!("import asyncio\n{imports}") } else { imports };
    Some(format!(
        "# Gives an input to {name}. `chennai fuzz run` calls `fuzz` for each, in a container. You can change\n\
         # it: print \"record <text>\" for each record and \"ok\" when the reader reports success, to find records\n\
         # that it leaves out, and call check(ok, \"what is wrong\") for what always has to hold.\n\
         {imports}import importlib\n\ntarget = importlib.import_module(\"{module}\")\n\n\n\
         def fuzz(data: bytes, path: str) -> None:\n    result = {call}\n    \
         # A generator does its work only when it is read.\n    if hasattr(result, \"__next__\"):\n        for _ in result:\n            pass\n",
        name = method.name,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "import io\n\n\ndef parse(data: bytes, strict=False) -> dict:\n    for a in data:\n        pass\n\n\
        def _own(data): pass\n\n\nclass Reader:\n    def __init__(self, limit=3):\n        pass\n\n    @classmethod\n    def load(cls, fp):\n        pass\n\n    \
        def read(self, text, options):\n        def inner(data):\n            pass\n\n\nclass Other(Base):\n    def read(self, text):\n        pass\n\n\
        async def fetch(path: Path, *, retry: int) -> None:\n    pass\n";

    #[test]
    fn functions_and_how_they_are_called() {
        let found = methods(TEXT);
        let all: Vec<_> = found.iter().map(|m| (m.name.as_str(), m.input, m.call.as_str())).collect();
        assert_eq!(
            all,
            [
                ("parse", Some("bytes"), "target.parse"),
                ("Reader.load", Some("stream"), "target.Reader.load"),
                ("Reader.read", Some("string"), "target.Reader().read"),
                ("Other.read", Some("string"), ""),
                ("fetch", Some("path"), "await target.fetch"),
            ]
        );
        assert!(TEXT[found[0].body.clone()].contains("for a in") && !TEXT[found[0].body.clone()].contains("_own"));
        let text = template(&found[2], "pkg/reader/__init__.py").unwrap();
        assert!(text.contains("import_module(\"pkg.reader\")") && text.contains("target.Reader().read(data.decode(\"utf-8\", \"replace\"), {})"), "{text}");
        let text = template(&found[4], "a.py").unwrap();
        assert!(text.contains("asyncio.run(target.fetch(pathlib.Path(path)))") && text.contains("import asyncio\nimport pathlib\n"), "{text}");
        assert!(template(&found[3], "a.py").is_none() && template(&found[0], "my-file.py").is_none());
    }
}
