//! PHP, with the `vendor` folder that Composer made for the project.

use super::{Driver, Method, Plain, by_name, closing, indented, plain, split};
use regex::Regex;
use std::sync::LazyLock;

pub const DRIVER: Driver = Driver {
    file: "driver.php",
    text: include_str!("../drivers/php.php"),
    harness: "harness.php",
    generator: "main.php",
    runs: "php",
    endings: &[".php"],
    title: "PHP",
    fetch: "composer install",
};

static FUNCTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^([ \t]*)((?:(?:public|static|final|abstract|private|protected)\s+)*)function\s+&?(\w+)\s*\(").expect("the pattern is valid")
});
static CLASS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*((?:(?:final|abstract|readonly)\s+)*)(class|trait|interface|enum)\s+(\w+)").expect("the pattern is valid")
});
static NAMESPACE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^\s*namespace\s+([\w\\]+)\s*[;{]").expect("the pattern is valid"));

/// The name and the type of a parameter.
fn parts(parameter: &str) -> (&str, &str) {
    let bare = parameter.split('=').next().unwrap_or(parameter).trim();
    bare.split_once('$').map_or((bare, ""), |(kind, name)| (name.trim(), kind.trim().trim_end_matches(['&', '.']).trim()))
}

fn kind_of(parameter: &str) -> Option<&'static str> {
    let (name, kind) = parts(parameter);
    let kind = kind.trim_start_matches('?');
    if kind.is_empty() || kind.split('|').any(|k| k == "string") {
        match by_name(name) {
            // A stream has a type of its own here, which cannot be written.
            Some("bytes" | "stream") | None if !kind.is_empty() => Some("string"),
            Some("bytes") => Some("string"),
            Some("stream") => None,
            other => other,
        }
    } else {
        None
    }
}

pub fn methods(text: &str) -> Vec<Method> {
    let namespace = NAMESPACE.captures(text).map_or(String::new(), |c| format!("\\{}", &c[1]));
    let classes: Vec<_> = CLASS.captures_iter(text).collect();
    let mut out = Vec::new();
    for c in FUNCTION.captures_iter(text) {
        let (Some(whole), Some(indent), Some(marks), Some(name)) = (c.get(0), c.get(1), c.get(2), c.get(3)) else { continue };
        let Some(end) = closing(&text[whole.end()..]) else { continue };
        let marks = marks.as_str();
        if name.as_str().starts_with("__") || ["private", "protected", "abstract"].iter().any(|m| marks.contains(m)) {
            continue;
        }
        let class = classes.iter().rfind(|k| k.get(0).is_some_and(|k| k.start() < whole.start())).filter(|_| !indent.as_str().is_empty());
        let (qualified, call) = match class {
            None => (name.as_str().to_string(), format!("{namespace}\\{}", name.as_str())),
            Some(class) => {
                let of = &class[3];
                let code = &text[class.get(0).map_or(0, |k| k.end())..];
                let made = code.split("function __construct(").nth(1).and_then(|c| Some(split(&c[..closing(c)?]))).unwrap_or_default();
                let plain = made.iter().all(|p| p.contains('=')) && !class[1].contains("abstract") && &class[2] == "class";
                let call = match marks.contains("static") {
                    true if &class[2] != "interface" && &class[2] != "trait" => format!("{namespace}\\{of}::{}", name.as_str()),
                    false if plain => format!("(new {namespace}\\{of}())->{}", name.as_str()),
                    _ => String::new(),
                };
                (format!("{of}.{}", name.as_str()), call)
            }
        };
        let parameters = split(&text[whole.end()..whole.end() + end]);
        out.push(Method {
            name: qualified,
            at: whole.start() + indent.len(),
            input: parameters.first().and_then(|p| kind_of(p)),
            parameters: parameters.join(", "),
            body: indented(text, whole.end() + end, indent.len()),
            call,
        });
    }
    out
}

fn value(parameter: &str, is_input: bool) -> Option<String> {
    let (name, kind) = parts(parameter);
    if is_input {
        return Some(if kind_of(parameter)? == "path" { "$path" } else { "$data" }.into());
    }
    let value = match kind {
        "string" => "'a'",
        "int" | "float" => "0",
        "bool" => "false",
        "array" | "iterable" => "[]",
        k if k.starts_with('?') => "null",
        "" | "mixed" => match plain(name)? {
            Plain::Map | Plain::List => "[]",
            Plain::Path => "$path",
            Plain::Folder => "'/tmp'",
            Plain::No => "false",
            Plain::Number => "0",
            Plain::Word => "'a'",
        },
        _ => return None,
    };
    Some(value.into())
}

pub fn template(method: &Method, file: &str) -> Option<String> {
    if method.call.is_empty() {
        return None;
    }
    let optional = |p: &str| p.contains('=') || p.contains("...");
    let given = super::arguments(&split(&method.parameters), value, optional)?;
    Some(format!(
        "<?php\n// Gives an input to {name}. `chennai fuzz run` calls `fuzz` for each, in a container. You can change\n\
         // it: print \"record <text>\" for each record and \"ok\" when the reader reports success, to find records\n\
         // that it leaves out, and call check($ok, \"what is wrong\") for what always has to hold.\n\
         require_once '/work/src/{file}';\n\nfunction fuzz(string $data, string $path): void\n{{\n    $result = {call}({given});\n    \
         // A generator does its work only when it is read.\n    if ($result instanceof \\Generator) {{\n        foreach ($result as $_) {{\n        }}\n    }}\n}}\n",
        name = method.name,
        call = method.call,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn functions_and_how_they_are_called() {
        let text = "<?php\nnamespace Acme\\Yaml;\n\nfinal class Parser extends Base\n{\n    public function __construct(private int $flags = 0)\n    {\n    }\n\n    \
                    public function parse(string $value, int $flags): mixed\n    {\n        return 1;\n    }\n\n    public static function parseFile(string $filename): mixed\n    {\n    }\n\n    \
                    private function parseLine(string $line) {\n    }\n}\n\nfunction decode($data, $options) {\n}\n";
        let found = methods(text);
        let all: Vec<_> = found.iter().map(|m| (m.name.as_str(), m.input, m.call.as_str())).collect();
        assert_eq!(
            all,
            [
                ("Parser.parse", Some("string"), "(new \\Acme\\Yaml\\Parser())->parse"),
                ("Parser.parseFile", Some("path"), "\\Acme\\Yaml\\Parser::parseFile"),
                ("decode", Some("string"), "\\Acme\\Yaml\\decode"),
            ]
        );
        assert!(template(&found[0], "src/Parser.php").unwrap().contains("(new \\Acme\\Yaml\\Parser())->parse($data, 0);"));
        assert!(template(&found[1], "a.php").unwrap().contains("parseFile($path)"));
        let text = text.replace("private int $flags = 0", "private Loader $loader");
        assert!(template(&methods(&text)[0], "a.php").is_none());
    }
}
