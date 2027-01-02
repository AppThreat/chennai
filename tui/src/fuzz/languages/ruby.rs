//! Ruby, with the gems that `Gemfile.lock` names.

use super::{Driver, Method, Plain, by_name, indented, plain, split};
use regex::Regex;
use std::sync::LazyLock;

pub const DRIVER: Driver = Driver {
    file: "driver.rb",
    text: include_str!("../drivers/ruby.rb"),
    harness: "harness.rb",
    generator: "main.rb",
    runs: "ruby",
    endings: &[".rb"],
    title: "Ruby",
    fetch: "bundle install",
};

static DEF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^([ \t]*)(?:(?:private_class_method|module_function)[ \t]+)?def\s+(self\.)?(\w+[?!]?)[ \t]*(?:\(([^)]*)\)|([^\n=;]*))").expect("the pattern is valid")
});
static OPENS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^([ \t]*)(module|class)\s+(<<\s*self|[\w:]+)").expect("the pattern is valid"));

fn kind_of(parameter: &str) -> Option<&'static str> {
    let name = parameter.split(['=', ':']).next().unwrap_or(parameter).trim();
    if name.starts_with(['*', '&']) { None } else { by_name(name) }
}

pub fn methods(text: &str) -> Vec<Method> {
    let mut out = Vec::new();
    for c in DEF.captures_iter(text) {
        let (Some(whole), Some(indent), Some(name)) = (c.get(0), c.get(1), c.get(3)) else { continue };
        // The modules around it, by their indentation, the outermost first.
        let (mut deep, mut around, mut is_class, mut of_self, mut hidden) = (indent.len(), Vec::new(), false, c.get(2).is_some(), false);
        let mut open = true;
        for line in text[..whole.start()].lines().rev().filter(|l| !l.trim().is_empty()) {
            let at = line.len() - line.trim_start().len();
            if at == indent.len() && open && around.is_empty() {
                match line.trim() {
                    "private" | "protected" => hidden = c.get(2).is_none(),
                    "module_function" | "extend self" => of_self = true,
                    _ => {}
                }
            }
            if at >= deep {
                continue;
            }
            deep = at;
            let Some(found) = OPENS.captures(line) else { continue };
            open = false;
            if found[3].starts_with("<<") {
                (of_self, open) = (true, true);
                continue;
            }
            if around.is_empty() {
                is_class = &found[2] == "class";
            }
            around.insert(0, found[3].to_string());
        }
        if hidden || name.as_str() == "initialize" || name.as_str().starts_with('_') {
            continue;
        }
        let of = around.join("::");
        let name = name.as_str();
        let (qualified, call) = if around.is_empty() {
            (name.to_string(), name.to_string())
        } else if of_self {
            (format!("{of}.{name}"), format!("{of}.{name}"))
        } else {
            let code = text.split(&format!("class {}", around.last().map_or("", String::as_str))).nth(1).unwrap_or_default();
            let line = code.split("def initialize").nth(1).map(|c| c.lines().next().unwrap_or_default().trim_matches(|c: char| "() ".contains(c)).to_string());
            let plain = split(&line.unwrap_or_default()).iter().all(|p| p.contains('=') || p.starts_with(['*', '&']) || p.trim_end().contains(": "));
            (format!("{of}.{name}"), if is_class && plain { format!("{of}.new.{name}") } else { String::new() })
        };
        let parameters = split(c.get(4).or(c.get(5)).map_or("", |p| p.as_str()).split('#').next().unwrap_or_default());
        out.push(Method {
            name: qualified,
            at: whole.start() + indent.len(),
            input: parameters.first().and_then(|p| kind_of(p)),
            parameters: parameters.join(", "),
            body: indented(text, whole.end(), indent.len()),
            call,
        });
    }
    out
}

fn value(parameter: &str, is_input: bool) -> Option<String> {
    let name = parameter.trim();
    if is_input {
        return Some(match kind_of(parameter)? {
            "bytes" => "data.b",
            "stream" => "StringIO.new(data)",
            "path" => "path",
            _ => "data",
        }.into());
    }
    let word = name.strip_suffix(':');
    let value = match plain(word.unwrap_or(name))? {
        Plain::Map => "{}",
        Plain::List => "[]",
        Plain::Path => "path",
        Plain::Folder => "\"/tmp\"",
        Plain::No => "false",
        Plain::Number => "0",
        Plain::Word => "\"a\"",
    };
    Some(word.map_or(value.to_string(), |word| format!("{word}: {value}")))
}

pub fn template(method: &Method, file: &str) -> Option<String> {
    if method.call.is_empty() {
        return None;
    }
    let optional = |p: &str| p.contains('=') || p.starts_with(['*', '&']) || p.contains(": ");
    let given = super::arguments(&split(&method.parameters), value, optional)?;
    Some(format!(
        "# Gives an input to {name}. `chennai fuzz run` calls `fuzz` for each, in a container. You can change\n\
         # it: print \"record <text>\" for each record and \"ok\" when the reader reports success, to find records\n\
         # that it leaves out, and call check(ok, \"what is wrong\") for what always has to hold.\n\
         require \"stringio\"\nrequire \"/work/src/{file}\"\n\ndef fuzz(data, path)\n  {call}({given})\nend\n",
        name = method.name,
        call = method.call,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn methods_and_how_they_are_called() {
        let text = "module Acme\n  class Lock\n    def initialize(limit = 3)\n    end\n\n    def self.parse(text, strict: false)\n      1\n    end\n\n    \
                    def read(io, name:)\n      2\n    end\n\n    class << self\n      def load_file path\n      end\n    end\n\n    private\n\n    def parse_line(line)\n    end\n  end\n\n  \
                    module Tool\n    module_function\n\n    def decode(data)\n    end\n  end\nend\n\ndef scan(source)\nend\n";
        let found = methods(text);
        let all: Vec<_> = found.iter().map(|m| (m.name.as_str(), m.input, m.call.as_str())).collect();
        assert_eq!(
            all,
            [
                ("Acme::Lock.parse", Some("string"), "Acme::Lock.parse"),
                ("Acme::Lock.read", Some("stream"), "Acme::Lock.new.read"),
                ("Acme::Lock.load_file", Some("path"), "Acme::Lock.load_file"),
                ("Acme::Tool.decode", Some("string"), "Acme::Tool.decode"),
                ("scan", Some("string"), "scan"),
            ]
        );
        assert!(template(&found[0], "lib/a.rb").unwrap().contains("Acme::Lock.parse(data)"));
        assert!(template(&found[1], "lib/a.rb").unwrap().contains("Acme::Lock.new.read(StringIO.new(data), name: \"a\")"));
        let text = text.replace("limit = 3", "source");
        assert!(template(&methods(&text)[1], "lib/a.rb").is_none());
    }
}
