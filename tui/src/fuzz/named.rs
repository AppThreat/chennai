//! Where a project names a function: the places that can call it, and those that offer it to others.
//!
//! It is a search for the name as a word and no proof of a call. That nothing names a function is the
//! stronger half: then no line of the project calls it directly.

use super::{Found, Run, store};
use std::collections::{BTreeSet, HashMap};
use regex::Regex;
use std::path::Path;
use std::sync::LazyLock;

/// How many places a model is shown.
const SHOWN: usize = 12;
const MOST_SIBLINGS: usize = 40;
/// Larger files are data or were generated.
const MOST_BYTES: u64 = 4 << 20;
/// Files in which a name is a word of a text, or repeats a definition.
const NO_CODE: [&str; 8] = [".md", ".txt", ".rst", ".lock", ".d.ts", ".map", ".svg", ".html"];

/// A line of the project that names the function of a run, outside of the function itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    pub file: String,
    pub line: usize,
    pub code: String,
}

/// The first and the last line of a function that starts at `from`, by how far its lines are indented.
fn body(lines: &[&str], from: usize) -> (usize, usize) {
    let indent = |l: &str| l.len() - l.trim_start().len();
    let Some(first) = from.checked_sub(1).and_then(|at| lines.get(at)) else { return (from, from) };
    let mut last = from;
    for (at, line) in lines.iter().enumerate().skip(from).filter(|(_, l)| !l.trim().is_empty()) {
        // What closes the parameters or the body, and a directive of a preprocessor, stand as far out.
        let goes_on = line.trim_start().starts_with(['{', '}', ')', ']', '#']);
        if indent(line) < indent(first) || indent(line) == indent(first) && !goes_on {
            break;
        }
        last = at + 1;
        if indent(line) == indent(first) && line.trim_start().starts_with('}') {
            break;
        }
    }
    (from, last)
}

/// Every line outside of tests that names the function of `run`, or `None` when that cannot be told.
pub fn places(project: &Path, run: &Run) -> Option<Vec<Place>> {
    let name = run.function.rsplit(['.', ':', '/', '#', '$']).next().filter(|n| n.len() > 2)?;
    let own = run.line? as usize;
    let mut out = Vec::new();
    for file in crate::agent::patch::project_files(project).ok()? {
        if crate::scan::is_test(&file) || crate::scan::is_example(&file) || NO_CODE.iter().any(|e| file.ends_with(e)) {
            continue;
        }
        let Ok(bytes) = store::read_back(&project.join(&file), MOST_BYTES) else { continue };
        let text = String::from_utf8_lossy(&bytes);
        if text.contains('\0') || !text.contains(name) {
            continue;
        }
        let lines: Vec<&str> = text.lines().collect();
        let (from, to) = if file == run.file { body(&lines, own) } else { (0, 0) };
        for (at, line) in lines.iter().enumerate().map(|(at, l)| (at + 1, l.trim())) {
            let remark = ["//", "#", "*", "/*", "--"].iter().any(|s| line.starts_with(s));
            if !remark && !(from..=to).contains(&at) && crate::agent::ground::has_word(line, name) {
                out.push(Place { file: file.clone(), line: at, code: line.into() });
            }
        }
    }
    Some(out)
}

/// Other lines of the project that make the same call as the line that failed, such as `XDocument.Parse(`
/// for `XDocument.Load(`: a library that fails on an input fails wherever it gets one.
pub fn siblings(project: &Path, found: &Found) -> Vec<String> {
    static CALL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b([A-Za-z_]\w+)(\.|::)\w+\(").unwrap());
    let Some(own) = found.own_place() else { return Vec::new() };
    let Ok(bytes) = store::read_back(&project.join(&own.file), MOST_BYTES) else { return Vec::new() };
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let Some(line) = own.line.and_then(|l| text.lines().nth((l as usize).checked_sub(1)?)) else { return Vec::new() };
    let names: BTreeSet<String> = CALL.captures_iter(line).filter(|c| !["self", "this", "super"].contains(&&c[1])).map(|c| format!("{}{}", &c[1], &c[2])).collect();
    let ending = own.file.rsplit('.').next().unwrap_or_default();
    let mut out = Vec::new();
    for file in crate::agent::patch::project_files(project).unwrap_or_default() {
        if file.rsplit('.').next() != Some(ending) || crate::scan::is_test(&file) || crate::scan::is_example(&file) {
            continue;
        }
        let Ok(bytes) = store::read_back(&project.join(&file), MOST_BYTES) else { continue };
        for (at, line) in String::from_utf8_lossy(&bytes).lines().enumerate() {
            let calls = CALL.captures_iter(line).any(|c| names.contains(&format!("{}{}", &c[1], &c[2])));
            if calls && !(file == own.file && Some(at as u32 + 1) == own.line) {
                out.push(format!("{file}:{}: {}", at + 1, crate::agent::markdown::clip(line.trim(), 160)));
            }
        }
    }
    // What is called everywhere says nothing about this failure.
    if out.len() > MOST_SIBLINGS { Vec::new() } else { out }
}

/// Those of `names` that one line alone of all `texts` has, which is where they are defined.
pub fn once(texts: &[(String, String)], names: &BTreeSet<String>) -> BTreeSet<String> {
    let mut lines: HashMap<&str, usize> = HashMap::new();
    for line in texts.iter().filter(|(file, _)| !crate::scan::is_test(file)).flat_map(|(_, text)| text.lines()) {
        let words: BTreeSet<&str> = line.split(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '$'))).filter(|w| names.contains(*w)).collect();
        for word in words {
            *lines.entry(word).or_default() += 1;
        }
    }
    lines.into_iter().filter(|(_, count)| *count == 1).map(|(name, _)| name.to_string()).collect()
}

/// Whether `place`, as `file:line`, is inside of the function of `run`.
pub fn is_inside_of_it(project: &Path, run: &Run, place: &str) -> bool {
    let Some((file, line)) = place.rsplit_once(':') else { return false };
    let (Ok(line), Some(own)) = (line.parse::<usize>(), run.line) else { return false };
    if file != run.file {
        return false;
    }
    let text = store::read_back(&project.join(file), MOST_BYTES).unwrap_or_default();
    let text = String::from_utf8_lossy(&text);
    let (from, to) = body(&text.lines().collect::<Vec<_>>(), own as usize);
    (from..=to).contains(&line)
}

/// What a model is told of them.
pub fn told(project: &Path, run: &Run) -> String {
    match places(project, run) {
        None => String::new(),
        Some(all) if all.is_empty() => "Outside of its tests no other line of the project names this function, so nothing in it calls it by its name. Only something that registers it, such as a \
                                        decorator or a route, or users of a library to whom it is offered, can make an input reach it.".into(),
        Some(all) => {
            let some: Vec<String> = all.iter().take(SHOWN).map(|p| format!("{}:{}: {}", p.file, p.line, crate::agent::markdown::clip(&p.code, 160))).collect();
            let more = if all.len() > SHOWN { format!("\nand {} more", all.len() - SHOWN) } else { String::new() };
            format!("These lines outside of its tests name the function, and not each is a call:\n{}{more}", some.join("\n"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(file: &str, function: &str, line: u32) -> Run {
        Run { file: file.into(), function: function.into(), line: Some(line), ..Run::default() }
    }

    #[test]
    fn the_same_call_at_other_places() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("tests")).unwrap();
        let text = "class A {\n  void Own(string f) {\n    var d = XDocument.Load(f);\n  }\n  void Other(string t) {\n    var d = XDocument.Parse(t);\n    this.Own(t);\n  }\n}\n";
        std::fs::write(dir.path().join("A.cs"), text).unwrap();
        std::fs::write(dir.path().join("tests/B.cs"), text).unwrap();
        let place = |line| super::super::Place { function: "A.Own".into(), file: "A.cs".into(), line: Some(line), package: None };
        let found = |line| Found { kind: "panic".into(), stack: vec![place(line)], ..Found::default() };
        assert_eq!(siblings(dir.path(), &found(3)), ["A.cs:6: var d = XDocument.Parse(t);"]);
        assert!(siblings(dir.path(), &found(7)).is_empty() && siblings(dir.path(), &found(90)).is_empty() && siblings(dir.path(), &Found::default()).is_empty());
    }

    #[test]
    fn names_that_one_line_has() {
        let texts = [("a.js", "function one() {}\nfunction two() { two(); }\nfunction three() {}\nconst oneMore = 1;"), ("b.js", "three();"), ("b.test.js", "one();")];
        let texts = texts.map(|(f, t)| (f.to_string(), t.to_string()));
        let names = ["one", "two", "three", "four"].map(String::from).into();
        assert_eq!(once(&texts, &names), ["one", "two"].map(String::from).into());
    }

    #[test]
    fn the_lines_that_name_a_function() {
        let dir = tempfile::tempdir().unwrap();
        let put = |name: &str, text: &str| {
            std::fs::create_dir_all(dir.path().join(name).parent().unwrap()).unwrap();
            std::fs::write(dir.path().join(name), text).unwrap();
        };
        put("lib/read.js", "/** parsePlugins reads. */\nexport function parsePlugins(\n  text,\n) {\n  return text ? parsePlugins(\"\") : 1;\n}\n\nfunction parsePluginsOf() {}\n");
        put("lib/read.poku.test.js", "parsePlugins(1);\n");
        put("types/read.d.ts", "export function parsePlugins(text: string): number;\n");
        let own = run("lib/read.js", "parsePlugins", 2);
        assert_eq!(places(dir.path(), &own), Some(Vec::new()), "itself, its tests, its types and longer names do not count");
        assert!(told(dir.path(), &own).contains("no other line"));
        assert!(is_inside_of_it(dir.path(), &own, "lib/read.js:5") && is_inside_of_it(dir.path(), &own, "lib/read.js:6"));
        for other in ["lib/read.js:1", "lib/read.js:8", "lib/main.js:5", "lib/read.js"] {
            assert!(!is_inside_of_it(dir.path(), &own, other), "{other}");
        }
        put("lib/main.js", "import { parsePlugins } from \"./read.js\";\nparsePlugins(input);\n");
        assert_eq!(places(dir.path(), &own).unwrap().len(), 2);
        assert!(told(dir.path(), &own).contains("lib/main.js:2: parsePlugins(input);"));
        put("a.py", "class A:\n    def read(self,\n             x):\n        y = 1\n\n        return y\n\n    def other(self):\n        self.read(1)\n");
        let method = run("a.py", "A.read", 2);
        assert!(is_inside_of_it(dir.path(), &method, "a.py:6") && !is_inside_of_it(dir.path(), &method, "a.py:8"));
        assert_eq!(places(dir.path(), &method).unwrap().iter().filter(|p| p.file == "a.py").map(|p| p.line).collect::<Vec<_>>(), [9]);
    }
}
