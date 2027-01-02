//! Functions whose work can multiply with each layer of the input: they look up what a name refers to, call
//! themselves for each thing that they find, and remember nothing. A small input with a few layers that refer to
//! the one before them several times then takes for ever.
//!
//! Such a function is often private, so this goes up through its callers to those that can be fuzzed. It goes by
//! names in the text, and a name counts only in the file that defines it or when one file alone does.

use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::LazyLock;

/// The most calls between the caller and the function.
const MOST_CALLS: usize = 16;
/// A shorter name from another file is too common to go by.
const SHORT: usize = 6;
/// The most places that a name can be defined in to be followed into another file.
const PLACES: usize = 1;

fn regex(text: &str) -> Regex {
    Regex::new(text).expect("the pattern is valid")
}

static DEFINED: LazyLock<Regex> = LazyLock::new(|| {
    regex(
        r"(?m)^([ \t]*)(?:(?:export|default|pub(?:\([\w ]+\))?|public|private|protected|internal|static|final|override|suspend|async|unsafe|const)\s+)*(?:(?:function\*?|def|func|fun|fn|sub)\s+(?:\([^)\n]*\)\s*)?(?:self\.|[A-Z]\w*\.)?(\w+)|(?:let\s+|var\s+)?(\w+)\s*=\s*(?:async\s+)?(?:function\b|\([^()]*\)\s*=>|\w+\s*=>))",
    )
});
static CALL: LazyLock<Regex> = LazyLock::new(|| regex(r"([A-Za-z_]\w*)\s*\("));
static EACH: LazyLock<Regex> =
    LazyLock::new(|| regex(r"\bfor\b|\bforeach\b|\bwhile\b|\.(?:flatMap|flat_map|map|some|every|any|all|forEach|for_each|filter|each|reduce|sum|Select\w*|collect)\b"));
static LOOKS_UP: LazyLock<Regex> =
    LazyLock::new(|| regex(r"(?i)resolve|look_?up|find_?\w+\(|evaluate\w*name|by_?name|\w*(?:definition|symbol|alias|ref|parent|base|extend|import|anchor|entit)\w*\b|include\b"));
static REMEMBERS: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)seen|visited|memo|cache|already|budget|\bsteps\b"));
/// Few layers are allowed, so the work stays small. A limit of 64 layers would not do that.
static SHALLOW: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)(?:depth|level|nesting)\w*\s*(?:>=?|===?)\s*\d\b"));

struct Function<'a> {
    file: usize,
    name: &'a str,
    at: usize,
    body: &'a str,
}

/// The functions of a file with their bodies, also those inside of others.
fn defined(file: usize, text: &str) -> Vec<Function<'_>> {
    DEFINED
        .captures_iter(text)
        .filter_map(|c| {
            let whole = c.get(0)?;
            let name = c.get(2).or(c.get(3))?.as_str();
            let margin = c.get(1)?.as_str();
            let mut end = whole.end();
            let mut first = true;
            for line in text[whole.end()..].split_inclusive('\n') {
                let bare = line.trim_start_matches([' ', '\t']);
                let depth = line.len() - bare.len();
                // What closes the parameters, or opens the body on a line of its own, still belongs to the head.
                let head = bare.starts_with('{') || bare.starts_with(')') && bare.trim_end().ends_with(['{', ':']);
                if !first && !bare.trim().is_empty() && depth <= margin.len() && !head {
                    break;
                }
                end += line.len();
                first = false;
            }
            Some(Function { file, name, at: c.get(2).or(c.get(3))?.start(), body: &text[whole.end()..end] })
        })
        .collect()
}

fn multiplies(function: &Function<'_>) -> bool {
    let body = function.body;
    // The name first, since most functions stop there and the rest costs more.
    body.contains(function.name) && EACH.is_match(body) && LOOKS_UP.is_match(body) && !REMEMBERS.is_match(body) && !SHALLOW.is_match(body) && super::targets::calls_itself(function.name, body)
}

/// A function whose work can multiply, as `name (file:line)`, for each function that gets to it.
pub type Reaches = BTreeMap<(String, String), String>;

/// Go through the files, each with its text.
pub fn find(files: &[(String, String)]) -> Reaches {
    let all: Vec<Function<'_>> = files.iter().enumerate().flat_map(|(n, (_, text))| defined(n, text)).collect();
    let mut by_name: HashMap<&str, Vec<usize>> = HashMap::new();
    for (n, function) in all.iter().enumerate() {
        by_name.entry(function.name).or_default().push(n);
    }
    let mut callers: HashMap<usize, BTreeSet<usize>> = HashMap::new();
    for (n, function) in all.iter().enumerate() {
        let mut seen = BTreeSet::new();
        for word in CALL.captures_iter(function.body).filter_map(|c| c.get(1)).map(|w| w.as_str()).filter(|w| seen.insert(*w)) {
            let Some(there) = by_name.get(word) else { continue };
            let here: Vec<usize> = there.iter().copied().filter(|t| all[*t].file == function.file).collect();
            let elsewhere = word.len() >= SHORT && there.len() <= PLACES;
            for to in if here.is_empty() && elsewhere { there.clone() } else { here } {
                if to != n {
                    callers.entry(to).or_default().insert(n);
                }
            }
        }
    }
    let mut out = Reaches::new();
    for (n, function) in all.iter().enumerate().filter(|(_, f)| multiplies(f)) {
        let (file, text) = &files[function.file];
        let said = format!("{} ({file}:{})", function.name, text[..function.at].matches('\n').count() + 1);
        let (mut open, mut seen) = (VecDeque::from([(n, 0)]), BTreeSet::from([n]));
        while let Some((at, calls)) = open.pop_front() {
            let key = (files[all[at].file].0.clone(), all[at].name.to_string());
            out.entry(key).or_insert_with(|| said.clone());
            if calls < MOST_CALLS {
                open.extend(callers.get(&at).into_iter().flatten().filter(|c| seen.insert(**c)).map(|c| (*c, calls + 1)));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(files: &[(&str, &str)]) -> Reaches {
        find(&files.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect::<Vec<_>>())
    }

    fn has(reaches: &Reaches, file: &str, name: &str) -> bool {
        reaches.contains_key(&(file.to_string(), name.to_string()))
    }

    const WIDE: &str = "export function widthOf(types) {\n  const width = (type) => {\n    const parts = type.parents.map((p) => resolveType(types, p));\n    \
                        return parts.reduce((n, p) => n + width(p), 1);\n  };\n  return width(types[0]);\n}\n";

    #[test]
    fn a_private_function_is_followed_up_to_its_callers() {
        let main = "import { widthOf } from './w.js';\nexport function readTypes(file) {\n  return widthOf(parse(file));\n}\nexport function other() {\n  return 1;\n}\n";
        let found = of(&[("w.js", WIDE), ("main.js", main)]);
        assert!(has(&found, "w.js", "widthOf") && has(&found, "main.js", "readTypes") && !has(&found, "main.js", "other"), "{found:?}");
        assert_eq!(found[&("main.js".to_string(), "readTypes".to_string())], "width (w.js:2)");
    }

    #[test]
    fn one_that_remembers_or_only_walks_a_tree_does_not_multiply() {
        assert!(of(&[("w.js", &WIDE.replace("const parts", "if (seen.has(type)) return 0;\n    const parts"))]).is_empty());
        let limited = |most: &str| of(&[("w.js", &WIDE.replace("(type) => {", &format!("(type, depth) => {{\n    if (depth > {most}) return 0;")))]);
        assert!(limited("3").is_empty() && !limited("64").is_empty());
        let walk = "function walk(node) {\n  for (const child of node.children) {\n    walk(child);\n  }\n}\n";
        assert!(of(&[("a.js", walk)]).is_empty());
    }

    #[test]
    fn python_and_methods() {
        let text = "class Reader:\n    def size_of(self, name):\n        total = 1\n        for base in self.definitions[name].bases:\n            total += self.size_of(base)\n        return total\n\n\
                    \x20   def read(self, text):\n        return self.size_of(text)\n\n    def other(self):\n        return 2\n";
        let found = of(&[("a.py", text)]);
        assert!(has(&found, "a.py", "size_of") && has(&found, "a.py", "read") && !has(&found, "a.py", "other"), "{found:?}");
    }
}
