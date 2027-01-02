//! What an expert would tell an agent that works with chennai: what the analysis knows and how it is
//! written down, what to look for at each kind of dangerous call, and a hint when it goes the long way.
//!
//! Atoms, slices and the reports of golem and rusi are formats of their own, which no model knows from
//! its training. Without this it searches text for what the analysis has already found.

use super::{ToolCall, ToolExecResult};
use serde_json::{Value, json};

pub const HELP: &str = "analysis_help";

const TOPICS: [&str; 8] = ["start", "schema", "flows", "calls", "access", "packages", "sinks", "fuzzing"];

/// The help, as a tool.
pub fn help_tool() -> Value {
    json!({
        "name": HELP,
        "description": "Explains the analysis of this project and how to use it: start (what to ask in which order), \
schema (the fields and tags of the slices and reports, and what they mean), flows (how to judge a path), calls (callers, \
callees and guards), access (a missing check of who may do something), packages (the SBOM), sinks (what to look for at each kind of dangerous call, and an input that \
shows it), fuzzing (from a path to a harness). Call it before you search the text of the project.",
        "input_schema": {
            "type": "object",
            "properties": {
                "topic": { "type": "string", "enum": TOPICS },
                "kind": { "type": "string", "description": "With sinks: the kind of a call as the analysis names it, such as file-io, process-exec or sql-query. Without it all are explained" },
            },
            "required": ["topic"]
        }
    })
}

/// What is known of one kind of dangerous call.
struct Danger {
    name: &'static str,
    /// Parts of the names that atom, golem and rusi give it.
    named: &'static [&'static str],
    look: &'static str,
    input: &'static str,
}

const DANGERS: [Danger; 12] = [
    Danger {
        name: "a command",
        named: &["process", "command", "shell-exec", "code-execution", "os-command", "dynamic-loading"],
        look: "Is a shell between them, can a value begin with a dash and become an option, does the input choose the program or its folder? An array of arguments stops the shell and not the option.",
        input: "$(chennai-mark), ;chennai-mark, --chennai-mark=1 and a program name from the input",
    },
    Danger {
        name: "a file",
        named: &["file", "path"],
        look: "Is the path resolved first and compared with its folder after that, with a separator at the end? Look at absolute paths, links, names of archive entries, and a check that runs before the decoding.",
        input: "../../../../chennai-mark, an absolute path, a name with %2e%2e or a backslash, and two entries of which the first is a link",
    },
    Danger {
        name: "a database query",
        named: &["sql", "nosql"],
        look: "Is the value bound, or is it put into the text? Names of tables, columns and the order cannot be bound, so they need a list of allowed ones.",
        input: "a quote, a comment sign and an object where a text is expected",
    },
    Danger {
        name: "a request to another host",
        named: &["http-client", "network", "ssrf", "rpc"],
        look: "Who chooses the host? A check of the start or the end of an address fails for user@host, other notations of 127.0.0.1, a redirect, and a name that resolves to another address later.",
        input: "https://chennai-mark.invalid/, https://good.example@chennai-mark.invalid/",
    },
    Danger {
        name: "an answer in HTML or a template",
        named: &["html", "template", "framework-output", "xss"],
        look: "Is the encoding right for the place: text, attribute, script, address? Input that becomes the template itself is code.",
        input: "<chennai-mark>, a quote with an event handler, and {{7*7}}",
    },
    Danger {
        name: "deserialization or XML",
        named: &["deserial", "xxe", "xml", "yaml"],
        look: "Can the input choose a type, or name an external entity? Look for loaders that build any object, and for limits on nesting and on expansion.",
        input: "a tag for a type of its own, an entity that refers to others ten times, and ten thousand levels of nesting",
    },
    Danger {
        name: "memory that the program manages",
        named: &["memory", "unsafe", "pointer", "native", "ffi", "mmap"],
        look: "Which number of the input becomes a length, an index or an offset, with which width and sign, and is it compared with what is left before it is used? Look for a sum or a product that overflows.",
        input: "0, 1, -1, the largest value of the type, one more than the data holds, and two numbers whose sum overflows",
    },
    Danger {
        name: "a regular expression or a parser",
        named: &["regex", "redos", "parse"],
        look: "Two repetitions next to each other that match the same, or one inside of the other, on a text that the input gives. Is its length bounded before the match?",
        input: "a hundred thousand characters that match nearly to the end",
    },
    Danger {
        name: "the properties of an object",
        named: &["prototype", "mass-assignment"],
        look: "Does a key of the input become the name of a property? A map without a prototype or a list of allowed keys stops it.",
        input: "__proto__, constructor and toString as keys and as names",
    },
    Danger {
        name: "cryptography or a secret",
        named: &["crypto", "secret", "jwt", "tls", "sensitive", "pii"],
        look: "Where do the key and the nonce come from, is the answer of a verification used, and is the algorithm taken from the message itself?",
        input: "a message that names no algorithm, a signature that is empty or cut off",
    },
    Danger {
        name: "the log",
        named: &["log"],
        look: "A line end lets the input write lines of its own, and secrets do not belong there. It is seldom more than that.",
        input: "a text with a line end and chennai-mark",
    },
    Danger {
        name: "a model of AI",
        named: &["ai-", "mcp", "llm", "prompt"],
        look: "Text of a stranger can give orders to the model. What matters is what its answer may do: follow the answer as new untrusted input.",
        input: "an order that asks for a tool call",
    },
];

fn danger(kind: &str) -> Option<&'static Danger> {
    let kind = kind.to_lowercase();
    DANGERS.iter().find(|d| d.named.iter().any(|n| kind.contains(n)))
}

/// What to do about the kinds of calls that the input reaches, for a harness or for a review.
pub fn advice<'a>(kinds: impl IntoIterator<Item = &'a str>, fuzzing: bool) -> Vec<String> {
    let mut seen: Vec<&str> = Vec::new();
    let mut out = Vec::new();
    for known in kinds.into_iter().filter_map(danger) {
        if !seen.contains(&known.name) {
            seen.push(known.name);
            out.push(if fuzzing {
                format!("It gets to {}. {} Write inputs with {}.", known.name, known.look, known.input)
            } else {
                format!("It gets to {}. {}", known.name, known.look)
            });
        }
    }
    out
}

/// The kinds of harm among these calls that an input can do by itself. What only prints or logs is left out, as
/// most functions do that.
pub fn harm<'a>(kinds: impl IntoIterator<Item = &'a str>) -> std::collections::BTreeSet<&'static str> {
    let prints = |kind: &&str| !kind.split(", ").all(|k| k.contains("log") || k.ends_with("-output"));
    kinds.into_iter().filter(prints).filter_map(danger).map(|d| d.name).collect()
}

/// The analysis that an agent has before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Atom,
    Golem,
    Rusi,
    /// Another analyzer, by its name.
    Other(&'static str),
    /// Slices in a file, without tools that ask more.
    Slices,
    None,
}

impl Source {
    pub fn of(ctx: &super::AgentCtx) -> Source {
        Source::from(ctx.engine.is_some(), ctx.backend.as_ref().map(|b| b.backend_name()))
    }

    pub fn from(atom: bool, backend: Option<&'static str>) -> Source {
        match (atom, backend) {
            (true, _) => Source::Atom,
            (_, Some("golem")) => Source::Golem,
            (_, Some("rusi")) => Source::Rusi,
            (_, Some(other)) => Source::Other(other),
            _ => Source::None,
        }
    }

    fn prefix(self) -> &'static str {
        match self {
            Source::Golem => "golem",
            Source::Rusi => "rusi",
            Source::Other(name) => name,
            _ => "atom",
        }
    }
}

const ATOM_SCHEMA: &str = "An atom is a graph of the whole program: files, methods, calls, and how data moves between them. \
`atom reachables` with the SBOM writes slices from it. Each slice is one path:
- `flows`: the steps in order. The first is where untrusted input enters, the last is the dangerous call.
- `purls`: the packages on the way, as the SBOM names them.
A step has `parentFileName`, `lineNumber` and `parentMethodName` (where it is), `label` (CALL, IDENTIFIER, METHOD_PARAMETER_IN ...), \
`name`, `fullName` and `code` (what stands there), `isExternal` (code of a package), and `tags`.
Tags say what a step means:
- entry of input: `framework-input`, `framework-route`, `cli-source`, `service-ingress`, `mcp-input`, `driver-source`
- dangerous call: `file-io`, `code-execution`, `shell-exec`, `sql`, `http-client`, `ssrf`, `path-traversal`, `framework-output`, `library-call`
- a check or a change on the way: `predicate` (a condition), `validation`, `sanitization`, `sanitizer`, and `sanitizer-<kind>`, which helps against that kind only
- `via:<file>#<line>`: a call that the path went through on its way here
- `flow-summary`: what the analysis knows of a method as a whole. It is no step of an attack.
- `pkg:...`: the package that the step is of";

const GOLEM_SCHEMA: &str = "The report of golem is made from type-checked Go. `dataFlow.slices[]` are the paths: `id` (give it as \
proof_ref), `sourceFunction`, `sourceName` and `sourceCategory` (parameter, env, cli, http-input, file), `sinkName` and `sinkCategory` \
(process-exec, filesystem, sql-query, http-client, logging, native-interop, panic), and `pathLength`. Each summary in `dataFlow.summaries[]` says \
which parameter of a function reaches which kind of sink. `securitySignals[]` are uses of security-relevant functions, with `category` and \
`enclosing`; a signal is a place to look at and not a path. `callGraph.edges[]` go from `sourceName` to `targetName` with `callType`. \
`declarations[]` and `usages[]` have their place in `range.start`.
A source `parameter` means that the function is exported and that its callers decide what comes in: look at them before you call it untrusted. \
A path of length 1 is inside one function.";

const RUSI_SCHEMA: &str = "The report of rusi is made from the source of the crates. `data_flow.slices[]` are the paths: `id` (give it as proof_ref), \
`source_function`, `source_name` and `source_category` (env, file, cli, param-0 for the first parameter, and so on), `sink_name` and `sink_category` \
(process-exec, filesystem-read, filesystem-write, filesystem-delete, network-request, sql-query), and `path_length`. `security_signals[]` are places \
to look at, and `call_graph` has the edges. Places are in `position` with `filename`, `line` and `column`.
A source `param-N` means that the callers decide what comes in: look at them before you call it untrusted. Most slices are of this sort, so start \
with env, file, cli and the endpoints. `unsafe` blocks and `as` casts of a length are where Rust can still fail badly; an index or an unwrap ends the program.";

fn schema(source: Source) -> String {
    match source {
        Source::Atom | Source::Slices => ATOM_SCHEMA.into(),
        Source::Golem => GOLEM_SCHEMA.into(),
        Source::Rusi => RUSI_SCHEMA.into(),
        Source::Other(name) => format!(
            "This project has the report of {name}. {name}_summary lists what it holds and {name}_query gives the entries of one kind with their places. Where it has data flows, each goes from a source to a sink and has an id for proof_ref."
        ),
        Source::None => "This session has no analysis of the code. bom_query and evidence_query have what the SBOM knows, and the rest has to be read.".into(),
    }
}

fn start(source: Source) -> String {
    let p = source.prefix();
    match source {
        Source::Slices => "The slices of `atom reachables` are all that is known here. Ask `code_facts` for a function or a file, and read the code only where it points.".into(),
        Source::None => schema(source),
        Source::Atom => "1. atom_summary: languages, counts, entry points.\n2. atom_flows without arguments: the most important paths from untrusted input to a dangerous call.\n3. atom_trace_back at the call of one path: every check and change on the way, with its code.\n4. atom_controlflow with controlledBy: what has to be true to get there.\n5. atom_access_map for routes that lack a check their neighbours have: no flow shows that. The topic access says how.\n6. atom_callgraph for who calls it, read_file for the few lines that decide.\n7. atom_package_uses and bom_query for what is of a package.\nA tool that gives nothing says that nothing is known, and not that it is safe.".into(),
        _ => format!("1. {p}_summary: what the report holds.\n2. {p}_flows: the paths from input to a dangerous call, each with its id.\n3. {p}_callgraph with the name of a function: its callers decide whether the input is a stranger's.\n4. {p}_detail for one function, read_file for the few lines that decide.\n5. bom_query for the packages.\nA tool that gives nothing says that nothing is known, and not that it is safe."),
    }
}

/// The answer to a call of the help.
pub fn help(source: Source, input: &Value) -> Result<String, String> {
    let p = source.prefix();
    let topic = input["topic"].as_str().unwrap_or("start");
    Ok(match topic {
        "start" => start(source),
        "schema" => schema(source),
        "flows" => "Judge a path from both ends.\n- Who controls the first step? A request or a file of a stranger counts. An option of the person who runs the program, or a file of their own, seldom does.\n- What can the last step do with the value it gets, and with which argument?\n- Every condition and change between them: does it stop this kind of misuse, for every notation of the value, and is its answer used? A check of something else is no check.\n- Is the value still the same one after the check, or is it decoded, joined or read again?\nThe claim needs the first step, the last step and the missing check, each with file and line. Without a path it is a suspicion, so say that.".into(),
        "calls" => match source {
            Source::Atom => "atom_callsites finds where a function is called, atom_callgraph who calls a method (callers) and what it calls (callees), atom_controlflow with controlledBy the conditions of a call, atom_access_map the routes with their protections. Names are regular expressions for the short name, so `.*read.*` finds more than `read`. A function that is passed as a value can have no caller in the graph.".into(),
            _ => format!("{p}_callgraph takes a part of a name and shows the edges in both directions. Calls through an interface or a trait have one edge for each type that fits, which are more than really happen."),
        },
        "access" => {
            let first = match source {
                Source::Atom => "atom_access_map lists the routes with what protects each. Start there",
                _ => "List the entry points and what each checks before it acts",
            };
            format!("A check that is missing is on no path, so no flow can show or refute it. {first}, and compare neighbours: two routes for one kind of record should ask the same questions.\n- Is the caller known at all (CWE-306), allowed to do this (CWE-862, CWE-863), and is the record theirs (CWE-639)? These are three checks, and the last one is forgotten most.\n- Where does the id of the record come from, and does the query also name the signed-in user? An id that is hard to guess is no check.\n- Is the check in the handler, in a middleware, or in a router above it? Look at all three before you say that there is none, also at the order in which they are added.\n- Does the client say its own role, price or owner?\nName the route, the line that acts without the check, and the neighbour that has it. Say that in the reason, and give no flow expression as the proof.")
        }
        "packages" => "The SBOM names each package with its version as a purl, such as pkg:npm/tar@6.1.0. bom_query finds them, and with an atom atom_package_uses says where the project uses one and which members. A known weakness of a package matters only when the project gets to the weak function with input of a stranger, so find the use, then the path to it. evidence_query has what other BOM tools found: cryptography, services, secrets.".into(),
        "sinks" => {
            let kind = input["kind"].as_str().filter(|k| !k.trim().is_empty());
            let chosen: Vec<&Danger> = match kind {
                Some(kind) => vec![danger(kind).ok_or_else(|| format!("{kind} is no kind that is described. Ask without kind for all of them"))?],
                None => DANGERS.iter().collect(),
            };
            chosen.iter().map(|d| format!("{} ({})\n  Look for: {}\n  Inputs that show it: {}", d.name, d.named.join(", "), d.look, d.input)).collect::<Vec<_>>().join("\n")
        }
        "fuzzing" => "1. Take the function where a stranger's bytes become structure, and not the command line around it.\n2. Go as far as the input goes: a harness that only parses misses what happens with the result. Call the function that the path ends in too, with what was read.\n3. Each condition on the path is a door: a valid file has to pass it, or the fuzzer stays outside. Each number that the code compares, multiplies or allocates by is a place for a case.\n4. Records that are left out without an error are defects as much as a crash, because nobody notices them. Say what has to come back, with each value that someone relies on: a version that gets lost is a defect although the name is there.\n5. For each dangerous call on the path write one input that would misuse it, and check what the code does and not how a name looks. The topic sinks has inputs.\n6. Nothing found says how long it ran and which code it reached. It does not say that the code is safe.".into(),
        other => return Err(format!("{other} is no topic. There are {}", TOPICS.join(", "))),
    })
}

/// What an agent is told at the start of a task, in a few lines.
pub fn brief(source: Source) -> String {
    match source {
        Source::None => String::new(),
        _ => format!("## The analysis\n\n{}\n\nAsk in this order:\n{}", schema(source), start(source)),
    }
}

/// How many reads of text in a row are the long way, when the analysis could be asked.
const LONG_WAY: u32 = 6;
/// A hint that was not taken twice is not wanted.
const MOST_HINTS: u32 = 2;

/// Watches the calls of an agent, and adds a hint to an answer where an expert would speak up.
pub struct Coach {
    source: Source,
    helps: bool,
    facts: bool,
    reads: u32,
    empty: u32,
    hints: u32,
}

impl Coach {
    /// For an agent with these tools.
    pub fn new(tools: &[Value]) -> Coach {
        let has = |name: &str| tools.iter().any(|t| t["name"] == name);
        let backend = crate::shared::backend::BACKEND_NAMES.iter().copied().find(|b| has(&format!("{b}_query")));
        let source = match Source::from(has("atom_query") || has("atom_flows"), backend) {
            Source::None if has(FACTS) => Source::Slices,
            source => source,
        };
        Coach { source, helps: has(HELP), facts: has(FACTS), reads: 0, empty: 0, hints: 0 }
    }

    /// Add what there is to say to the last of `results`.
    pub(crate) fn look(&mut self, calls: &[ToolCall], results: &mut [ToolExecResult]) {
        if self.source == Source::None {
            return;
        }
        let of_analysis = |name: &str| name == HELP || name == FACTS || name.starts_with(&format!("{}_", self.source.prefix()));
        let mut empty = false;
        for (id, name, _) in calls {
            if of_analysis(name) {
                self.reads = 0;
                let nothing = |r: &ToolExecResult| &r.call_id == id && !r.is_error && ["(no rows)", "No matching", "No results", "No flows"].iter().any(|n| r.content.contains(n));
                empty |= results.iter().any(nothing);
            } else if name == "ripgrep" || name == "read_file" {
                self.reads += 1;
            }
        }
        let help = if self.helps { format!(" {HELP} explains the rest.") } else { String::new() };
        let hint = if empty && self.empty == 0 {
            self.empty += 1;
            Some(format!("Nothing here means that nothing is known by that name. Try the short name without its type or a wider pattern such as `.*name.*`, or ask for the callers.{help}"))
        } else if self.reads >= LONG_WAY && self.hints < MOST_HINTS {
            let asked = self.reads;
            (self.reads, self.hints) = (0, self.hints + 1);
            let p = self.source.prefix();
            let better = match (self.facts, self.source) {
                (true, Source::Slices) => format!("{FACTS} says for a function or a file where its input comes from and what it reaches"),
                (true, _) => format!("{FACTS} says for a function where its input comes from and what it reaches, and {p}_callgraph who calls it"),
                (false, _) => format!("{p}_flows has the paths from input to a dangerous call, and {p}_callgraph who calls a function"),
            };
            Some(format!("You searched and read text {asked} times. The analysis has read all of it already: {better}.{help} Then read only the lines that decide."))
        } else {
            None
        };
        if let (Some(hint), Some(last)) = (hint, results.last_mut()) {
            last.content.push_str(&format!("\n\n[chennai] {hint}"));
        }
    }
}

/// The tool that tells what is known of a place in the code.
pub const FACTS: &str = "code_facts";

#[cfg(test)]
mod tests {
    use super::*;

    fn named(names: &[&str]) -> Vec<Value> {
        names.iter().map(|n| json!({"name": n})).collect()
    }

    fn turn(coach: &mut Coach, tool: &str, answer: &str) -> String {
        let mut results = [ToolExecResult { call_id: "1".into(), content: answer.into(), is_error: false }];
        coach.look(&[("1".into(), tool.into(), json!({}))], &mut results);
        results[0].content.clone()
    }

    #[test]
    fn every_topic_has_an_answer_for_every_analysis() {
        for source in [Source::Atom, Source::Golem, Source::Rusi, Source::Other("kosi"), Source::Slices, Source::None] {
            for topic in TOPICS {
                let said = help(source, &json!({"topic": topic})).unwrap();
                assert!(said.len() > 80, "{topic}");
                // An agent is told of no tool that it does not have.
                if matches!(source, Source::Golem | Source::Rusi | Source::Other(_)) {
                    for word in said.split(|c: char| !c.is_alphanumeric() && c != '_').filter(|w| w.starts_with("atom_")) {
                        assert_eq!(word, "atom_package_uses", "{topic}");
                    }
                }
            }
        }
        assert!(help(Source::Atom, &json!({"topic": "x"})).is_err());
        assert!(help(Source::Atom, &json!({"topic": "sinks", "kind": "process-exec"})).unwrap().starts_with("a command"));
        assert!(help(Source::Atom, &json!({"topic": "sinks", "kind": "x"})).is_err());
    }

    #[test]
    fn the_kinds_of_each_analyzer_get_advice() {
        for (kind, name) in [("filesystem-read", "a file"), ("file-io", "a file"), ("code-execution", "a command"), ("sql-query", "a database"), ("native-interop", "memory")] {
            assert!(advice([kind], false)[0].starts_with(&format!("It gets to {name}")), "{kind}");
        }
        assert_eq!(advice(["file-io", "filesystem-write", "unknown"], true).len(), 1);
        assert!(advice(["file-io"], true)[0].contains("../../../../chennai-mark"));
    }

    #[test]
    fn a_hint_comes_after_the_long_way_and_stops() {
        let mut coach = Coach::new(&named(&["atom_query", "ripgrep", "read_file", HELP]));
        for _ in 0..5 {
            assert_eq!(turn(&mut coach, "ripgrep", "x"), "x");
        }
        assert!(turn(&mut coach, "read_file", "x").contains("atom_flows has the paths"));
        // Asking the analysis starts the count again.
        for _ in 0..5 {
            turn(&mut coach, "ripgrep", "x");
        }
        assert_eq!(turn(&mut coach, "atom_query", "rows"), "rows");
        assert!(turn(&mut coach, "atom_query", "(no rows)").contains("nothing is known by that name"));
        assert_eq!(turn(&mut coach, "atom_query", "(no rows)"), "(no rows)");
        let hinted = (0..40).filter(|_| turn(&mut coach, "ripgrep", "x") != "x").count();
        assert_eq!(hinted, 1);
        // Without an analysis there is nothing better to do.
        let mut coach = Coach::new(&named(&["ripgrep", "read_file"]));
        assert!((0..20).all(|_| turn(&mut coach, "ripgrep", "x") == "x"));
    }
}
