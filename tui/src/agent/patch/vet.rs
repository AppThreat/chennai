//! What code can say about a patch, before any model judges it.
//!
//! The project is analyzed before and after the patch, and the paths of both are compared. Data
//! flow does not see every fix: a check that rejects bad values leaves the path where it was. So a
//! path that remains does not reject a patch. It is stated, and a reviewer has to name the line
//! that stops the attack.

use super::workspace::Diff;
use crate::agent::finding::{Finding, Location};
use crate::agent::fingerprint::relative_file;
use crate::agent::proof::{Claim, FlowPath, ProofState, bind};
use crate::engine::Engine;
use crate::shared::backend::Backend;
use regex::Regex;
use serde::Serialize;
use serde_json::{Value, json};
use std::path::Path;
use std::process::Stdio;
use crate::shared::run::{Errors, Launch, Tool};
use std::sync::{Arc, LazyLock, Mutex};

/// Sinks where input that arrives is dangerous by itself.
const DANGEROUS_TAGS: &str =
    "code-execution|shell-exec|exec|sql|file-io|unsafe-deserialization|serialization|reflection";
/// Calls that hand their text to a shell. The tag is not on the same call when it is given a list of
/// arguments, so it tells the fix from the weakness.
const SHELL_TAG: &str = "shell-exec";
const MAX_PATHS: u64 = 500;

/// Which dangerous calls to look at.
#[derive(Debug, Clone)]
pub enum Sinks {
    Tagged(&'static str),
    /// Calls of this name, for a claim that no tag covers.
    Named(String),
}

/// An analyzed copy of the project.
pub struct Analysis {
    pub engine: Option<Arc<Mutex<Engine>>>,
    pub backend: Option<Box<dyn Backend>>,
}

/// Paths from untrusted input to dangerous calls, and whether they are all there are.
pub struct Paths {
    pub paths: Vec<FlowPath>,
    pub complete: bool,
}

impl Analysis {
    /// The paths of the copy at `root`. A backend lists all it has. No expression of a saved report
    /// is ever run, because an expression can run any code.
    pub fn paths(&self, root: &Path, sinks: &Sinks) -> Result<Paths, String> {
        let mut found = match (&self.engine, &self.backend) {
            (Some(engine), _) => {
                let expr = match sinks {
                    Sinks::Named(call) => crate::agent::build_reaches_expr(&json!({"name": call}))?.0,
                    Sinks::Tagged(tags) => {
                        let source = "atom.tag.name(\"framework-input|framework-route|cli-source\")";
                        format!(
                            "atom.tag.name(\"{tags}\").call.reachableByFlows({source}.parameter, \
                             {source}.identifier, {source}.call)"
                        )
                    }
                };
                let reply: Value = engine
                    .lock()
                    .unwrap()
                    .request("flows", json!({"expr": expr, "limit": MAX_PATHS}))
                    .map_err(|e| e.to_string())?;
                let (answer, complete) = crate::agent::submit::read_flows(&reply)?;
                Paths { paths: answer.paths, complete }
            }
            (None, Some(backend)) => {
                let (paths, complete) =
                    backend.paths().ok_or_else(|| format!("{} lists no data flows", backend.backend_name()))?;
                Paths { paths, complete }
            }
            (None, None) => return Err("there is no analysis".into()),
        };
        let root = root.to_str();
        for step in found.paths.iter_mut().flat_map(|p| &mut p.steps) {
            step.file = relative_file(root, &step.file);
        }
        Ok(found)
    }

    /// How many functions of `file` the atom has. `None` without an atom or an answer.
    pub fn functions(&self, file: &str) -> Option<usize> {
        let name = regex::escape(file).replace('\\', "\\\\");
        let expr = format!("atom.file.name(\"(.*/)?{name}\").method.isExternal(false).name.take(500)");
        let reply: Value = self.engine.as_ref()?.lock().unwrap().request("eval", json!({"expr": expr})).ok()?;
        Some(reply["rows"].as_array()?.len())
    }
}

/// The name of the first call in `code`: `run` in `x = os.run("a")`.
pub fn call_name(code: &str) -> Option<&str> {
    static CALL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"([A-Za-z_]\w*)!?\s*\(").unwrap());
    CALL.captures(code).and_then(|c| c.get(1)).map(|m| m.as_str())
}

/// The claimed weakness as the analyzer shows it before the patch.
pub struct Baseline {
    /// All paths to dangerous calls, to tell which ones a patch adds.
    all: Paths,
    /// The sinks that the claimed call is one of, and the paths to those.
    sinks: Sinks,
    before: Paths,
    /// Indices of the paths that end at the claimed sink. Empty when the analyzer shows none.
    claimed: Vec<usize>,
    /// The name of the dangerous call.
    pub call: Option<String>,
    /// An input shows the weakness, and no call is at its end.
    pub by_input: bool,
}

impl Baseline {
    pub fn of(analysis: &Analysis, root: &Path, finding: &Finding) -> Baseline {
        let line = sink_code(root, &finding.sink);
        let witness = finding.proof.witness.as_ref().and_then(|w| w.steps.last());
        let call = witness
            .and_then(|s| call_name(&s.code))
            .or_else(|| line.as_deref().and_then(call_name))
            .map(String::from);
        let empty = || Paths { paths: Vec::new(), complete: false };
        let paths = |sinks: &Sinks| analysis.paths(root, sinks).unwrap_or_else(|_| empty());
        let all = paths(&Sinks::Tagged(DANGEROUS_TAGS));
        let named = call.clone().map(Sinks::Named);
        for sinks in [Sinks::Tagged(SHELL_TAG), Sinks::Tagged(DANGEROUS_TAGS)].into_iter().chain(named) {
            let before = paths(&sinks);
            let claimed = claimed(finding, &before);
            if !claimed.is_empty() {
                let end = before.paths[claimed[0]].steps.last().and_then(|s| call_name(&s.code));
                let call = end.map(String::from).or(call);
                return Baseline { all, sinks, before, claimed, call, by_input: false };
            }
        }
        Baseline { all, sinks: Sinks::Tagged(DANGEROUS_TAGS), before: empty(), claimed: Vec::new(), call, by_input: false }
    }

    /// Whether the analyzer shows the claimed path in the current code.
    pub fn shown(&self) -> bool {
        !self.claimed.is_empty()
    }
}

fn claimed(finding: &Finding, before: &Paths) -> Vec<usize> {
    let claim = Claim { source: &finding.source, sink: &finding.sink };
    let fits = |p: &FlowPath| {
        bind(claim, std::slice::from_ref(p), true, "", None).state == ProofState::Proven
    };
    (0..before.paths.len()).filter(|i| fits(&before.paths[*i])).collect()
}

fn sink_code(root: &Path, sink: &Location) -> Option<String> {
    let place = crate::agent::review::check_citation(root.to_str(), &sink.file, sink.line?.into()).ok()?;
    let text = std::fs::read_to_string(root.join(&place.file)).ok()?;
    text.lines().nth(place.line? as usize - 1).map(String::from)
}

/// What became of the claimed path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PathState {
    Gone,
    Remains,
    /// The analyzer did not show it before, or could not say.
    NotAssessed,
}

/// The findings of the checks. A patch with a reason to reject it goes to no reviewer.
#[derive(Debug, Clone, Serialize)]
pub struct Vetted {
    pub path: PathState,
    pub reject: Vec<String>,
    /// What was checked and held, or could not be checked.
    pub notes: Vec<String>,
}

pub fn vet(
    baseline: &Baseline,
    (before, before_root): (&Analysis, &Path),
    after: Result<&Analysis, String>,
    after_root: &Path,
    diff: &Diff,
) -> Vetted {
    let mut out = Vetted { path: PathState::NotAssessed, reject: Vec::new(), notes: Vec::new() };
    let read = |root: &Path, file: &str| std::fs::read_to_string(root.join(file)).ok();
    for file in diff.moved.keys() {
        let Some(new) = read(after_root, file) else { continue };
        match parses(file, &new) {
            Some(Err(why)) => out.reject.push(format!("{file} does not parse: {why}")),
            Some(Ok(())) => out.notes.push(format!("{file} parses")),
            None => {}
        }
        for name in removed_functions(&read(before_root, file).unwrap_or_default(), &new) {
            out.reject.push(format!("it removes or renames the function {name} of {file}"));
        }
    }
    let after = match after {
        Ok(analysis) => analysis,
        Err(why) => {
            out.reject.push(format!("the patched project could not be analyzed: {why}"));
            return out;
        }
    };
    for file in diff.moved.keys() {
        if before.functions(file).unwrap_or(0) > 0 && after.functions(file) == Some(0) {
            out.reject.push(format!("the analyzer finds no function in {file} any more, so it does not parse"));
        }
    }
    compare(baseline, after, after_root, diff, &mut out);

    if baseline.by_input {
        // The analyzer never showed it, so it has nothing to say about it.
        out.path = PathState::NotAssessed;
        out.notes.pop();
    } else if out.path != PathState::Remains {
        if let Some(call) = baseline.call.as_deref().filter(|c| names_without_calling(c, &diff.added)) {
            out.reject.push(format!("it gives {call} another name, which hides the call and does not fix it"));
        }
        if !diff.added.iter().any(|l| !is_comment(l) && call_name(l).is_some()) {
            out.reject.push("it takes the operation away and puts nothing in its place".into());
        }
    }
    static BY_NAME: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\b(getattr|eval|__import__|import_module|forName|Function|send)\s*\(").unwrap()
    });
    let count = |lines: &[String]| lines.iter().filter(|l| BY_NAME.is_match(l)).count();
    if count(&diff.added) > count(&diff.removed) {
        out.reject.push("it calls code by a computed name, which no analyzer can follow".into());
    }
    out
}

/// Match the paths after the patch with those before it.
fn compare(baseline: &Baseline, after: &Analysis, root: &Path, diff: &Diff, out: &mut Vetted) {
    let after = |sinks: &Sinks| after.paths(root, sinks);
    let (paths, all) = match (after(&baseline.sinks), after(&Sinks::Tagged(DANGEROUS_TAGS))) {
        (Ok(paths), Ok(all)) => (paths, all),
        (Err(why), _) | (_, Err(why)) => return out.notes.push(format!("the paths after the patch are not known: {why}")),
    };
    let end = |p: &FlowPath| {
        p.steps.last().map(|s| (s.file.clone(), s.line, call_name(&s.code).map(String::from)))
    };
    // The paths of `before` that end where `path` ends, at the place where that is now. There is
    // one for each source, and a patch can move those too, so they are not told apart.
    let known = |before: &Paths, path: &FlowPath| -> Vec<usize> {
        let Some((file, line, call)) = end(path) else { return Vec::new() };
        let same = |i: &usize| {
            end(&before.paths[*i]).is_some_and(|(old_file, old_line, old_call)| {
                old_file == file
                    && old_call == call
                    && match (old_line, line) {
                        (Some(old), Some(new)) => diff.now(&file, old).contains(&new),
                        (old, new) => old == new,
                    }
            })
        };
        (0..before.paths.len()).filter(same).collect()
    };
    let remains = paths.paths.iter().any(|path| match known(&baseline.before, path)[..] {
        ref same @ [_, ..] => same.iter().any(|i| baseline.claimed.contains(i)),
        // The same call at another place, such as in a new helper.
        [] => end(path).is_some_and(|(_, _, call)| call.is_some() && call == baseline.call),
    });
    for path in &all.paths {
        let Some((file, line, call)) = end(path) else { continue };
        let claimed = call.is_some() && call == baseline.call;
        if !claimed && baseline.all.complete && known(&baseline.all, path).is_empty() {
            let place = crate::agent::markdown::place(&file, line);
            let call = call.as_deref().unwrap_or("a dangerous call");
            let text = format!("it adds a path from untrusted input to {call} at {place}");
            if !out.reject.contains(&text) {
                out.reject.push(text);
            }
        }
    }
    out.path = match (baseline.shown(), remains, paths.complete) {
        (false, ..) => PathState::NotAssessed,
        (true, true, _) => PathState::Remains,
        (true, false, true) => PathState::Gone,
        (true, false, false) => PathState::NotAssessed,
    };
    out.notes.push(
        match out.path {
            PathState::Gone => "the analyzer no longer finds the claimed path",
            PathState::Remains => {
                "the analyzer still finds a path to the call, which it also does when the value is checked first"
            }
            PathState::NotAssessed => "the analyzer cannot show whether the claimed path is gone",
        }
        .into(),
    );
}

/// Whether a line of code mentions `call` other than to call it, as in `run = os.system`.
fn names_without_calling(call: &str, added: &[String]) -> bool {
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    added.iter().filter(|l| !is_comment(l)).any(|line| {
        line.match_indices(call).any(|(at, _)| {
            let whole = !line[..at].ends_with(is_word) && !line[at + call.len()..].starts_with(is_word);
            // An import by its own name is how a call is made available.
            let import = ["from ", "import ", "use "].iter().any(|i| line.trim_start().starts_with(i));
            let renamed = line[at + call.len()..].trim_start().starts_with("as ");
            whole && (renamed || (!import && !line[at + call.len()..].trim_start().starts_with('(')))
        })
    })
}

fn is_comment(line: &str) -> bool {
    let line = line.trim_start();
    line.is_empty() || ["#", "//", "/*", "*", "--"].iter().any(|c| line.starts_with(c))
}

/// Functions, methods and classes that `before` defines and `after` does not.
fn removed_functions(before: &str, after: &str) -> Vec<String> {
    static DEFINITION: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?m)^[ \t]*(?:[\w@]+[ \t]+)*?(?:def|fn|func|fun|function|class|interface|struct)[ \t]+(?:\([^)]*\)[ \t]*)?([A-Za-z_]\w*)")
            .unwrap()
    });
    let names = |text: &str| -> Vec<String> {
        DEFINITION.captures_iter(text).map(|c| c[1].to_string()).collect()
    };
    let kept = names(after);
    let mut removed: Vec<String> = names(before).into_iter().filter(|n| !kept.contains(n)).collect();
    removed.dedup();
    removed
}

/// Let the language's own parser read the text. `None` when there is none for it here. Nothing of
/// the project is run.
pub(crate) fn parses(file: &str, text: &str) -> Option<Result<(), String>> {
    let python: &[&str] = &["-I", "-c", "import ast,sys; ast.parse(sys.stdin.buffer.read())"];
    let (program, args): (&str, &[&str]) = match file.rsplit_once('.')?.1 {
        // On Windows `python3` is often a placeholder that only names the Microsoft Store.
        "py" => return parsed_by("python3", python, text).or_else(|| parsed_by("python", python, text)),
        "go" => ("gofmt", &["-e"]),
        "php" => ("php", &["-n", "-l"]),
        "rb" => ("ruby", &["--disable=gems", "-c"]),
        "rs" => ("rustfmt", &["--edition", "2024", "--emit", "stdout"]),
        _ => return None,
    };
    parsed_by(program, args, text)
}

/// What `program` says about `text`. `None` when it is not there or says nothing about it.
fn parsed_by(program: &str, args: &[&str], text: &str) -> Option<Result<(), String>> {
    let mut child = Launch::new(Tool::Parser, Path::new(program))
        .args(args)
        .current_dir(std::env::temp_dir())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Errors::Piped)
        .spawn()
        .ok()?;
    let mut stdin = child.take_stdin()?;
    let text = text.to_string();
    let writer = std::thread::spawn(move || {
        let _ = std::io::Write::write_all(&mut stdin, text.as_bytes());
    });
    let output = child.wait_with_output().ok()?;
    let _ = writer.join();
    if output.status.success() {
        return Some(Ok(()));
    }
    let error = String::from_utf8_lossy(&output.stderr);
    // A toolchain that is not installed says nothing about the file.
    // Neither does one that the sandbox kept from starting.
    let kept_out = ["bad interpreter: Operation not permitted", "bad interpreter: Permission denied"];
    if error.contains("rustup") || error.trim().is_empty() || kept_out.iter().any(|sign| error.contains(sign)) {
        return None;
    }
    let last = error.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or_default();
    // Python names the exception, and a placeholder or another failure of the program does not.
    if program.starts_with("python") && !last.contains("Error") {
        return None;
    }
    Some(Err(last.trim().chars().take(200).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_from_another_source_does_not_stand_for_the_claimed_one() {
        let step = |line, code: &str| crate::agent::proof::FlowStep {
            file: "a.py".into(),
            line: Some(line),
            method: String::new(),
            code: code.into(),
        };
        let path = |source| FlowPath { id: None, steps: vec![step(source, "x"), step(40, "os.system(c)")] };
        let backend = |sources: &[u32]| {
            crate::agent::patch::tests::Fake(String::new(), Some(sources.iter().map(|s| path(*s)).collect()))
        };
        let root = tempfile::tempdir().unwrap();
        for sources in [[2, 20], [20, 2]] {
            let paths = || Paths { paths: sources.map(path).to_vec(), complete: true };
            let baseline = Baseline {
                all: paths(),
                sinks: Sinks::Tagged(DANGEROUS_TAGS),
                before: paths(),
                claimed: vec![sources.iter().position(|s| *s == 20).unwrap()],
                call: Some("system".into()),
                by_input: false,
            };
            for (left, state) in [(&sources[..], PathState::Remains), (&[], PathState::Gone)] {
                let after = Analysis { engine: None, backend: Some(Box::new(backend(left))) };
                let mut out = Vetted { path: PathState::NotAssessed, reject: Vec::new(), notes: Vec::new() };
                compare(&baseline, &after, root.path(), &Diff::default(), &mut out);
                assert_eq!((out.path, out.reject.len()), (state, 0), "{sources:?}");
            }
        }
    }

    #[test]
    fn another_name_for_the_call_is_noticed() {
        let hides = |line: &str| names_without_calling("system", &[line.to_string()]);
        assert!(hides("run = os.system"));
        assert!(hides("from os import system as s"));
        assert!(!hides("os.system(\"ls\")") && !hides("from os import system"));
        assert!(!hides("# no os.system here") && !hides("file_system = 1"));
    }

    #[test]
    fn a_function_that_disappears_is_noticed() {
        let before = "class A:\n    async def show(self):\n        pass\n\ndef other(): pass\n";
        assert_eq!(removed_functions(before, "class A:\n    pass\ndef other(): pass\n"), ["show"]);
        assert_eq!(removed_functions("func (s *S) Get(w W) {}\npub fn a() {}\n", ""), ["Get", "a"]);
        assert!(removed_functions(before, &format!("{before}\ndef helper(): pass\n")).is_empty());
    }

    #[test]
    fn python_is_parsed_when_python_is_there() {
        assert!(!matches!(parses("a.py", "def f():\n    return 1\n"), Some(Err(_))));
        assert!(!matches!(parses("a.py", "def f(:\n"), Some(Ok(()))));
        assert!(parses("a.unknown", "(").is_none());
    }

    #[test]
    fn the_name_of_a_call_is_its_last_part() {
        assert_eq!(call_name("return tmp2.execute(\"select f(1)\")"), Some("execute"));
        assert_eq!(call_name("x = 1"), None);
    }
}
