//! `atom_trace_back`, `atom_access_map` and the `controlledBy` relation of `atom_controlflow`: the
//! engine's `trace`, `access` and `guards` commands, written as Markdown for a model.
//!
//! The engine states facts and gives no verdicts, and the text here gives none either. What the
//! engine cannot tell is said to be unknown, and an empty answer says what was not looked at, so
//! that it does not read as "unprotected" or as "safe".

use super::markdown::{code_span, fence, inline, visible};
use super::redact::redact_secrets;
use super::{ToolEnv, ToolExecResult, access, short_name, truncate_content};
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// The most bytes of one answer. Code of functions makes these long.
const MAX_BYTES: usize = 48 * 1024;
/// The traces that one answer holds unless more are asked for.
const DEFAULT_TRACES: i64 = 5;

/// What to use when there is no atom to ask.
pub fn without_atom(env: &ToolEnv, tool: &str) -> String {
    let other = env.backend.map(|b| b.backend_name());
    let instead = match (tool, other) {
        ("atom_access_map", Some(name)) => {
            format!("Use {name}_query for its endpoints, where it lists them, and read each handler with read_file.")
        }
        (_, Some(name)) => format!(
            "Use {name}_flows for the paths, and read the functions on them with read_file to find their checks."
        ),
        (_, None) => "Read the code with read_file and ripgrep.".to_string(),
    };
    format!("{tool} needs an atom, and this project has none. {instead}")
}

/// Ask the engine and write its answer with `render`.
fn ask(
    env: &ToolEnv,
    call_id: &str,
    tool: &str,
    cmd: &str,
    args: Value,
    render: impl FnOnce(&Value) -> String,
) -> ToolExecResult {
    let answer = match env.engine {
        None => Err(without_atom(env, tool)),
        Some(engine) => engine
            .lock()
            .unwrap()
            .request::<Value>(cmd, args)
            .map(|data| render(&data))
            .map_err(|e| format!("engine error: {e}")),
    };
    let (text, is_error) = match answer {
        Ok(text) => (text, false),
        Err(text) => (text, true),
    };
    let content = truncate_content(&redact_secrets(&text), MAX_BYTES);
    ToolExecResult { call_id: call_id.into(), content, is_error }
}

fn failed(call_id: &str, why: String) -> ToolExecResult {
    ToolExecResult { call_id: call_id.into(), content: why, is_error: true }
}

fn given<'a>(input: &'a Value, key: &str) -> Option<&'a str> {
    input[key].as_str().filter(|s| !s.is_empty())
}

pub fn trace_back(env: &ToolEnv, call_id: &str, input: &Value) -> ToolExecResult {
    let name = given(input, "name").map(short_name);
    let file = given(input, "file");
    let line = input["line"].as_i64();
    if name.is_none() && (file.is_none() || line.is_none()) {
        return failed(call_id, "atom_trace_back needs 'name' (the sink's call name) or 'file' and 'line'".into());
    }
    let mut sink = serde_json::Map::new();
    for (key, value) in [("name", name.map(Value::from)), ("file", file.map(Value::from)), ("line", line.map(Value::from))] {
        if let Some(value) = value {
            sink.insert(key.into(), value);
        }
    }
    let offset = input["offset"].as_i64().unwrap_or(0).max(0);
    let limit = input["limit"].as_i64().unwrap_or(DEFAULT_TRACES).clamp(1, 50);
    let mut args = json!({"sink": sink, "offset": offset, "limit": limit, "all": input["all"] == true});
    args["take"] = json!(input["take"].as_i64().unwrap_or(100).clamp(1, 2000));
    if let Some(tags) = given(input, "sourceTags") {
        args["sourceTags"] = json!(tags.split(['|', ',']).map(str::trim).filter(|t| !t.is_empty()).collect::<Vec<_>>());
    }
    let asked = match (name, file, line) {
        (Some(name), _, _) => code_span(name),
        (None, file, line) => {
            code_span(&format!("{}:{}", file.unwrap_or_default(), line.unwrap_or_default()))
        }
    };
    ask(env, call_id, "atom_trace_back", "trace", args, |data| render_trace(data, &asked, offset))
}

pub fn guards(env: &ToolEnv, call_id: &str, input: &Value) -> ToolExecResult {
    let mut args = json!({"limit": input["limit"].as_i64().unwrap_or(20).clamp(1, 200)});
    let asked = if let Some(code) = given(input, "code") {
        args["code"] = json!(code);
        code_span(code)
    } else if let Some(name) = given(input, "name") {
        args["name"] = json!(name);
        code_span(name)
    } else {
        return failed(call_id, "atom_controlflow requires 'code' (anchor call code regex) or 'name' (anchor callee name regex)".into());
    };
    ask(env, call_id, "atom_controlflow", "guards", args, |data| render_guards(data, &asked))
}

pub fn access_map(env: &ToolEnv, call_id: &str, input: &Value) -> ToolExecResult {
    let view = access::View {
        path: given(input, "path").map(String::from),
        offset: input["offset"].as_u64().unwrap_or(0) as usize,
        limit: input["limit"].as_u64().unwrap_or(30).clamp(1, 200) as usize,
    };
    ask(env, call_id, "atom_access_map", "access", json!({}), |data| access::render(data, &view, env.source_root))
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_default()
}

fn list<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value[key].as_array().map(Vec::as_slice).unwrap_or_default()
}

/// `file:line` as code, or words when the analyzer gives no place.
fn at(value: &Value) -> String {
    let file = text(value, "file");
    match (file.is_empty(), value["line"].as_i64().filter(|n| *n > 0)) {
        (true, _) => "an unknown place".to_string(),
        (false, Some(line)) => code_span(&format!("{file}:{line}")),
        (false, None) => code_span(file),
    }
}

/// The code of a function of the project, once in an answer.
fn definition(out: &mut String, shown: &mut BTreeSet<(String, i64)>, value: &Value) {
    if !value.is_object() {
        return;
    }
    let name = code_span(text(value, "name"));
    let key = (text(value, "file").to_string(), value["line"].as_i64().unwrap_or(0));
    if !shown.insert(key) {
        out.push_str(&format!("   The code of {name} is above.\n"));
        return;
    }
    let cut = if value["truncated"] == true { ", cut short, so read the rest before judging it" } else { "" };
    out.push_str(&format!("   {name} at {}{cut}:\n\n{}", at(value), fence(text(value, "code"))));
}

/// What stands around the value in the text of the sink.
fn context(out: &mut String, context: &Value) {
    if !context.is_object() {
        out.push_str("Context of the value at the sink: not known.\n");
        return;
    }
    let kind = context["kind"].as_str().unwrap_or("other");
    let part = |key: &str| context[key].as_str().map_or_else(|| "not known".to_string(), code_span);
    let quote = match context["quote"].as_str() {
        Some(quote) if !quote.is_empty() => format!("inside {} quotes", code_span(quote)),
        _ => "with no quote around it that the analyzer saw".to_string(),
    };
    out.push_str(&format!(
        "Context at the sink: {}, the value stands {quote}. Fixed text before it: {}. Fixed text after it: {}.\n",
        inline(kind),
        part("before"),
        part("after")
    ));
}

/// What the kind of a check says about how it can stop a value.
fn kind_words(kind: &str) -> &'static str {
    match kind {
        "condition" => "a condition that decides whether the sink is reached",
        "before" => "a call on the value that runs before the sink",
        "statement" => "a call on the value on a line of its own, which stops the path only if it throws or exits",
        "replaces" => "a condition under which the value is replaced by another",
        "after" => "a check made after the object is created and before it is used",
        _ => "a check of a kind that is not known",
    }
}

/// The steps of one trace from the sink back to the source.
fn steps(out: &mut String, shown: &mut BTreeSet<(String, i64)>, trace: &Value) {
    let mut steps: Vec<&Value> = list(trace, "steps").iter().collect();
    steps.sort_by_key(|s| s["order"].as_i64().unwrap_or(i64::MAX));
    let number = |order: i64| steps.iter().position(|s| s["order"].as_i64() == Some(order)).map(|i| i + 1);
    let judged = |s: &Value| matches!(text(s, "role"), "check" | "change");
    if !steps.iter().any(|s| judged(s)) {
        out.push_str(
            "No check and no change of the value was found on this path. Middleware, decorators and \
             callers outside it were not looked at here.\n",
        );
    } else if !steps.iter().any(|s| text(s, "role") == "check") {
        out.push_str(
            "No check of the value was found on this path, only changes of it. Middleware, decorators \
             and callers outside it were not looked at here.\n",
        );
    }
    if steps.is_empty() {
        return;
    }
    out.push_str("\nFrom the sink back to the source:\n\n");
    for (i, step) in steps.iter().enumerate() {
        let n = i + 1;
        let method = step["method"].as_str().map(|m| format!(" in {}", code_span(m))).unwrap_or_default();
        let code = code_span(text(step, "code"));
        match text(step, "role") {
            "check" => {
                out.push_str(&format!(
                    "{n}. CHECK, {}: {code} at {}{method}\n",
                    kind_words(text(step, "kind")),
                    at(step)
                ));
                match step["holds"].as_bool() {
                    Some(holds) => out.push_str(&format!("   It is {holds} where the sink is reached.\n")),
                    None if text(step, "kind") == "condition" => {
                        out.push_str("   It is not known whether it is true or false where the sink is reached.\n");
                    }
                    None => {}
                }
                if let Some(proves) = step["proves"].as_str() {
                    let address = if step["addressOnly"] == true { " (of the address only)" } else { "" };
                    out.push_str(&format!("   The analyzer can tell this of the value{address}: {}.\n", inline(proves)));
                }
                let mut changes: Vec<String> = list(step, "changesAfter")
                    .iter()
                    .filter_map(|o| number(o.as_i64()?))
                    .map(|n| format!("step {n}"))
                    .collect();
                if changes.len() > 3 {
                    let more = changes.len() - 3;
                    changes.truncate(3);
                    changes.push(format!("{more} more"));
                }
                if !changes.is_empty() {
                    out.push_str(&format!(
                        "   The value is changed after this check, in {}, so what was checked is not what \
                         reaches the sink.\n",
                        changes.join(" and ")
                    ));
                }
                for call in list(step, "calls") {
                    let holds = call["holds"].as_bool().map(|h| format!(", which gives {h} here")).unwrap_or_default();
                    if call["definition"].is_object() {
                        out.push_str(&format!("   It calls {}{holds}.\n", code_span(text(call, "code"))));
                        definition(out, shown, &call["definition"]);
                    } else if !holds.is_empty() {
                        out.push_str(&format!("   It calls {}{holds}.\n", code_span(text(call, "code"))));
                    }
                }
            }
            "change" => {
                let by = match (step["library"].as_bool(), step["definition"].is_object()) {
                    (Some(true), _) => "a library call",
                    (_, true) => "a function of the project",
                    _ => "a call whose code is not known",
                };
                let name = step["name"].as_str().or_else(|| step["call"].as_str());
                let name = name.map(|c| format!(" {}", code_span(c))).unwrap_or_default();
                out.push_str(&format!("{n}. CHANGE by {by}{name}: {code} at {}{method}\n", at(step)));
                definition(out, shown, &step["definition"]);
            }
            _ => out.push_str(&format!("{n}. passes: {code} at {}{method}\n", at(step))),
        }
    }
}

pub fn render_trace(data: &Value, asked: &str, offset: i64) -> String {
    if data["calls"].as_i64() == Some(0) {
        return format!("No call matched {asked}. This says nothing about whether the code is safe.");
    }
    let traces = list(data, "traces");
    let calls = data["calls"].as_i64().map_or_else(|| "an unknown number of".to_string(), |n| n.to_string());
    let total = data["total"].as_i64().unwrap_or(traces.len() as i64);
    let mut out = format!(
        "# Trace back from {asked}\n\n{calls} call(s) match. {} of {total} path(s) shown, from {offset}.\n",
        traces.len()
    );
    if data["capped"] == true {
        out.push_str("The search stopped at its limit, so there can be more paths: raise `take`.\n");
    }
    if let Some(next) = data["nextOffset"].as_i64() {
        out.push_str(&format!("For more paths, ask again with `offset={next}`.\n"));
    }
    let mut shown = BTreeSet::new();
    for (i, trace) in traces.iter().enumerate() {
        let (sink, source) = (&trace["sink"], &trace["source"]);
        out.push_str(&format!("\n## Path {}\n\n", offset as usize + i + 1));
        let argument = match (sink["argumentName"].as_str(), sink["argument"].as_i64()) {
            (Some(name), _) => format!(", argument {}", code_span(name)),
            (None, Some(n)) => format!(", argument {n}"),
            _ => String::new(),
        };
        let tags: Vec<&str> = list(sink, "tags").iter().filter_map(Value::as_str).collect();
        let tags = if tags.is_empty() { String::new() } else { format!(" [{}]", inline(&tags.join(", "))) };
        out.push_str(&format!("Sink: {} at {}{argument}{tags}\n", code_span(text(sink, "code")), at(sink)));
        context(&mut out, &sink["context"]);
        let method = source["method"].as_str().map(|m| format!(" in {}", code_span(m))).unwrap_or_default();
        let parameter = source["parameter"].as_str().map(|p| format!(", parameter {}", code_span(p))).unwrap_or_default();
        out.push_str(&format!("Source: {} at {}{method}{parameter}\n", code_span(text(source, "code")), at(source)));
        let annotations: Vec<String> =
            list(source, "annotations").iter().filter_map(Value::as_str).map(code_span).collect();
        if !annotations.is_empty() {
            out.push_str(&format!("Decorators of that function: {}\n", annotations.join(", ")));
        }
        steps(&mut out, &mut shown, trace);
    }
    if traces.is_empty() {
        out.push_str(
            "\nA call matched, but no path from the sources reaches it. This does not show that the call \
             is safe: the analyzer can miss a source or a step.\n",
        );
    }
    let unreached = list(data, "unreached");
    if !unreached.is_empty() {
        out.push_str("\nCalls that match and that no path reaches:\n");
        for call in unreached.iter().take(20) {
            out.push_str(&format!("- {} at {}\n", code_span(text(call, "code")), at(call)));
        }
        if unreached.len() > 20 {
            out.push_str(&format!("- and {} more\n", unreached.len() - 20));
        }
    }
    visible(&out)
}

pub fn render_guards(data: &Value, asked: &str) -> String {
    let calls = list(data, "calls");
    if calls.is_empty() {
        return format!("No call matched {asked}. This says nothing about guards.");
    }
    let total = data["total"].as_i64().unwrap_or(calls.len() as i64);
    let mut out = format!("# Conditions on calls that match {asked}\n\n{} of {total} call(s) shown.\n", calls.len());
    for found in calls {
        let call = &found["call"];
        let method = call["method"].as_str().map(|m| format!(" in {}", code_span(m))).unwrap_or_default();
        out.push_str(&format!("\n## {} at {}{method}\n\n", code_span(text(call, "code")), at(call)));
        let conditions = list(found, "conditions");
        if conditions.is_empty() {
            out.push_str(
                "No condition was found in its own function. Callers and middleware were not looked at.\n",
            );
        }
        for condition in conditions {
            let holds = condition["holds"]
                .as_bool()
                .map_or_else(|| "true or false, which is not known,".to_string(), |h| h.to_string());
            out.push_str(&format!(
                "- {} at {} is {holds} where the call is reached\n",
                code_span(text(condition, "code")),
                at(condition)
            ));
        }
        for before in list(found, "before") {
            out.push_str(&format!("- runs before it: {} at {}\n", code_span(text(before, "code")), at(before)));
        }
    }
    visible(&out)
}

#[cfg(all(test, unix))]
pub(crate) mod tests {
    use super::*;
    use crate::engine::Engine;
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    /// An engine that answers each command with the file of that name beside it, on one line, and
    /// notes what it was asked in `asked`.
    pub(crate) fn engine_with(dir: &Path, answers: &[(&str, Value)]) -> std::path::PathBuf {
        for (cmd, data) in answers {
            std::fs::write(dir.join(cmd), data.to_string()).unwrap();
        }
        let script = r#"#!/bin/sh
cd "$(dirname "$0")"
while IFS= read -r line; do
  printf '%s\n' "$line" >> asked
  case "$line" in
    *'"cmd":"open"'*) echo '{"ok":true,"data":{}}' ;;
    *'"cmd":"summary"'*) echo '{"ok":true,"data":{"language":"PYTHONSRC","version":"1","rows":[]}}' ;;
    *'"cmd":"trace"'*) printf '{"ok":true,"data":%s}\n' "$(cat trace)" ;;
    *'"cmd":"guards"'*) printf '{"ok":true,"data":%s}\n' "$(cat guards)" ;;
    *'"cmd":"access"'*) printf '{"ok":true,"data":%s}\n' "$(cat access)" ;;
    *'"cmd":"flows"'*) printf '{"ok":true,"data":%s}\n' "$(cat flows)" ;;
    *'"kind":"entries"'*) printf '{"ok":true,"data":%s}\n' "$(cat entries)" ;;
    *'"kind":"namedCalls"'*'"pattern":"helper"'*) printf '{"ok":true,"data":%s}\n' "$(cat helper 2>/dev/null || cat namedCalls)" ;;
    *'"kind":"namedCalls"'*'"pattern":"wrap"'*) printf '{"ok":true,"data":%s}\n' "$(cat wrap)" ;;
    *'"kind":"namedCalls"'*) printf '{"ok":true,"data":%s}\n' "$(cat namedCalls)" ;;
    *) echo '{"ok":false,"error":"unknown"}' ;;
  esac
done
"#;
        let path = dir.join("engine.sh");
        crate::test_program::write(&path, script);
        path
    }

    fn ran(answers: &[(&str, Value)], tool: &str, input: Value) -> (ToolExecResult, String) {
        let dir = tempfile::tempdir().unwrap();
        let engine = Engine::spawn(&engine_with(dir.path(), answers), None, &[]).unwrap();
        let engine = Arc::new(Mutex::new(engine));
        let env = ToolEnv {
            engine: Some(&engine),
            backend: None,
            source_root: None,
            reports_dir: None,
            debug_logger: None,
            findings: None,
            process_note: None,
            run: None,
            fuzz: false,
        };
        let result = super::super::dispatch_tool(&env, "1", tool, &input);
        let asked = std::fs::read_to_string(dir.path().join("asked")).unwrap_or_default();
        (result, asked)
    }

    fn trace() -> Value {
        json!({"calls": 1, "total": 1, "shown": 1, "nextOffset": null, "capped": false, "unreached": [], "traces": [{
            "sink": {"code": "open(p)", "file": "app.py", "line": 35, "name": "open", "tags": ["file-io"],
                "argument": 1, "argumentName": null,
                "context": {"kind": "path", "before": "/srv/", "after": null, "quote": null}},
            "source": {"code": "request.args['name']", "file": "app.py", "line": 30, "method": "file",
                "annotations": ["@login_required"], "parameter": null},
            "steps": [
                {"order": 2, "role": "change", "file": "app.py", "line": 32, "code": "clean_path(n)", "method": "file",
                 "name": "clean_path", "library": false, "definition": {"name": "clean_path", "file": "app.py", "line": 20,
                 "endLine": 21, "code": "def clean_path(name):\n    return name.replace('../', '')  # api_key = 'sk-abcdefgh12345678'",
                 "truncated": false}},
                {"order": 1, "role": "change", "file": "app.py", "line": 34, "code": "unquote(n)", "method": "file",
                 "name": "unquote", "library": true, "definition": null},
                {"order": 3, "role": "check", "kind": "condition", "file": "app.py", "line": 31, "code": "\"..\" in n",
                 "method": "file", "holds": false, "proves": null, "addressOnly": false, "calls": [],
                 "changesAfter": [1]}
            ]}]})
    }

    #[test]
    fn a_trace_lists_checks_and_changes_from_the_sink_back() {
        let (result, asked) = ran(&[("trace", trace())], "atom_trace_back", json!({"name": "builtins.open", "sourceTags": "a|b"}));
        assert!(!result.is_error, "{}", result.content);
        let text = result.content;
        let at = |part: &str| text.find(part).unwrap_or_else(|| panic!("{part} in {text}"));
        assert!(at("unquote(n)") < at("clean_path(n)") && at("clean_path(n)") < at("\"..\" in n"), "{text}");
        assert!(text.contains("name.replace('../', '')"), "{text}");
        assert!(text.contains("changed after this check, in step 1"), "{text}");
        assert!(text.contains("with no quote around it") && text.contains("@login_required"), "{text}");
        assert!(!text.contains("abcdefgh12345678"), "{text}");
        assert!(asked.contains(r#""sink":{"name":"open"}"#) && asked.contains(r#""sourceTags":["a","b"]"#), "{asked}");
    }

    #[test]
    fn a_path_without_checks_and_a_sink_that_nothing_matches_say_so() {
        let mut bare = trace();
        bare["traces"][0]["steps"] = json!([]);
        let (result, _) = ran(&[("trace", bare)], "atom_trace_back", json!({"file": "app.py", "line": 35}));
        assert!(result.content.contains("No check and no change of the value was found"), "{}", result.content);

        let none = json!({"calls": 0, "traces": [], "total": 0});
        let (result, _) = ran(&[("trace", none)], "atom_trace_back", json!({"name": "eval"}));
        assert!(result.content.starts_with("No call matched `eval`"), "{}", result.content);

        let unreached = json!({"calls": 2, "traces": [], "total": 0, "unreached": [{"code": "eval(x)", "file": "a.py", "line": 3}]});
        let (result, _) = ran(&[("trace", unreached)], "atom_trace_back", json!({"name": "eval"}));
        assert!(result.content.contains("does not show that the call is safe"), "{}", result.content);
        assert!(result.content.contains("`eval(x)` at `a.py:3`"), "{}", result.content);

        let (result, asked) = ran(&[], "atom_trace_back", json!({"file": "a.py"}));
        assert!(result.is_error && asked.is_empty(), "{}", result.content);
    }

    #[test]
    fn controlled_by_asks_the_engine_for_guards() {
        let guards = json!({"total": 1, "shown": 1, "calls": [{"call": {"code": "os.remove(p)", "file": "a.py", "line": 9,
            "method": "drop"}, "conditions": [], "before": [{"code": "log(p)", "file": "a.py", "line": 8}]}]});
        let input = json!({"name": "remove", "relation": "controlledBy"});
        let (result, asked) = ran(&[("guards", guards)], "atom_controlflow", input.clone());
        assert!(result.content.contains("No condition was found in its own function. Callers and middleware"), "{}", result.content);
        assert!(result.content.contains("runs before it: `log(p)`"), "{}", result.content);
        assert!(asked.contains(r#""cmd":"guards""#) && asked.contains(r#""name":"remove""#), "{asked}");

        let none = json!({"calls": [], "total": 0, "shown": 0});
        let (result, _) = ran(&[("guards", none)], "atom_controlflow", input);
        assert!(result.content.starts_with("No call matched `remove`"), "{}", result.content);
    }

    #[test]
    fn a_long_list_of_later_changes_is_cut() {
        let change = |order: i64| json!({"order": order, "role": "change", "code": "f(x)"});
        let mut steps: Vec<Value> = (0..5).map(change).collect();
        steps.push(json!({"order": 5, "role": "check", "code": "ok(x)", "changesAfter": [0, 1, 2, 3, 4]}));
        let data = json!({"calls": 1, "traces": [{"sink": {}, "source": {}, "steps": steps}]});
        let text = render_trace(&data, "`f`", 0);
        assert!(text.contains("in step 1 and step 2 and step 3 and 2 more, so what"), "{text}");
    }

    #[test]
    fn the_access_map_leaves_out_what_is_not_the_server_and_stays_short() {
        let route = |file: &str, i: i64| {
            let code = "x".repeat(300);
            json!({"method": "POST", "path": format!("/a{i}"), "handler": format!("h{i}"), "file": file, "line": i,
                "protections": [], "operations": [{"code": code, "file": file, "line": i}]})
        };
        let mut routes: Vec<Value> = (0..200).map(|i| route("app.js", i)).collect();
        routes.extend([route("test/app.js", 1), route("public/x.js", 2)]);
        routes.push(json!({"method": "PUT", "path": "/p", "handler": "p", "file": "app.js", "line": 999,
            "protections": [{"name": "auth", "how": "middleware", "refuses": true}]}));
        let data = json!({"routes": routes});
        let view = access::View { path: None, offset: 0, limit: 200 };
        let text = access::render(&data, &view, None);
        assert!(text.contains("2 route(s) declared in tests") && !text.contains("public/x.js"), "{text}");
        assert!(text.len() < 13_000 && text.contains("more; narrow with `path`"), "{}", text.len());
        assert!(text.contains("## Routes 1 to") && text.contains("ask again with `offset="), "{text}");
    }

    #[test]
    fn the_access_map_leads_with_the_route_that_lacks_something() {
        let login = json!({"name": "login_required", "how": "annotation", "code": "@login_required", "file": "app.py",
            "line": 15, "reads": [], "refuses": true, "identity": true, "definition": {"name": "login_required", "file": "app.py", "line": 15, "endLine": 20,
            "code": "def login_required(f): ...", "truncated": false}});
        let route = |path: &str, protections: Value| json!({"method": "GET", "path": path, "handler": "h", "file": "app.py",
            "line": 1, "protections": protections, "operations": []});
        let access = json!({"routes": [route("/files", json!([login])), route("/files/<id>", json!([]))],
            "global": [], "unknown": ["app.py:40 a blueprint made by a call"], "total": 2});
        let (result, _) = ran(&[("access", access)], "atom_access_map", json!({}));
        let text = result.content;
        assert!(text.contains("1. `GET /files/<id>` at `app.py:1` lacks `login_required`"), "{text}");
        assert!(text.contains("def login_required(f): ...") && text.contains("access checks: none found"), "{text}");
        assert!(text.contains("Not resolved") && text.contains("a blueprint made by a call"), "{text}");

        let (result, _) = ran(&[("access", json!({"routes": [], "global": [], "unknown": [], "total": 0}))], "atom_access_map", json!({}));
        assert!(result.content.contains("does not mean that nothing is exposed"), "{}", result.content);
    }

    #[test]
    fn without_an_atom_the_tools_name_what_to_use_instead() {
        let env = ToolEnv {
            engine: None,
            backend: None,
            source_root: None,
            reports_dir: None,
            debug_logger: None,
            findings: None,
            process_note: None,
            run: None,
            fuzz: false,
        };
        for tool in ["atom_trace_back", "atom_access_map"] {
            let result = super::super::dispatch_tool(&env, "1", tool, &json!({"name": "x"}));
            assert!(result.is_error && result.content.contains("needs an atom"), "{}", result.content);
        }
    }
}
