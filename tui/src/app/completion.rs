//! Completion of what is typed in the REPL.

use super::*;
use crate::engine::Engine;
use std::sync::{Arc, Mutex};

/// What completes a line: known at once, or a question for the engine, which takes a while.
pub enum Completing {
    Known(Vec<String>),
    Ask(Question),
}

/// The question for the engine. It can be asked on another thread.
pub struct Question {
    engine: Arc<Mutex<Engine>>,
    line: String,
    cursor: usize,
}

impl Question {
    /// Ask the engine. An error says in words why there is no answer.
    pub fn ask(self) -> Result<Vec<String>, String> {
        // Completions are for what is typed now, so they do not wait for the engine.
        let Ok(mut engine) = self.engine.try_lock() else {
            return Err(BUSY.into());
        };
        let ask = serde_json::json!({ "line": self.line, "cursor": self.cursor });
        let answer = engine.request::<crate::model::Completions>("complete", ask);
        answer.map(|resp| resp.completions).map_err(|e| format!("complete failed: {e}"))
    }
}

const BUSY: &str = "no completions while the engine is busy";

/// What is said of an answer with `count` completions.
pub fn completion_words(count: usize) -> String {
    match count {
        0 => "no completions".into(),
        n => format!("{n} completion(s)"),
    }
}

impl App {
    /// What completes `line` before `cursor`, and where the token begins that a completion takes
    /// the place of: after the last non-identifier character before the cursor.
    pub fn completing(&self, line: &str, cursor: usize) -> Result<(usize, Completing), String> {
        let chars: Vec<char> = line.chars().collect();
        let cursor = cursor.min(chars.len());
        let start = chars[..cursor]
            .iter()
            .rposition(|c| !(c.is_alphanumeric() || *c == '_'))
            .map(|i| i + 1)
            .unwrap_or(0);

        // Local completion for `:tool` commands, with no engine round-trip.
        if let Some(items) = self.tool_completions(&chars, cursor) {
            return Ok((start, Completing::Known(items)));
        }

        let Some(ref engine) = self.engine else {
            return Err("engine not available".into());
        };
        if self.scan_is_running() {
            return Err(BUSY.into());
        }
        Ok((start, Completing::Ask(Question { engine: engine.clone(), line: line.into(), cursor })))
    }

    /// Request compiler-driven completions for the current REPL line at the cursor, and open the
    /// popup if any are returned.
    pub fn request_completions(&mut self) {
        let line: String = self.repl.chars().iter().collect();
        let answer = self.completing(&line, self.repl.cursor()).and_then(|(start, completing)| {
            let items = match completing {
                Completing::Known(items) => items,
                Completing::Ask(question) => question.ask()?,
            };
            Ok((start, items))
        });
        match answer {
            Ok((start, items)) => {
                self.status = completion_words(items.len());
                self.repl.open_completion(items, start);
            }
            Err(why) => self.status = why,
        }
    }

    /// The tool definitions available in the current analysis mode — the same set the
    /// AI agent would be offered (atom-only, backend-only, or atom+backend). Drives both
    /// `:tool` dispatch validation and autocomplete.
    pub(crate) fn active_tool_defs(&self) -> Vec<serde_json::Value> {
        use crate::agent::tools;
        match (self.engine.is_some(), self.backend.as_ref()) {
            (true, Some(b)) => tools::atom_plus_backend_tool_definitions(b),
            (false, Some(b)) => tools::backend_tool_definitions(b),
            (true, None) => tools::all_tool_definitions(),
            (false, None) => tools::non_atom_tool_definitions(),
        }
    }

    /// Whether `name` is a tool a human can invoke with `:name` in the current mode.
    pub(crate) fn is_known_tool(&self, name: &str) -> bool {
        self.active_tool_defs().iter().any(|d| d["name"].as_str() == Some(name))
    }

    /// The input-schema property keys for a given tool (for arg-key autocomplete).
    pub(crate) fn tool_param_keys(&self, name: &str) -> Vec<String> {
        self.active_tool_defs()
            .into_iter()
            .find(|d| d["name"].as_str() == Some(name))
            .and_then(|d| d["input_schema"]["properties"].as_object().map(|o| o.keys().cloned().collect()))
            .unwrap_or_default()
    }

    /// Completions for a `:tool` line: tool names while typing the name, or `key=`
    /// argument keys once a tool name and a space have been typed. Returns `None` when
    /// the line is not a `:tool` invocation (so the caller falls back to engine completion).
    pub(crate) fn tool_completions(&self, chars: &[char], cursor: usize) -> Option<Vec<String>> {
        let first = chars.iter().position(|c| !c.is_whitespace())?;
        if chars[first] != ':' {
            return None;
        }
        let after: String = chars[first + 1..cursor.max(first + 1)].iter().collect();
        // Once a space follows the tool name, complete argument keys for that tool.
        if let Some(sp) = after.find(char::is_whitespace) {
            let name = &after[..sp];
            let partial = after.rsplit(char::is_whitespace).next().unwrap_or("");
            if partial.contains('=') {
                return Some(vec![]);
            }
            let mut items: Vec<String> = self
                .tool_param_keys(name)
                .into_iter()
                .filter(|k| k.starts_with(partial))
                .map(|k| format!("{k}="))
                .collect();
            items.sort();
            return Some(items);
        }
        // Still typing the tool name: offer matching tool names (bare, no leading colon).
        let mut names: Vec<String> = self
            .active_tool_defs()
            .iter()
            .filter_map(|d| d["name"].as_str().map(str::to_string))
            .filter(|n| n.starts_with(&after))
            .collect();
        names.sort();
        Some(names)
    }
}

#[cfg(test)]
mod tests {
    #[allow(unused_imports)]
    use crate::app::testing::*;

    #[test]
    fn tool_completions_lists_names_then_arg_keys() {
        // In-memory mode (no engine, no backend) still offers the non-atom toolset.
        let app = app_with_labels(&[]);
        let chars: Vec<char> = ":bom_q".chars().collect();
        let names = app.tool_completions(&chars, chars.len()).unwrap();
        assert!(names.iter().any(|n| n == "bom_query"));

        let chars: Vec<char> = ":bom_query qu".chars().collect();
        let keys = app.tool_completions(&chars, chars.len()).unwrap();
        assert!(keys.iter().any(|k| k == "query="));
    }

    #[test]
    fn tool_completions_ignores_non_colon_lines() {
        let app = app_with_labels(&[]);
        let chars: Vec<char> = "atom.method".chars().collect();
        assert!(app.tool_completions(&chars, chars.len()).is_none());
    }
}
