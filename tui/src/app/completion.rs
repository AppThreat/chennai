//! Completion of what is typed in the REPL.

use super::*;

impl App {
    /// Request compiler-driven completions for the current REPL line at the cursor, and open the
    /// popup if any are returned. The token being completed starts after the last non-identifier
    /// character before the cursor.
    pub fn request_completions(&mut self) {
        let chars = self.repl.chars().to_vec();
        let cursor = self.repl.cursor().min(chars.len());
        let start = chars[..cursor]
            .iter()
            .rposition(|c| !(c.is_alphanumeric() || *c == '_'))
            .map(|i| i + 1)
            .unwrap_or(0);
        let line: String = chars.iter().collect();

        // Local completion for `:tool` commands — no engine round-trip needed.
        if let Some(items) = self.tool_completions(&chars, cursor) {
            let n = items.len();
            self.repl.open_completion(items, start);
            self.status = if n == 0 { "no completions".into() } else { format!("{n} completion(s)") };
            return;
        }

        let Some(ref engine) = self.engine else {
            self.status = "engine not available".into();
            return;
        };
        // Completions are for what is typed now, so they do not wait for the engine.
        let mut engine = match engine.try_lock() {
            Ok(engine) if !self.scan_is_running() => engine,
            _ => {
                self.status = "no completions while the engine is busy".into();
                return;
            }
        };
        match engine.request::<crate::model::Completions>(
            "complete",
            serde_json::json!({ "line": line, "cursor": cursor }),
        ) {
            Ok(resp) => {
                let n = resp.completions.len();
                self.repl.open_completion(resp.completions, start);
                self.status = if n == 0 {
                    "no completions".into()
                } else {
                    format!("{n} completion(s)")
                };
            }
            Err(e) => self.status = format!("complete failed: {e}"),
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
