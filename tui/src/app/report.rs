//! What is shown, written to a file.

use super::*;

impl App {
    /// Build a body for `:memory save` from the last command and its output.
    pub(crate) fn build_memory_body(&self) -> String {
        let mut body = String::new();

        // Last executed command.
        if let Some(entry) = self.repl.entries.last() {
            body.push_str("## Command\n\n```\n");
            body.push_str(&entry.input);
            body.push_str("\n```\n\n");
        }

        // Agent transcript output.
        if !self.agent_transcript.is_empty() {
            body.push_str("## Agent Response\n\n");
            for entry in &self.agent_transcript {
                match entry {
                    AgentEntry::Text(t) => { body.push_str(t); body.push_str("\n\n"); }
                    AgentEntry::ToolCall { name, result, .. } => {
                        body.push_str(&format!("**`{}`**", name));
                        if let Some(r) = result {
                            body.push_str(&format!(":\n```\n{}\n```\n\n", r));
                        }
                    }
                    AgentEntry::Error(msg) => { body.push_str(&format!("**Error:** {}\n\n", msg)); }
                    _ => {}
                }
            }
        // Result table output.
        } else if let Some(table) = &self.output {
            body.push_str(&format!("## {}\n\n", table.title));
            if !table.columns.is_empty() {
                body.push_str(&format!("| {} |\n", table.columns.join(" | ")));
                body.push_str(&format!("|{}|\n", table.columns.iter().map(|_| "---".to_string()).collect::<Vec<_>>().join("|")));
                for row in &table.rows {
                    body.push_str(&format!("| {} |\n", row.iter().map(|c| c.v.clone()).collect::<Vec<_>>().join(" | ")));
                }
                body.push('\n');
            }
            body.push_str(&format!("_Total: {} row(s)_\n", table.total));
        // Flow set output.
        } else if let Some(flows) = &self.flows {
            body.push_str(&format!("## {}\n\n", flows.title));
            body.push_str(&format!("_Total: {} flow(s)_\n\n", flows.total));
            for f in &flows.flows {
                body.push_str(&format!("**Flow {}:** `{}` → `{}`\n\n", f.id, f.source, f.sink));
                for step in &f.steps {
                    body.push_str(&format!("  - `{}` {}\n", step.kind, step.label));
                }
                body.push('\n');
            }
        }

        body
    }

    /// Write the current output panel content (agent transcript, table, or flows) to a
    /// timestamped markdown file under `reports_dir`. Returns the file path on success.
    ///
    /// The report includes:
    /// - Agent query and transcript (text, thinking, tool calls, results) when available.
    /// - Query result tables as markdown tables otherwise.
    pub fn save_report(&mut self, reports_dir: &std::path::Path) {
        if self.agent_report_saved {
            return;
        }
        let timestamp = chrono::Local::now().format("%Y%m%d_%H%M%S");
        let filename = format!("chennai_report_{}.md", timestamp);
        let path = reports_dir.join(&filename);

        let mut content = String::new();
        content.push_str("# Chennai Report\n\n");
        content.push_str(&format!("_Generated: {}_\n\n", chrono::Local::now().format("%Y-%m-%d %H:%M:%S")));

        if !self.agent_transcript.is_empty() {
            // Agent transcript report.
            for entry in &self.agent_transcript {
                match entry {
                    AgentEntry::UserQuery(t) => content.push_str(&format!("## ❯ {}\n\n", t)),
                    AgentEntry::Text(t) => content.push_str(&format!("{}\n\n", t)),
                    AgentEntry::Thinking(t) => {
                        let preview: String = t.chars().take(200).collect();
                        content.push_str(&format!("> 💭 {}\n\n", preview));
                    }
                    AgentEntry::ToolCall { name, input, result, is_error, .. } => {
                        let input_str = serde_json::to_string_pretty(input).unwrap_or_default();
                        content.push_str(&format!("### Tool Call: `{}`\n\n", name));
                        content.push_str(&format!("**Input:**\n```json\n{}\n```\n\n", input_str));
                        if let Some(r) = result {
                            let status = if *is_error { "Error" } else { "Result" };
                            content.push_str(&format!("**{}:**\n```\n{}\n```\n\n", status, r));
                        }
                    }
                    AgentEntry::Error(msg) => {
                        content.push_str(&format!("**Error:** {}\n\n", msg));
                    }
                    AgentEntry::Usage { input_tokens, output_tokens } => {
                        content.push_str(&format!("_Usage: {} in / {} out_\n\n", input_tokens, output_tokens));
                    }
                    AgentEntry::StopReason(reason) => {
                        content.push_str(&format!("_Stop reason: {}_\n\n", reason));
                    }
                    AgentEntry::Done => {
                        content.push_str("---\n\n");
                    }
                }
            }
        } else if let Some(table) = &self.output {
            // Result table report.
            content.push_str(&format!("## {}\n\n", table.title));
            if !table.columns.is_empty() {
                content.push_str(&format!("| {} |\n", table.columns.join(" | ")));
                content.push_str(&format!("|{}|\n", table.columns.iter().map(|_| "---".to_string()).collect::<Vec<_>>().join("|")));
                for row in &table.rows {
                    content.push_str(&format!("| {} |\n", row.iter().map(|c| c.v.clone()).collect::<Vec<_>>().join(" | ")));
                }
                content.push('\n');
            }
            content.push_str(&format!("_Total: {} row(s)_\n", table.total));
        } else if let Some(flows) = &self.flows {
            // Flow report.
            content.push_str(&format!("## {}\n\n", flows.title));
            content.push_str(&format!("_Total: {} flow(s)_\n\n", flows.total));
            for f in &flows.flows {
                content.push_str(&format!("### Flow {}: `{}` → `{}`\n\n", f.id, f.source, f.sink));
                if f.mitigated {
                    content.push_str("> ✓ This flow has a sanitisation/validation step.\n\n");
                }
                for step in &f.steps {
                    let icon = match step.kind.as_str() {
                        "source" => "⊙",
                        "sink" => "◎",
                        "sanitizer" => "✓",
                        "external" => "⌘",
                        _ => "·",
                    };
                    content.push_str(&format!(
                        "- {} `{}:{}` `{}` — {}\n",
                        icon, step.file, step.line, step.method, step.code
                    ));
                }
                content.push('\n');
            }
        } else {
            content.push_str("_No output data to report._\n");
        }

        if std::fs::create_dir_all(reports_dir).is_ok() && std::fs::write(&path, &content).is_ok() {
            self.agent_report_saved = true;
            self.report_path = Some(path.clone());
            // The line is short, so the name of the file comes first.
            self.status = format!("report saved: {filename} in {}", reports_dir.display());
        }
    }

    /// Build a condensed console-history string from recent REPL entries and the current
    /// output/flow result, for inclusion in the agent's system prompt.
    pub fn build_console_history(&self) -> String {
        const MAX_ENTRIES: usize = 5;
        let entries = &self.repl.entries;
        if entries.is_empty() && self.output.is_none() && self.flows.is_none() {
            return String::new();
        }

        let mut lines: Vec<String> = Vec::new();
        let start = entries.len().saturating_sub(MAX_ENTRIES);
        for (i, e) in entries[start..].iter().enumerate() {
            let idx = start + i + 1;
            lines.push(format!("[{idx}] {inp}", inp = e.input));
            if !e.status.is_empty() {
                lines.push(format!("     → {status}", status = e.status));
            }
        }

        // Attach a preview of the current output/flow result if it came from the last entry.
        if let Some(t) = &self.output {
            lines.push(String::new());
            lines.push(format!("Current table — {} ({} / {} rows)", t.title, t.rows.len(), t.total));
            if !t.columns.is_empty() {
                lines.push(format!("  Columns: {}", t.columns.join(", ")));
            }
            let preview_rows = t.rows.iter().take(5);
            for row in preview_rows {
                let vals: Vec<&str> = row.iter().map(|c| c.v.as_str()).collect();
                lines.push(format!("  {}", vals.join(" | ")));
            }
            if t.rows.len() > 5 {
                lines.push(format!("  … ({} more row(s))", t.rows.len() - 5));
            }
        } else if let Some(fs) = &self.flows {
            lines.push(String::new());
            lines.push(format!("Current flow result — {} ({} flow(s))", fs.title, fs.total));
        }

        lines.join("\n")
    }
}
