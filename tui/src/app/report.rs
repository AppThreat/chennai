//! What is shown, written to a file.

use super::*;
use crate::agent::markdown::{code_span, fence, inline, visible};
use crate::config::{Config, MemoryStore};
use crate::flows::decide::Aside;
use crate::memory::command::{self, About, Filter};
use crate::memory::notes::Place;
use crate::memory::record::Origin;
use crate::memory::store::{self, Opened, Store};

impl App {
    /// Run `:memory <sub>` on facts in git notes. When they are kept in files, the error is what the
    /// user should know about that.
    pub(crate) fn memory_in_notes(&self, sub: &str) -> Result<(String, bool), Option<String>> {
        let (chosen, problem) = Config::memory_store();
        if chosen == MemoryStore::Files {
            return Err(problem);
        }
        let notes = match store::open(self.source_root.as_deref()) {
            Some(Opened { store: Store::Notes(notes), .. }) => notes,
            opened => return Err(opened.and_then(|opened| opened.notice)),
        };
        let (action, rest) = sub.split_once(char::is_whitespace).map_or((sub, ""), |(action, rest)| (action, rest.trim()));
        let needs_name = matches!(action, "show" | "forget" | "search") && rest.is_empty();
        let done = match action {
            _ if needs_name => return Ok((format!(":memory {action} needs a name or a word"), false)),
            "" | "list" => command::select(&notes, &Filter::default()).and_then(|found| {
                let files = command::in_files(&command::not_imported(&notes)?);
                Ok([Some(command::list(&notes, &found)), files].into_iter().flatten().collect::<Vec<_>>().join("\n"))
            }),
            "search" => {
                let filter = Filter { query: Some(rest.into()), ..Filter::default() };
                command::select(&notes, &filter).map(|found| command::list(&notes, &found))
            }
            "show" => command::show(&notes, rest),
            "forget" => command::forget(&notes, rest),
            "prune" => command::prune(&notes),
            "import" => command::import(&notes).map(|came| command::imported(&came)),
            "save" => {
                // Without a text it is what is on the screen, which the user did not word.
                let (name, body, origin) = match rest.split_once("-- ") {
                    Some((name, body)) => (name.trim(), body.trim().to_string(), Origin::User),
                    None => (rest, self.build_memory_body(), Origin::Agent),
                };
                let name = match name {
                    "" => chrono::Utc::now().format("memory-%Y-%m-%d-%H%M%S").to_string(),
                    name => name.to_string(),
                };
                command::save(&notes, &name, body, About::default(), Place::Same, origin)
            }
            "authors" | "trust" | "distrust" | "share" | "unshare" | "push" | "pull" | "purge" | "update" => {
                return Ok((format!("run `chennai memory {action}` in a shell of this project for that"), false));
            }
            _ => {
                let known = "list, search <word>, show <name>, save [<name>], forget <name>, prune, import";
                return Ok((format!("unknown :memory subcommand '{action}'; try {known}"), false));
            }
        };
        let (mut text, ok) = done.map_or_else(|why| (why.to_string(), false), |text| (text, true));
        for notice in store::of_notes(&notes) {
            text.push_str(&format!("\nnote: {notice}"));
        }
        Ok((visible(&text), ok))
    }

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
        if !self.chat.transcript.is_empty() {
            body.push_str("## Agent Response\n\n");
            for entry in &self.chat.transcript {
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
        } else if let Some(table) = &self.output {
            body.push_str(&table_markdown(table));
        } else if let Some(flows) = &self.flows {
            body.push_str(&flows_markdown(flows, &self.aside_of(flows)));
        }

        body
    }

    /// Write what the Output panel shows to a Markdown file of its own under `reports_dir`.
    pub fn save_report(&mut self, reports_dir: &std::path::Path) {
        self.in_project(|app| app.save_shown(reports_dir));
    }

    fn save_shown(&mut self, reports_dir: &std::path::Path) {
        if self.compare.is_some() {
            match self.compared_markdown() {
                Some(content) => drop(self.write_report(reports_dir, &content)),
                None => self.status = "there is nothing to save yet".into(),
            }
            return;
        }
        if let Some(open) = &self.review {
            let path = open.page.folder.join(crate::reviews::FILE);
            self.status = crate::views::one_line(&format!("every change is saved at once, in {}", path.display()));
            return;
        }
        let content = match self.screen() {
            Screen::Findings => self.listed_findings_markdown(),
            Screen::Agent => transcript_markdown(&self.chat.transcript),
            Screen::Table => self.output.as_deref().map(table_markdown).unwrap_or_default(),
            Screen::Tree => self.tree_page().map(|p| p.view.markdown()).unwrap_or_default(),
            Screen::Flows => self.flows.as_ref().map(|f| flows_markdown(f, &self.aside_of(f))).unwrap_or_default(),
            Screen::Start | Screen::Failure => String::new(),
        };
        if content.is_empty() {
            self.status = "there is nothing to save yet".into();
            return;
        }
        self.write_report(reports_dir, &content);
    }

    /// Which of the shown flows are set aside. All of them are written, also those that are not listed.
    fn aside_of(&self, flows: &FlowSet) -> Aside {
        self.flow_work.work.aside_among(0..flows.flows.len())
    }

    /// Write the answer of the agent, whatever is shown now. This is done once for each answer.
    pub fn save_answer(&mut self, reports_dir: &std::path::Path) {
        let content = transcript_markdown(&self.chat.transcript);
        self.chat.report_saved = self.write_report(reports_dir, &content);
    }

    fn write_report(&mut self, reports_dir: &std::path::Path, content: &str) -> bool {
        let now = chrono::Local::now();
        let content = format!("# Chennai Report\n\n_Generated: {}_\n\n{content}", now.format("%Y-%m-%d %H:%M:%S"));
        let stem = format!("chennai_report_{}", now.format("%Y%m%d_%H%M%S"));
        // Two reports of the same second are two files.
        let written = std::fs::create_dir_all(reports_dir).and_then(|()| {
            let mut number = 1;
            loop {
                let name = if number == 1 { format!("{stem}.md") } else { format!("{stem}_{number}.md") };
                match std::fs::File::create_new(reports_dir.join(&name)) {
                    Ok(mut file) => return std::io::Write::write_all(&mut file, content.as_bytes()).map(|()| name),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && number < 100 => number += 1,
                    Err(e) => return Err(e),
                }
            }
        });
        match written {
            Ok(name) => {
                // The line is short, so the name of the file comes first.
                self.status = format!("report saved: {name} in {}", reports_dir.display());
                self.chat.report_path = Some(reports_dir.join(name));
                true
            }
            Err(e) => {
                self.status = format!("the report was not saved: {e}");
                false
            }
        }
    }

    /// The findings that are listed, with their paths, and what was left out.
    fn listed_findings_markdown(&self) -> String {
        let findings = &self.findings;
        let listed = findings.visible.iter().filter_map(|at| findings.all.get(*at));
        let filtered = !findings.filter.is_empty() || !findings.severities.is_empty();
        let filtered = filtered.then_some((findings.visible.len(), findings.all.len()));
        findings_markdown(listed, filtered, &findings.left_out)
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

/// Findings with their paths. `filtered` is how many of how many there are, when a filter was
/// set, and `left_out` is what was not reported or not looked at.
pub(crate) fn findings_markdown<'a>(
    findings: impl IntoIterator<Item = &'a crate::agent::finding::Finding>,
    filtered: Option<(usize, usize)>,
    left_out: &[String],
) -> String {
    let mut out = String::new();
    for finding in findings {
        out.push_str(&crate::findings::markdown_of(finding));
        out.push('\n');
    }
    if let Some((shown, all)) = filtered {
        out.push_str(&format!("_{shown} of {all} findings: a filter was set._\n\n"));
    }
    if !left_out.is_empty() {
        out.push_str("### Left out or not assessed\n\n");
        left_out.iter().for_each(|note| out.push_str(&format!("- {}\n", inline(note))));
    }
    out
}

pub(crate) fn transcript_markdown(transcript: &[AgentEntry]) -> String {
    let mut content = String::new();
    for entry in transcript {
        match entry {
            AgentEntry::UserQuery(t) => content.push_str(&format!("## ❯ {}\n\n", t.replace('\n', " "))),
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
                    content.push_str(&format!("**{status}:**\n{}", fence(r)));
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
    content
}

/// A table with what the project says escaped.
pub(crate) fn table_markdown(table: &ResultTable) -> String {
    let row = |cells: Vec<String>| format!("| {} |\n", cells.join(" | "));
    let mut out = format!("## {}\n\n", inline(&table.title));
    if !table.columns.is_empty() {
        out.push_str(&row(table.columns.iter().map(|c| inline(c)).collect()));
        out.push_str(&row(vec!["---".into(); table.columns.len()]));
        table.rows.iter().for_each(|r| out.push_str(&row(r.iter().map(|c| inline(&c.v)).collect())));
        out.push('\n');
    }
    out.push_str(&format!("_Total: {} row(s)_\n", table.total));
    out
}

pub(crate) fn flows_markdown(flows: &FlowSet, aside: &Aside) -> String {
    let mut out = format!("## {}\n\n_Total: {} flow(s)_\n\n", inline(&flows.title), flows.total);
    out.extend(aside.words().map(|words| format!("_{words}_\n\n")));
    for (at, flow) in flows.flows.iter().enumerate() {
        out.push_str(&format!("### Flow {}: {} to {}\n\n", flow.id, code_span(&flow.source), code_span(&flow.sink)));
        if flow.has_check() {
            out.push_str("A check or a change of the value is on this flow. Whether it is enough was not judged.\n\n");
        }
        if let Some(words) = aside.here.get(&at) {
            out.push_str(&format!("Set aside, {}.\n\n", inline(words)));
        }
        for step in &flow.steps {
            let place = code_span(&format!("{}:{}", step.file, step.line));
            out.push_str(&format!("- {} {place} {} {}\n", inline(&step.kind), code_span(&step.method), code_span(&step.code)));
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn facts_of_the_interface_say_who_worded_them_and_where_they_are() {
        crate::config::STORE_OF_TEST.set(MemoryStore::GitNotes);
        let dir = tempfile::tempdir().unwrap();
        let mut app = App::new(None, "x.atom".into(), Summary::default(), None);
        app.source_root = Some(dir.path().to_string_lossy().into_owned());
        let mut run = |line: &str| {
            app.execute(line);
            app.status.clone()
        };
        // Without a repository they are kept in files, and every answer says so.
        for line in [":memory save in-file -- typed", ":memory list", ":memory show in-file", ":memory push origin"] {
            assert!(run(line).contains("kept in files and not in git notes"), "{line}");
        }
        let git = |args: &[&str]| {
            let person = ["-c", "user.name=a", "-c", "user.email=a@example.org", "-c", "commit.gpgSign=false"];
            let mut git = std::process::Command::new("git");
            assert!(git.args(person).args(args).current_dir(dir.path()).status().unwrap().success());
        };
        git(&["init", "-q", "--template="]);
        git(&["commit", "-q", "--allow-empty", "-m", "first"]);
        let list = run(":memory list");
        assert!(list.contains("only in files and not used: in-file") && !list.contains("kept in files and"), "{list}");
        run(":memory save typed -- in the words of the user");
        run(":memory save shown");
        assert!(run(":memory show typed").contains("worded by a person"));
        let shown = run(":memory show shown");
        assert!(shown.contains("worded by an agent") && !shown.contains("grounded_by"), "{shown}");
        crate::config::STORE_OF_TEST.set(MemoryStore::Files);
    }


    fn table(value: &str) -> ResultTable {
        serde_json::from_value(serde_json::json!({
            "title": "Calls", "columns": ["name"], "rows": [[{"v": value}]], "total": 1,
        }))
        .unwrap()
    }

    #[test]
    fn a_report_has_what_is_shown_and_not_an_answer_from_before() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = App::new(None, String::new(), Default::default(), None);
        app.chat.transcript.push(AgentEntry::Text("the answer".into()));
        app.save_answer(dir.path());
        assert!(app.chat.report_saved);
        app.output = Some(table("a|b").into());
        app.choose(Screen::Table);
        app.save_report(dir.path());
        let text = std::fs::read_to_string(app.chat.report_path.as_ref().unwrap()).unwrap();
        assert!(text.contains("| a\\|b |") && !text.contains("the answer"), "{text}");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[test]
    fn a_report_of_the_findings_has_those_that_are_listed() {
        use crate::findings::tests::finding;
        let dir = tempfile::tempdir().unwrap();
        let mut app = App::new(None, String::new(), Default::default(), None);
        app.findings.all = vec![
            finding("first", ("a.py", 1), crate::agent::finding::Severity::High, &[("a.py", 1, "run(x)")]),
            finding("second", ("b.py", 2), crate::agent::finding::Severity::High, &[("b.py", 2, "go(y)")]),
        ];
        app.findings.open = true;
        app.findings.set_filter("first");
        app.save_report(dir.path());
        let text = std::fs::read_to_string(app.chat.report_path.as_ref().unwrap()).unwrap();
        assert!(text.contains("run(x)") && !text.contains("go(y)") && text.contains("1 of 2 findings"), "{text}");
    }

    #[test]
    fn without_a_result_no_file_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let mut app = App::new(None, String::new(), Default::default(), None);
        app.save_report(dir.path());
        assert_eq!(app.status, "there is nothing to save yet");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
