//! What a line of the REPL does.

use super::*;

impl App {
    /// Submit the current REPL line: execute it and clear the input.
    pub fn submit_repl(&mut self) {
        let text = self.repl.text();
        self.execute(&text);
        self.repl.clear();
    }

    /// Clear the agent transcript, token meters and REPL scrollback to start a fresh
    /// session. Keeps the loaded atom/backend/engine and summary panel intact, so the
    /// next query starts from a clean slate without reloading the analysis.
    pub fn clear_session(&mut self) {
        self.clear_transcript();
        self.chat.total_in = 0;
        self.chat.total_out = 0;
        self.chat.last_tool = None;
        self.chat.scroll = 0;
        self.chat.auto_scroll = true;
        self.chat.report_saved = false;
        self.chat.history.clear();
        self.chat.kept.end();
        self.chat.query_text.clear();
        self.repl.clear_scrollback();
        self.waiting.clear();
        self.output = None;
        self.flows = None;
        self.detail = None;
        self.view = None;
        self.failure = None;
    }

    /// Run the query for a summary row, echoing the command into the REPL first.
    pub fn run_summary_row(&mut self, idx: usize, focus_output: bool) {
        let repl_text = self
            .summary
            .rows
            .get(idx)
            .and_then(|r| commands::by_label(&r.label))
            .map(|c| c.repl.to_string());
        if let Some(text) = repl_text {
            self.repl.set_text(&text);
            self.execute(&text);
            if focus_output {
                match &mut self.pending {
                    Some(pending) => pending.focus = true,
                    None if self.output.is_some() => self.focus = Panel::Output,
                    None => {}
                }
            }
        }
    }

    /// Parse and execute a command line, recording it in the REPL scrollback.
    ///
    /// Routing priority:
    /// 1. Empty input → no-op.
    /// 2. `/slash` commands → start agent with the slash-command template.
    /// 3. Free-text (when agent is enabled and input is not recognised DSL) → start agent.
    /// 4. Flow expressions → deferred to `pending` (dataflows/reachables/cryptos).
    /// 5. Recognised structured queries → `query` command.
    /// 6. Everything else → `eval` (arbitrary chen DSL).
    ///
    /// A question for the agent is only recorded here; [`crate::driver::Driver::tick`] starts
    /// the run.
    pub fn execute(&mut self, text: &str) {
        self.in_project(|app| app.execute_here(text));
    }

    fn execute_here(&mut self, text: &str) {
        let t = text.trim().to_string();
        if t.is_empty() {
            return;
        }

        self.failure = None;
        self.asked = t.clone();

        // A previewed removal is confirmed by the next command or not at all.
        let previewed = self.session_plan.take();
        if t == ":analyze" {
            if self.has_to_wait(&t) {
                self.wait_for_analysis(Waiting::Command(t));
                return;
            }
            let status = match self.analyze_again() {
                Ok(()) => "the code is being analyzed again".to_string(),
                Err(why) => why,
            };
            self.repl.record(&t, status.clone(), true);
            self.status = status;
            return;
        }
        if t == ":depscan" || t.starts_with(":depscan ") {
            self.depscan_command(&t);
            return;
        }
        if t == ":conversations" || t.starts_with(":conversations ") {
            self.conversations_command(&t);
            return;
        }
        if t == ":session" || t.starts_with(":session ") {
            self.session_command(&t, previewed);
            return;
        }
        if t == ":settings" {
            self.settings_command(&t);
            return;
        }
        if let Some(asked) = crate::hub::parse_command(&t) {
            let status = match asked {
                Ok(request) => {
                    self.requested = Some(request);
                    "asked".to_string()
                }
                Err(why) => why,
            };
            self.repl.record(&t, status.clone(), true);
            self.status = status;
            return;
        }

        // Help: list everything a human can type, plus the tools the AI agent calls.
        // Works whether or not the agent is enabled, and matches both `help` and `/help`.
        if t.eq_ignore_ascii_case("help") || t == "/help" {
            let backend_name = self.backend.as_ref().map(|b| b.backend_name());
            self.repl.record(&t, help_text(self.agent_enabled, backend_name), true);
            self.help = Some(0);
            self.status = "commands listed".into();
            return;
        }

        if t == ":triage" {
            self.repl.record(&t, "triage of the undecided findings".into(), true);
            self.start_triage();
            return;
        }

        // The findings and the views that every analysis has.
        if t.eq_ignore_ascii_case("findings") {
            self.repl.record(&t, "findings of the rules".into(), true);
            self.show_findings();
            return;
        }
        if let Some(view) = View::by_command(&t)
            && !matches!(view, View::Flows | View::Crypto)
        {
            self.repl.record(&t, "running…".into(), true);
            let entry = self.repl.entries.len() - 1;
            self.open_view(view, Some(entry));
            return;
        }

        // Clear: wipe the agent transcript, token meters and REPL scrollback to start a
        // fresh session. The loaded atom/backend/engine and summary panel are kept intact.
        if t == "/clear" {
            if self.chat.active {
                self.repl.record(&t, "agent is running — press Esc to stop it".into(), false);
            } else {
                self.clear_session();
                self.status = "session cleared".into();
            }
            return;
        }

        // Slash commands: /orchestrate, /audit, /security-review, /code-review, /explain, /trace, /help
        if let Some(slash_cmd) = t.strip_prefix('/') {
            // Special-case: /orchestrate and /audit trigger orchestrated mode.
            // Split the command word from the free-text objective so that
            // `/audit find SQLi` is recognized (not just the bare `/audit`).
            let mut cmd_parts = slash_cmd.splitn(2, char::is_whitespace);
            let cmd_word = cmd_parts.next().unwrap_or("");
            if cmd_word == "orchestrate" || cmd_word == "audit" {
                if self.agent_enabled && !self.chat.active {
                    // Everything after the command name is the objective.
                    let objective = cmd_parts.next()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());
                    self.chat.orchestrate_once = true;
                    self.chat.orchestrate_objective = objective.clone();

                    let label = objective.as_deref().unwrap_or("full audit");
                    self.status = format!("orchestrating: {label}");
                    self.chat.query_text = t.clone();

                    // Discover and display the available roles.
                    let base = self.source_root.as_ref()
                        .map(std::path::PathBuf::from)
                        .unwrap_or_else(|| std::path::PathBuf::from("."));
                    let manifest = crate::agent::roles::load_manifest(&base);
                    let role_names = crate::agent::roles::spawnable_roles(&base, &manifest);
                    let roles_display = role_names.join(", ");
                    self.repl.record(
                        &t,
                        format!("Starting orchestrated audit — roles: {}", roles_display),
                        true,
                    );

                    // Set up agent state the same way as other slash commands.
                    self.chat.slash_prompt = None;
                    self.chat.slash_tools = None;
                    self.chat.slash_effort = None;
                    self.chat.begin();
                    self.clear_transcript();
                    self.chat.history.clear(); // Orchestrator starts fresh.
                    self.chat.transcript.push(AgentEntry::UserQuery(t.clone()));
                    self.choose(Screen::Agent);
                    self.chat.total_in = 0;
                    self.chat.total_out = 0;
                    self.chat.last_tool = None;
                    self.chat.scroll = 0;
                    self.chat.auto_scroll = true;
                    self.chat.report_saved = false;
                    self.output = None;
                    self.flows = None;
                    self.detail = None;
                } else if !self.agent_enabled {
                    self.repl.record(&t, self.no_model(), false);
                } else {
                    self.repl.record(&t, "agent already running".into(), false);
                }
                return;
            }

            // Known slash commands: /security-review, /code-review, /explain, /trace
            if self.agent_enabled && !self.chat.active {
                let cmd = slash_cmd.to_string();
                // The query is shown in the agent transcript, not the REPL scrollback.
                self.status = format!("agent: /{cmd}");
                self.chat.query_text = t.clone();
                // Use a curated template (prompt body + tool allowlist + effort)
                // for known slash commands; unknown ones fall back to free-text.
                    match crate::agent::slash_command(&cmd) {
                        Some(sc) => {
                            self.chat.slash_prompt = Some(sc.body);
                            // Map atom_* tool names to backend-specific equivalents.
                            let backend_name = self.backend.as_ref().map(|b| b.backend_name()).unwrap_or("");
                            self.chat.slash_tools = sc.tools.map(|tools| {
                                if !backend_name.is_empty() {
                                    tools.into_iter().map(|t| map_atom_to_backend_tool(&t, backend_name)).collect()
                                } else {
                                    tools
                                }
                            });
                            self.chat.slash_effort = sc.effort;
                        }
                        None => {
                            self.chat.slash_prompt = None;
                            self.chat.slash_tools = None;
                            self.chat.slash_effort = None;
                        }
                    }
                // Signal that the agent is to start. The driver spawns the thread when it
                // sees this flag.
                self.chat.begin();
                self.clear_transcript();
                self.chat.transcript.push(AgentEntry::UserQuery(t.clone()));
                    self.choose(Screen::Agent);
                self.chat.total_in = 0;
                self.chat.total_out = 0;
                self.chat.last_tool = None;
                self.chat.scroll = 0;
                self.chat.auto_scroll = true;
                self.chat.report_saved = false;
                self.output = None;
                self.flows = None;
                self.detail = None;
                return;
            } else if !self.agent_enabled {
                self.repl.record(&t, self.no_model(), false);
            } else {
                self.repl.record(&t, "agent already running".into(), false);
            }
            return;
        }

        // Before the engine or the report is there, what would ask it is kept until it is.
        let asks_the_analysis = t.starts_with(':') && !t.starts_with(":memory")
            || !t.starts_with(['/', ':']) && (looks_like_dsl_or_command(&t) || !self.agent_enabled);
        if (asks_the_analysis || t.eq_ignore_ascii_case("bom") || t.to_ascii_lowercase().starts_with("bom "))
            && self.has_to_wait(&t)
        {
            self.wait_for_analysis(Waiting::Command(t));
            return;
        }

        // BOM command: show the software bill of materials as a table.
        let lower = t.to_ascii_lowercase();
        if lower == "bom" || lower == ":bom" || lower.starts_with("bom ") || lower.starts_with(":bom ") {
            let filter = t.split_once(' ').map(|(_, rest)| rest.trim().to_string())
                .filter(|s| !s.is_empty());
            let tree = filter.as_deref().and_then(|f| f.strip_prefix("tree")).filter(|q| q.is_empty() || q.starts_with(' '));
            if let Some(query) = tree {
                self.repl.record(&t, "dependency tree".into(), self.bom_store.is_some());
                self.show_dependency_tree(query.trim());
                return;
            }
            self.repl.record(&t, "BOM components loaded".into(), true);
            self.show_bom_table(filter.as_deref());
            self.status = format!("BOM: {} components, t shows what depends on what", self.bom_store.as_ref().map(|s| s.total_components).unwrap_or(0));
            return;
        }

        // Memory command: inspect and manage the per-project fact store.
        if lower.starts_with(":memory") {
            let sub = t.split_once(' ').map(|(_, rest)| rest.trim()).unwrap_or("");
            let notice = match self.memory_in_notes(sub) {
                Ok((status, ok)) => {
                    self.repl.record(&t, status.clone(), ok);
                    self.status = status;
                    return;
                }
                Err(notice) => notice,
            };
            let store = crate::agent::memory::FactStore::open(self.source_root.as_deref());
            let (status, ok) = match (sub, store) {
                ("", _) | ("list", _) => {
                    match crate::agent::memory::FactStore::open(self.source_root.as_deref()) {
                        Some(s) => {
                            let mut lines: Vec<String> = s.list().iter()
                                .map(|f| format!("{} ({}) — {}", f.name, f.fact_type.as_str(), f.description))
                                .collect();
                            if lines.is_empty() {
                                lines.push("no facts stored".into());
                            }
                            let foreign = s.foreign();
                            if !foreign.is_empty() {
                                lines.push(format!(
                                    "not used, because chennai did not write them for you: {} \
                                     (read the file, then `:memory trust <name>`)",
                                    foreign.join(", ")
                                ));
                            }
                            (lines.join("\n"), true)
                        }
                        None => ("fact store not available".into(), false),
                    }
                }
                ("prune", Some(s)) => {
                    let report = s.prune(&Default::default());
                    let parts = vec![
                        if report.demoted > 0 { Some(format!("{} demoted", report.demoted)) } else { None },
                        if report.evicted > 0 { Some(format!("{} evicted", report.evicted)) } else { None },
                    ];
                    let msg = parts.into_iter().flatten().collect::<Vec<_>>();
                    if msg.is_empty() {
                        ("prune: nothing to do".into(), true)
                    } else {
                        (format!("prune: {}", msg.join(", ")), true)
                    }
                }
                ("prune", None) => ("fact store not available".into(), false),
                (sub, Some(s)) if sub.starts_with("trust ") => {
                    let name = sub["trust ".len()..].trim();
                    match s.trust(name) {
                        Ok(()) => (format!("fact '{name}' is trusted from now on"), true),
                        Err(e) => (format!("failed to trust '{name}': {e}"), false),
                    }
                }
                (sub, Some(s)) if sub.starts_with("show ") || sub.starts_with("forget ") => {
                    let parts: Vec<&str> = sub.splitn(2, ' ').collect();
                    let action = parts[0];
                    let name = parts.get(1).unwrap_or(&"");
                    if name.is_empty() {
                        (format!(":memory {action} <name> — name is required"), false)
                    } else if action == "show" {
                        match s.load(name) {
                            Some(f) => {
                                let content = crate::agent::memory::FactStore::format_fact_file(
                                    &f.name, &f.description, f.fact_type,
                                    f.grounded_by.as_deref(), f.confidence.as_deref(),
                                    &f.source_refs, &f.created, &f.updated,
                                    f.commit.as_deref(), &f.body,
                                );
                                (content, true)
                            }
                            None => (format!("fact '{name}' not found"), false)
                        }
                    } else {
                        match s.delete(name) {
                            Ok(()) => (format!("fact '{name}' deleted"), true),
                            Err(e) => (format!("failed to delete '{name}': {e}"), false),
                        }
                    }
                }
                (sub, Some(s)) if sub == "save" || sub.starts_with("save ") => {
                    let rest = if sub.starts_with("save ") { sub.strip_prefix("save ").unwrap_or("").trim() } else { "" };
                    let (name, explicit_body) = rest.split_once(" -- ")
                        .map(|(n, b)| (n.trim(), Some(b.trim().to_string())))
                        .unwrap_or((rest, None));
                    let name = if name.is_empty() {
                        chrono::Utc::now().format("memory-%Y-%m-%d-%H%M%S").to_string()
                    } else {
                        name.to_string()
                    };
                    let body = explicit_body.unwrap_or_else(|| self.build_memory_body());
                    let description = body.chars().take(80).collect();
                    let fact = crate::agent::memory::Fact {
                        name: name.clone(),
                        description,
                        fact_type: crate::agent::memory::FactType::Project,
                        grounded_by: Some("user".into()),
                        confidence: Some("high".into()),
                        source_refs: vec![],
                        created: chrono::Utc::now().format("%Y-%m-%d").to_string(),
                        updated: chrono::Utc::now().format("%Y-%m-%d").to_string(),
                        commit: None,
                        body,
                    };
                    match s.save(&fact) {
                        Ok(()) => (format!("fact '{}' saved", name), true),
                        Err(e) => (format!("failed to save: {e}"), false),
                    }
                }
                (sub, _) if sub.starts_with("show ") || sub.starts_with("forget ") => {
                    ("fact store not available".into(), false)
                }
                (sub, _) if sub == "save" || sub.starts_with("save ") => {
                    ("fact store not available".into(), false)
                }
                (sub, _) => (format!("unknown :memory subcommand '{sub}' — try list, show <name>, forget <name>, trust <name>, prune, save [<name>]"), false),
            };
            let status = notice.map_or_else(|| status.clone(), |notice| format!("{status}\nnote: {notice}"));
            self.repl.record(&t, status.clone(), ok);
            self.status = status;
            return;
        }

        // Custom tool invocation: `:tool_name key=value …` runs one of the agent's tools
        // directly (no LLM in the loop) and shows the result in the scrollback. This exposes
        // the same toolset the AI uses — atom_* traversal helpers (atom_reaches, atom_callgraph,
        // …) and the loaded backend's tools (blint_*, rusi_*, golem_*, kosi_*, dosai_*), plus bom_query
        // and project_memory. `:bom` and `:memory` are handled above and keep their own behaviour.
        if let Some(rest) = t.strip_prefix(':') {
            let (name, arg_str) = rest
                .split_once(char::is_whitespace)
                .map(|(n, a)| (n.trim(), a.trim()))
                .unwrap_or((rest.trim(), ""));
            if name.is_empty() {
                self.repl.record(&t, "usage: :<tool_name> key=value …  (type `:` then Ctrl-Space to list tools, or `help`)".into(), false);
                return;
            }
            if !self.is_known_tool(name) {
                self.repl.record(&t, format!("unknown tool ':{name}' — type `:` then Ctrl-Space to list tools, or `help`"), false);
                self.status = "unknown tool".into();
                return;
            }
            let input = match parse_tool_args(arg_str) {
                Ok(v) => v,
                Err(e) => {
                    self.repl.record(&t, e, false);
                    self.status = "bad tool args".into();
                    return;
                }
            };
            self.repl.record(&t, "running…".into(), true);
            let entry = self.repl.entries.len() - 1;
            let (name, source_root) = (name.to_string(), self.source_root.clone());
            let backend = self.backend.as_ref().map(|b| b.clone_box());
            let reports_dir = self.deferred_reports_dir.clone();
            self.request(&t, Some(entry), true, move |engine, _| {
                let env = crate::agent::ToolEnv {
                    engine,
                    backend: backend.as_deref(),
                    source_root: source_root.as_deref(),
                    reports_dir: reports_dir.as_deref().map(std::path::Path::new),
                    debug_logger: None,
                    findings: None,
                    process_note: None,
                    run: None,
                    fuzz: false,
                };
                let res = crate::agent::dispatch_tool(&env, "repl", &name, &input);
                Outcome::Text(name, res.content, res.is_error)
            });
            return;
        }

        // Free-text routing: when the agent is enabled and input doesn't look like a DSL command
        // or a flow expression, route to the agent.
        if self.agent_enabled && !self.chat.active && !looks_like_dsl_or_command(&t) {
            self.ask_agent(&t);
            return;
        }

        // Free-text without AI: agent is disabled, so the engine's eval can't handle natural language.
        // Show a helpful message instead of making the user parse a raw Scala error.
        if !self.agent_enabled && !looks_like_dsl_or_command(&t) {
            let msg = self.no_model();
            self.repl.record(&t, msg, false);
            self.status = "the agent has no model; :settings shows what is set and what to do".into();
            return;
        }

        // Data-flow expressions are routed to the structured `flows` command (master/detail view):
        // a `reachables`/`cryptos`/`dataflows` preset (optionally with `take=`/`limit=`/`offset=`
        // and `sourceTags=`/`sinkTags=` slicing args), or any expression invoking the dataflow DSL.
        let flow_args = if let Some(args) = parse_flow_command(&t) {
            Some(args)
        } else if lower.contains("reachablebyflows") || t.contains(".df(") {
            Some(serde_json::json!({ "expr": t }))
        } else {
            None
        };

        if let Some(args) = flow_args {
            self.repl.record(&t, "running…".into(), true);
            let entry = self.repl.entries.len() - 1;
            if self.engine.is_none() {
                // The other analyzers have one view for each preset.
                let cryptos = args.get("preset").and_then(Value::as_str) == Some("cryptos");
                self.open_view(if cryptos { View::Crypto } else { View::Flows }, Some(entry));
                return;
            }
            self.request(&t, Some(entry), true, |engine, cancel| {
                ask(engine, cancel, "flows", args).map_or_else(Outcome::Error, Outcome::Flows)
            });
            return;
        }

        // Recognised commands map to a structured `query`; anything else is forwarded verbatim to
        // the engine's REPL via `eval` (which appends `.toJson` to make it parseable).
        let (cmd, args, kind) = match commands::parse(&t) {
            Some(q) => {
                let mut args = serde_json::json!({ "kind": q.kind, "limit": 5000 });
                if let Some(p) = &q.pattern {
                    args["pattern"] = serde_json::Value::String(p.clone());
                }
                ("query", args, Some(q.kind))
            }
            None => ("eval", serde_json::json!({ "expr": t }), None),
        };
        self.repl.record(&t, "running…".into(), true);
        let entry = self.repl.entries.len() - 1;
        self.request(&t, Some(entry), false, move |engine, cancel| {
            ask(engine, cancel, cmd, args).map_or_else(Outcome::Error, |table| Outcome::Table(table, kind))
        });
    }

    /// Put a question to the agent as it is, also one that reads like a command, such as `files`.
    /// A line that begins with `/` is a command of the agent.
    pub fn question(&mut self, text: &str) {
        let t = text.trim();
        if t.starts_with('/') {
            self.execute(t);
        } else if !t.is_empty() && self.agent_enabled && !self.chat.active {
            self.failure = None;
            self.asked = t.to_string();
            self.ask_agent(t);
        }
    }

    /// Put `full` to the agent, which the conversation shows as `shown`.
    pub(crate) fn question_as(&mut self, shown: &str, full: &str) {
        self.failure = None;
        self.asked = shown.to_string();
        self.ask_agent_as(shown, full);
    }

    fn ask_agent(&mut self, t: &str) {
        self.ask_agent_as(t, t);
    }

    fn ask_agent_as(&mut self, t: &str, full: &str) {
        // The query is shown in the agent transcript, not the REPL scrollback.
        self.status = "agent thinking...".into();
        self.chat.query_text = self.chat.kept.with_summary(full);
        self.chat.begin();
        self.clear_transcript();
        self.chat.transcript.push(AgentEntry::UserQuery(t.to_string()));
        self.choose(Screen::Agent);
        self.chat.total_in = 0;
        self.chat.total_out = 0;
        self.chat.last_tool = None;
        self.chat.scroll = 0;
        self.chat.auto_scroll = true;
        self.chat.report_saved = false;
        self.output = None;
        self.flows = None;
        self.detail = None;
    }

    /// `:session`, which shows what chennai keeps for the project and removes it. A removal is
    /// shown first and needs `:session confirm`.
    pub(crate) fn session_command(&mut self, text: &str, previewed: Option<crate::session::plan::Plan>) {
        let words: Vec<&str> = text.split_whitespace().skip(1).collect();
        let (status, ok, table) = match self.session_step(&words, previewed) {
            Ok((status, table)) => (status, true, table),
            Err(why) => (why, false, None),
        };
        if let Some(table) = table {
            self.install_table(table, None);
        }
        self.repl.record(text, status.clone(), ok);
        self.status = status;
    }

    pub(crate) fn session_step(
        &mut self,
        words: &[&str],
        previewed: Option<crate::session::plan::Plan>,
    ) -> Result<(String, Option<ResultTable>), String> {
        use crate::session::{self, plan, plan::Action};
        let root = self.source_root.as_ref().map(std::path::PathBuf::from).or_else(session::current_project);
        let project = root.ok_or("there is no project folder to look in")?;
        let archives = session::archive::directory();
        let action = match words {
            [] | ["list"] => {
                let listing = plan::list(&project, archives.as_deref())?;
                return Ok((listing.summary(), Some(listing.table())));
            }
            ["clear"] => Some(Action::Clear),
            ["archive"] => Some(Action::Archive),
            ["delete"] => Some(Action::Delete { decisions: false }),
            ["delete", "--with-decisions"] => Some(Action::Delete { decisions: true }),
            ["confirm"] => None,
            _ => return Err("use :session, :session clear, archive or delete [--with-decisions], then confirm".into()),
        };
        let starting = self.init_phase == InitPhase::Starting;
        let background = self.bg_progress.lock().is_ok_and(|p| p.iter().any(|t| t.status == BgStatus::Running));
        if starting || background || self.any_running() || self.scan_is_running() {
            return Err("wait until the running work has ended".into());
        }
        let Some(action) = action else {
            let plan = previewed.ok_or("there is nothing to confirm; preview a removal first")?;
            let done = plan::apply(&plan, archives.as_deref())?;
            return Ok((done.words().trim_end().to_string(), None));
        };
        let plan = plan::plan(&project, action)?;
        let mut status = plan.summary();
        let table = plan.table();
        if !plan.remove.is_empty() || !plan.leftovers.is_empty() || !plan.atom_caches.is_empty() {
            status.push_str("; type :session confirm to do it");
            self.session_plan = Some(plan);
        }
        Ok((status, Some(table)))
    }
}

/// Build the `help` text listing what a human can type in the REPL, plus a reference
/// to the tools the AI agent calls on its own. `agent_enabled` toggles the AI-specific
/// lines; `backend_name` (e.g. "rusi") names the loaded non-atom backend, if any.
pub fn help_text(agent_enabled: bool, backend_name: Option<&str>) -> String {
    let mut s = String::new();
    s.push_str("Chennai — commands you can type in the REPL\n");

    s.push_str("\nAsk / control:\n");
    if agent_enabled {
        s.push_str("  <natural language>           Ask the AI agent, e.g. \"where is user input validated?\"\n");
        s.push_str("  /security-review             Audit the code for vulnerabilities\n");
        s.push_str("  /code-review                 Review the code for bugs and quality\n");
        s.push_str("  /explain                     Explain how the code works\n");
        s.push_str("  /trace                       Trace a data flow end to end\n");
    } else {
        s.push_str("  (The agent has no model, so questions in words and /security-review, /code-review,\n");
        s.push_str("   /explain and /trace are not answered; :settings shows what is set and what to do)\n");
    }
    s.push_str("  /clear                       Clear the transcript & scrollback (keeps atom loaded)\n");
    s.push_str("  help                         Show this help\n");
    s.push_str("  :analyze                     Analyze the code again\n");

    if backend_name.is_none() {
        s.push_str("\nQuery commands (chen DSL):\n");
        s.push_str("  atom.file                    List files\n");
        s.push_str("  atom.method                  All methods (also .external / .internal)\n");
        s.push_str("  atom.call                    Call sites\n");
        s.push_str("  atom.namespace               Namespaces\n");
        s.push_str("  atom.annotation              Annotations\n");
        s.push_str("  atom.imports                 Imports\n");
        s.push_str("  atom.literal                 Literals\n");
        s.push_str("  atom.configFile              Config files\n");
        s.push_str("  atom.tag.name(\"crypto.*\")    Nodes by tag pattern (framework.*, pkg.*, …)\n");
        s.push_str("  <chen DSL expr>.toJson       Evaluate any chen expression\n");

        s.push_str("\nData-flow commands:\n");
        s.push_str("  dataflows                    Show data flows (master/detail view)\n");
        s.push_str("  reachables take=200 limit=20 Reachable flows, with optional slicing args\n");
        s.push_str("  cryptos                      Crypto-related flows\n");
        s.push_str("  <expr>.reachableByFlows      Run an arbitrary data-flow expression\n");
    }

    s.push_str("\nOther:\n");
    s.push_str("  bom [filter]                 Show the CycloneDX SBOM components\n");
    s.push_str("  bom tree [words]             What depends on what, and what brings a component in\n");
    s.push_str("  :memory list                 List per-project facts (also: show <n>, forget <n>, save [<n>], prune)\n");
    if crate::config::Config::memory_store().0 == crate::config::MemoryStore::GitNotes {
        s.push_str("                               With facts in git notes also: search <word>, import\n");
    }
    s.push_str("  :depscan                     Vulnerabilities, memory safety and post-quantum transition, from dep-scan\n");
    s.push_str("                               (also: scan, offline, stop, vulnerabilities, memory, pqc)\n");
    s.push_str("  :session                     What chennai keeps here (also: clear, archive, delete, then confirm)\n");
    s.push_str("  :settings                    The theme, the provider, the model and the file that they are in\n");
    s.push_str("  :theme [name]                Choose the colors, from a list or by name\n");
    s.push_str("  :conversations               What was asked here before (:conversations N takes one up)\n");
    s.push_str("  :projects                    Every project that chennai knows, to search and open\n");
    s.push_str("  :agent-pane                  Follow the agent in a split of tmux, Rex or Ghostty (also Ctrl+T v)\n");

    // Run a tool directly. These are the same tools the AI agent calls — humans can
    // invoke them too via `:tool key=value …` (or `:tool {json}`). Type `:` then
    // Ctrl-Space to list tools / argument keys.
    s.push_str("\nRun a tool directly (:tool key=value … — Ctrl-Space to autocomplete):\n");
    match backend_name {
        Some(name) => {
            s.push_str(&format!("  :{name}_…                     Backend tools for the loaded {name} project\n"));
            s.push_str(&format!("                               e.g. :{name}_summary   :{name}_query pattern=crypto\n"));
        }
        None => {
            s.push_str("  :atom_reaches name=execQuery Prove reachability to a sink (data-flow path)\n");
            s.push_str("  :atom_callgraph name=main    Call graph around a method\n");
            s.push_str("  :atom_callsites name=foo     Where a method is called\n");
            s.push_str("  :atom_controlflow name=foo   Control-flow of a method\n");
            s.push_str("  :atom_trace_back name=open   Checks on the paths to a call\n");
            s.push_str("  :atom_access_map             Routes and their protections\n");
            s.push_str("  :atom_package_uses package=x Where the project uses a package\n");
            s.push_str("  :atom_algorithms             Detected algorithms / crypto\n");
            s.push_str("  :atom_query kind=tags        Run a structured atom query\n");
            s.push_str("  :blint_… / :rusi_… / :golem_… / :kosi_… / :dosai_…   Backend tools, when a backend is loaded\n");
        }
    }
    s.push_str("  :bom_query query=log4j       Search the SBOM components\n");

    s
}

/// Parse the argument portion of a `:tool` command into the JSON `input` a tool expects.
///
/// Two forms are accepted:
///   - a raw JSON object: `:atom_reaches {"name":"exec","limit":5}`
///   - `key=value` pairs: `:atom_reaches name=exec limit=5`
///
/// For the `key=value` form, values are coerced to bool/integer/float when they parse as
/// such, otherwise kept as strings. Values containing spaces require the JSON form.
pub(crate) fn parse_tool_args(s: &str) -> Result<serde_json::Value, String> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(serde_json::json!({}));
    }
    if s.starts_with('{') {
        return serde_json::from_str(s).map_err(|e| format!("invalid JSON args: {e}"));
    }
    let mut map = serde_json::Map::new();
    for tok in s.split_whitespace() {
        let Some((k, v)) = tok.split_once('=') else {
            return Err(format!("bad arg '{tok}' — expected key=value, or pass a JSON object"));
        };
        map.insert(k.to_string(), coerce_arg(v));
    }
    Ok(serde_json::Value::Object(map))
}

/// Coerce a bare `key=value` value to bool/integer/float when it parses cleanly, else a string.
pub(crate) fn coerce_arg(v: &str) -> serde_json::Value {
    if v == "true" || v == "false" {
        return serde_json::Value::Bool(v == "true");
    }
    if let Ok(i) = v.parse::<i64>() {
        return serde_json::Value::from(i);
    }
    if let Ok(f) = v.parse::<f64>() {
        return serde_json::Value::from(f);
    }
    serde_json::Value::String(v.to_string())
}

/// Parse a flow-preset command line into engine `flows` arguments.
///
/// Recognises a leading preset word (`dataflows`, `reachables`, or `cryptos`) optionally followed
/// by whitespace-separated `key=value` slicing args. Supported keys:
///   - `take` / `limit` / `offset` → integer arguments (invalid values are ignored).
///   - `sourceTags` / `sinkTags` → `|`- or `,`-delimited tag lists (passed through verbatim).
///
/// Examples: `dataflows`, `reachables take=200 limit=20`, `dataflows sinkTags=sql,code-execution`.
/// Returns `None` when the line does not start with a known preset.
pub fn parse_flow_command(input: &str) -> Option<serde_json::Value> {
    let mut parts = input.split_whitespace();
    let preset = parts.next()?.to_ascii_lowercase();
    if !matches!(preset.as_str(), "dataflows" | "reachables" | "cryptos") {
        return None;
    }
    let mut args = serde_json::Map::new();
    args.insert("preset".into(), serde_json::Value::String(preset));
    for tok in parts {
        let Some((key, val)) = tok.split_once('=') else {
            // A bare trailing token that isn't a key=value pair means this isn't a clean flow
            // command (e.g. free text starting with the word "dataflows"); don't claim it.
            return None;
        };
        match key {
            "take" | "limit" | "offset" => {
                if let Ok(n) = val.parse::<i64>() {
                    args.insert(key.into(), serde_json::Value::from(n));
                }
            }
            "sourceTags" | "sinkTags" => {
                args.insert(key.into(), serde_json::Value::String(val.to_string()));
            }
            _ => return None,
        }
    }
    // The interactive master/detail view has no page-forward control, so default `limit` to the
    // (bounded) `take` budget — show every enumerated flow on one page rather than the engine's
    // smaller agent-oriented default. Explicit `limit=` still wins.
    if !args.contains_key("limit") {
        let take = args.get("take").and_then(serde_json::Value::as_i64).unwrap_or(100);
        args.insert("limit".into(), serde_json::Value::from(take));
    }
    Some(serde_json::Value::Object(args))
}

/// Heuristic: does `input` look like a DSL expression or a structured command that should go
/// directly to the engine rather than the AI agent?
///
/// Returns `true` (i.e. "do NOT route to the agent") when the input is recognised as one of:
/// - An `atom.`-prefixed DSL expression
/// - A registered command label or kind
/// - A flow-preset word (`dataflows`, `reachables`, `cryptos`)
/// - A flow expression containing `reachablebyflows` or `.df(`
/// - A `=prefix` that forces raw-DSL mode
/// - The `bom` command
pub fn looks_like_dsl_or_command(t: &str) -> bool {
    // `=prefix` forces raw-DSL mode.
    if t.starts_with('=') {
        return true;
    }
    let lower = t.to_ascii_lowercase();
    // BOM command.
    if lower == "bom" || lower.starts_with("bom ") || lower == ":bom" || lower.starts_with(":bom ") {
        return true;
    }
    // Memory command (requires : prefix to avoid shadowing natural language).
    if lower == ":memory" || lower.starts_with(":memory ") {
        return true;
    }
    if matches!(t, ":analyze" | ":settings" | ":triage" | ":depscan" | ":session")
        || [":depscan ", ":session ", ":conversations"].iter().any(|c| t.starts_with(c))
        || crate::hub::parse_command(t).is_some()
    {
        return true;
    }
    // DSL prefix.
    if t.starts_with("atom.") {
        return true;
    }
    // Flow presets (optionally followed by `take=`/`limit=`/`offset=`/`sourceTags=`/`sinkTags=`).
    if parse_flow_command(t).is_some() {
        return true;
    }
    // Flow DSL markers.
    if lower.contains("reachablebyflows") || t.contains(".df(") {
        return true;
    }
    // Registered commands (by label, kind, or repl string).
    if commands::parse(t).is_some() {
        return true;
    }
    false
}

/// Map atom_* tool names to backend-specific equivalents (rusi/golem/kosi/dosai/blint).
/// The `backend` parameter determines which prefix to use.
pub fn map_atom_to_backend_tool(tool: &str, backend: &str) -> String {
    // Without a known backend the names are those of rusi, for backward compatibility.
    let prefix = if BACKEND_NAMES.contains(&backend) { backend } else { "rusi" };
    match tool {
        "atom_summary" => format!("{prefix}_summary"),
        "atom_query" => format!("{prefix}_query"),
        "atom_dsl_eval" => format!("{prefix}_query"),
        "atom_flows" | "atom_flows_through" => format!("{prefix}_flows"),
        "atom_detail" => format!("{prefix}_detail"),
        "atom_algorithms" => format!("{prefix}_callgraph"),
        _ => tool.to_string(),
    }
}

/// Legacy wrapper for backward compatibility.
#[cfg(test)]
pub fn map_atom_to_rusi_tool(tool: &str) -> String {
    map_atom_to_backend_tool(tool, "rusi")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[allow(unused_imports)]
    use crate::app::testing::*;

    #[test]
    fn parse_tool_args_key_value_coerces_types() {
        let v = parse_tool_args("name=execQuery limit=5 deep=true").unwrap();
        assert_eq!(v["name"], serde_json::json!("execQuery"));
        assert_eq!(v["limit"], serde_json::json!(5));
        assert_eq!(v["deep"], serde_json::json!(true));
    }

    #[test]
    fn parse_tool_args_accepts_json_object() {
        let v = parse_tool_args(r#"{"name":"x","limit":3}"#).unwrap();
        assert_eq!(v["limit"], serde_json::json!(3));
    }

    #[test]
    fn parse_tool_args_empty_is_empty_object() {
        assert_eq!(parse_tool_args("   ").unwrap(), serde_json::json!({}));
    }

    #[test]
    fn parse_tool_args_rejects_bare_token() {
        assert!(parse_tool_args("name=ok junk").is_err());
    }

    #[test]
    fn a_session_removal_is_previewed_and_then_confirmed() {
        let dir = tempfile::tempdir().unwrap();
        let reports = dir.path().join(".chen/chennai-reports");
        std::fs::create_dir_all(&reports).unwrap();
        let (atom, report) = (reports.join("app.atom"), reports.join("report.md"));
        std::fs::write(&atom, "atom").unwrap();
        std::fs::write(&report, "report").unwrap();
        let mut app = test_app();
        app.source_root = Some(dir.path().display().to_string());

        app.execute(":session");
        assert_eq!(app.output.as_ref().unwrap().columns[0], "class");
        app.execute(":session confirm");
        assert!(app.status.contains("nothing to confirm") && atom.exists(), "{}", app.status);

        // Any other command drops the preview.
        app.execute(":session clear");
        assert!(app.status.contains(":session confirm"), "{}", app.status);
        app.execute(":session");
        app.execute(":session confirm");
        assert!(atom.exists(), "{}", app.status);

        app.execute(":session clear");
        app.execute(":session confirm");
        assert!(!atom.exists() && report.exists(), "{}", app.status);
    }

    #[test]
    fn run_summary_row_echoes_command_into_repl() {
        // No engine, so the query "runs" but reports engine unavailable; the REPL still echoes
        // the command and records the attempt.
        let mut app = app_with_labels(&["External methods"]);
        app.run_summary_row(0, true);
        assert_eq!(app.repl.text(), "atom.method.external");
        assert_eq!(app.repl.entries.len(), 1);
        assert_eq!(app.repl.entries[0].input, "atom.method.external");
        assert!(!app.repl.entries[0].ok); // engine unavailable
    }

    #[test]
    fn submit_repl_executes_and_clears_input() {
        let mut app = app_with_labels(&["Files"]);
        app.focus = Panel::Repl;
        app.repl.set_text("atom.file");
        app.submit_repl();
        assert_eq!(app.repl.text(), "");
        assert_eq!(app.repl.entries.len(), 1);
        assert_eq!(app.repl.entries[0].input, "atom.file");
    }

    #[test]
    fn unrecognised_command_is_forwarded_to_eval() {
        // With no engine, a free-form expression is forwarded to `eval` and fails gracefully,
        // recording the attempt rather than rejecting it outright.
        let mut app = app_with_labels(&["Files"]);
        app.execute("atom.method.foo");
        assert_eq!(app.repl.entries.len(), 1);
        assert_eq!(app.repl.entries[0].input, "atom.method.foo");
        assert!(!app.repl.entries[0].ok);
        assert!(app.status.contains("engine not available"));
    }

    #[test]
    fn looks_like_dsl_recognises_bom_command() {
        assert!(looks_like_dsl_or_command("bom"));
        assert!(looks_like_dsl_or_command(":bom"));
        assert!(looks_like_dsl_or_command("bom express"));
        assert!(looks_like_dsl_or_command(":bom lodash"));
    }

    #[test]
    fn looks_like_dsl_recognises_atom_prefix() {
        assert!(looks_like_dsl_or_command("atom.method.external"));
        assert!(looks_like_dsl_or_command("atom.call.name(\"exec\").toJson"));
        assert!(looks_like_dsl_or_command("atom.tag.name(\"framework.*\")"));
    }

    #[test]
    fn looks_like_dsl_recognises_flow_presets() {
        assert!(looks_like_dsl_or_command("dataflows"));
        assert!(looks_like_dsl_or_command("reachables"));
        assert!(looks_like_dsl_or_command("cryptos"));
        // Presets with slicing args are still routed to the engine, not the agent.
        assert!(looks_like_dsl_or_command("reachables take=200 limit=20"));
        assert!(looks_like_dsl_or_command("dataflows sinkTags=sql,code-execution"));
    }

    #[test]
    fn parse_flow_command_bare_preset() {
        let args = parse_flow_command("reachables").unwrap();
        assert_eq!(args["preset"], "reachables");
        assert!(args.get("take").is_none());
    }

    #[test]
    fn parse_flow_command_parses_slicing_args() {
        let args = parse_flow_command("dataflows take=200 limit=20 offset=40").unwrap();
        assert_eq!(args["preset"], "dataflows");
        assert_eq!(args["take"], 200);
        assert_eq!(args["limit"], 20);
        assert_eq!(args["offset"], 40);
    }

    #[test]
    fn parse_flow_command_parses_tag_overrides() {
        let args = parse_flow_command("reachables sourceTags=framework-input sinkTags=sql|exec").unwrap();
        assert_eq!(args["sourceTags"], "framework-input");
        assert_eq!(args["sinkTags"], "sql|exec");
    }

    #[test]
    fn parse_flow_command_is_case_insensitive_on_preset() {
        assert_eq!(parse_flow_command("DataFlows").unwrap()["preset"], "dataflows");
    }

    #[test]
    fn parse_flow_command_rejects_non_presets_and_freetext() {
        // Not a preset word.
        assert!(parse_flow_command("explain the auth flow").is_none());
        // A preset word followed by free text (not key=value) is NOT a flow command, so it can
        // still be routed to the agent as a natural-language query.
        assert!(parse_flow_command("dataflows please").is_none());
        // Unknown key=value is rejected too.
        assert!(parse_flow_command("dataflows depth=3").is_none());
        // A bad integer value is ignored, leaving just the preset.
        let args = parse_flow_command("dataflows take=abc").unwrap();
        assert_eq!(args["preset"], "dataflows");
        assert!(args.get("take").is_none());
    }

    #[test]
    fn looks_like_dsl_recognises_registered_commands() {
        assert!(looks_like_dsl_or_command("Files"));
        assert!(looks_like_dsl_or_command("methods"));
        assert!(looks_like_dsl_or_command("atom.file"));
    }

    #[test]
    fn looks_like_dsl_rejects_conversational_input() {
        assert!(!looks_like_dsl_or_command("what does this app do?"));
        assert!(!looks_like_dsl_or_command("list all files"));
        assert!(!looks_like_dsl_or_command("find vulnerabilities"));
    }

    #[test]
    fn looks_like_dsl_equals_prefix_forces_raw() {
        assert!(looks_like_dsl_or_command("=custom.expression"));
        assert!(looks_like_dsl_or_command("=anything at all"));
    }
}
