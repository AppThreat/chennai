//! The subcommands, apart from those of an audit.

use chennai::views::escaped_json;
use super::args::*;
use super::setup_terminal;
use chennai::terminals::Choice;
use super::audit::{init_threat_model, run_audit_subcommand, write_patches};
use super::{begin, exit_unreadable, scan_many, shell_files, use_rules};
use chennai::agent::report::{Report, View};
use chennai::agent::{self, AgentCtx};
use chennai::bom::{self, BomStore};
use chennai::config::Config;
use chennai::engine::Engine;
use chennai::model::{OpenInfo, Summary};
use chennai::outside;
use chennai::shared::places;
use chennai::shared::programs::RealPath;
use chennai::startup::{
    default_reports_dir, fetch_atom_tags, find_atom_file, memory_index, non_atom_prompt, project_root,
};
use chennai::reviews::Target;
use chennai::setup::{self, Agent};
use chennai::{analysis, mcp, scan, session, shared};
use clap::ValueEnum;
use serde_json::json;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

/// Dispatch a subcommand and exit.
/// Run `cmd`. `work_dir` is what `--work-dir` named, which `setup agents` writes down, and `flag`
/// what `--terminal` named.
pub fn run_subcommand(cmd: &CliCommand, work_dir: Option<&Path>, flag: Option<Choice>) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        // `main` opens the window, because it takes the options that come before the command.
        CliCommand::Gui { .. }
        | CliCommand::Sessions { .. }
        | CliCommand::Workspace { .. }
        | CliCommand::AgentPane { .. } => {
            unreachable!("handled before the other commands")
        }
        CliCommand::Setup { what: Some(SetupCommand::Agents { agents, allow_analysis, allow_exploits, allow_fuzz, allow_dir, remove, list, dry_run }) } => {
            let mut arguments = Vec::new();
            for dir in allow_dir {
                let dir = dir.real_path().map_err(|e| format!("--allow-dir {}: {e}", dir.display()))?;
                arguments.extend(["--allow-dir".to_string(), dir.to_string_lossy().into_owned()]);
            }
            if *allow_analysis {
                arguments.push("--allow-analysis".into());
            }
            if *allow_exploits {
                arguments.push("--allow-exploits".into());
            }
            if *allow_fuzz {
                arguments.push("--allow-fuzz".into());
            }
            // Written only when it is named here. The server reads the config file itself.
            if let Some(dir) = places::work_dir().filter(|_| work_dir.is_some()) {
                arguments.extend(["--work-dir".to_string(), dir.to_string_lossy().into_owned()]);
            }
            let places = setup::Places::of_user(&arguments)?;
            if *list {
                let there = Agent::found(&places);
                for agent in Agent::value_variants().iter().filter(|a| agents.is_empty() || agents.contains(a)) {
                    let state = if there.contains(agent) { agent.state(&places) } else { "not found".into() };
                    println!("{:<12} {state}", agent.title());
                }
                return Ok(());
            }
            let found = if agents.is_empty() { Agent::found(&places) } else { agents.clone() };
            if found.is_empty() {
                return Err("no coding agent was found for this user. Name one, such as `chennai setup agents kiro`, or see `chennai setup agents --help`.".into());
            }
            connect(&found, &places, *remove, *dry_run)?;
            if !remove && !allow_analysis {
                println!("The agents ask you before they run a scan in a shell. With --allow-analysis they start scans themselves.");
            }
            Ok(())
        }
        CliCommand::Setup { what: Some(SetupCommand::Terminal { choice, list, dry_run }) } => {
            setup_terminal::run(*choice, flag, *list, *dry_run)
        }
        CliCommand::Setup { what: None } => {
            let npm = bom::find_npm()
                .ok_or_else::<Box<dyn std::error::Error>, _>(|| "npm not found on PATH. Install Node.js first.".into())?;
            eprintln!("Using npm: {}", npm.display());
            eprintln!("Installing cdxgen, atom, atom-parsetools, and safer-exec-rt...");
            let result = bom::auto_install_npm();
            match result {
                Ok(_) => {
                    eprintln!("\nSetup complete. You can now run chennai on a project directory.");
                    eprintln!("  chennai /path/to/project");
                    offer_agents()?;
                    setup_terminal::offer(flag)
                }
                Err(e) => Err(format!("npm install failed:\n{e}").into()),
            }
        }
        CliCommand::DumpSystemPrompt { path, source, engine, output } => {
            let prompt = if let Some(p) = path {
                begin(source.as_deref().map_or(p, Path::new));
                chennai::startup::say_about_memory(source.as_deref().or(p.to_str()));
                build_dump_prompt(p, source.as_deref(), engine.as_deref())?
            } else {
                build_template_prompt()
            };

            match output {
                Some(out) => {
                    std::fs::write(out, &prompt)
                        .map_err(|e| format!("failed to write system prompt: {e}"))?;
                    eprintln!("System prompt written to: {}", out.display());
                }
                None => {
                    println!("{prompt}");
                }
            }
            Ok(())
        }
        CliCommand::Audit {
            rules,
            baseline,
            path,
            source,
            engine,
            objective,
            since,
            pipeline,
            reports_dir,
            turn_budget,
            token_budget,
            provider,
            model,
            api_key,
            base_url,
            effort,
            role_model,
            role_effort,
            no_thinking,
            json,
            schema,
            debug,
            skip_missing_roles,
            resume,
            include_low_value,
            evidence,
            export,
            min_severity,
            no_refute,
            refute_jobs,
            reproduce,
            reproduce_image,
            reproduce_timeout,
        } => {
            use_rules(rules);
            begin(source.as_deref().map(Path::new).or(path.as_deref()).unwrap_or(Path::new(".")));
            run_audit_subcommand(
            baseline.as_deref(),
            path.as_deref(),
            source.as_deref(),
            engine.as_deref(),
            objective.as_deref(),
            since.as_deref(),
            pipeline.as_ref(),
            reports_dir.as_deref(),
            *turn_budget,
            *token_budget,
            provider.as_deref(),
            model.as_deref(),
            api_key.as_deref(),
            base_url.as_deref(),
            effort.as_deref(),
            role_model,
            role_effort,
            *no_thinking,
            json.then_some(*schema),
            *debug,
            *skip_missing_roles,
            *resume,
            *include_low_value,
            *min_severity,
            evidence,
            export,
            &agent::audit::Verification {
                refute: !no_refute,
                refute_jobs: *refute_jobs as usize,
                reproduce: reproduce.then(|| agent::reproduce::Options {
                    image: reproduce_image.clone(),
                    timeout: std::time::Duration::from_secs(*reproduce_timeout),
                }),
            },
        )
        }
        CliCommand::MakeBom { path, reports_dir } => {
            begin(path);
            let language = bom::detect_language(path).unwrap_or_default();
            chennai::events::progress(|| "running cdxgen".into());
            let mut made = None;
            for lifecycle in bom::LIFECYCLES {
                match bom::generate_bom(path, reports_dir, lifecycle, Some(&language).filter(|l| !l.is_empty()).map(String::as_str)) {
                    Ok(path) => made = Some(path),
                    Err(e) => eprintln!("[bom] {lifecycle}: {e}"),
                }
                if made.is_some() {
                    break;
                }
            }
            let made = made.ok_or("cdxgen made no SBOM; the log says why")?;
            println!("{}", made.display());
            Ok(())
        }
        CliCommand::Projects { action, json } => super::projects::run(action.as_ref(), *json),
        CliCommand::Scan {
            path, more, source, engine, since, reports_dir, json, export, min_severity, fail_on, rules, list_rules,
            baseline, threat_model, allow_build, format, watch,
        } => {
            use_rules(rules);
            if *list_rules {
                println!("{}", scan::list_rules());
                return Ok(());
            }
            let options = scan::run::Options {
                path: path.clone().unwrap_or_else(|| PathBuf::from(".")),
                source: source.clone(),
                engine: engine.clone(),
                since: since.clone(),
                reports_dir: reports_dir.clone(),
                baseline: baseline.clone(),
                threat_model: threat_model.clone(),
                allow_build: *allow_build,
                only: None,
                reachables: false,
            };
            let view = View { min_severity: min_severity.map(Into::into), include_low_value: false };
            let json = *json || *format == Some(PrintFormat::Json);
            if !more.is_empty() {
                if *watch {
                    exit_unreadable("--watch looks after one project: name one folder, or scan several without it");
                }
                let asked = scan_many::Asked { view, exports: export, fail_on: fail_on.map(Into::into), json };
                return scan_many::run(options, more, &asked);
            }
            begin(&options.path);
            if *watch {
                super::watch::watch(&options, &view, export, json);
            }
            let bar = outside::command_progress(outside::Settings::load().progress);
            let outcome = scan::run::run(&options, &view, export).unwrap_or_else(|e| exit_unreadable(&e));
            drop(bar);
            if outcome.failed.is_none() {
                scan_many::remember(&options);
            }
            if json {
                println!("{}", escaped_json(&serde_json::to_string_pretty(&outcome.document)?));
            } else {
                let findings = Report::parse(outcome.document.clone()).map(|r| r.findings).unwrap_or_default();
                let root = options.source.as_deref().unwrap_or(&options.path);
                let places = outside::say::places_of(&findings);
                print!("{}", outside::say::printed(&outcome.markdown, places, root));
            }
            if let Some(reason) = &outcome.failed {
                exit_unreadable(&format!("nothing was assessed: {reason}\n`chennai doctor` says what is missing for this project."));
            }
            if let Some(minimum) = fail_on {
                let count = outcome.at_least(&(*minimum).into());
                if count > 0 {
                    eprintln!("[scan] {count} finding(s) that nobody has reviewed; --fail-on applies.");
                    shared::run::exit(1);
                }
            }
            // After `--fail-on`, so that findings that are there decide the status.
            if let Some(reason) = &outcome.lost {
                exit_unreadable(&format!(
                    "a part of the project was not analyzed: {reason}\nThe report has what the rest gave. `chennai doctor` says what is missing."
                ));
            }
            Ok(())
        }
        CliCommand::Surface { path, source, engine, reports_dir, json, rules } => {
            use_rules(rules);
            let options = scan::run::Options {
                path: path.clone().unwrap_or_else(|| PathBuf::from(".")),
                source: source.clone(),
                engine: engine.clone(),
                reports_dir: reports_dir.clone(),
                ..Default::default()
            };
            begin(&options.path);
            let surface = scan::run::surface(&options).unwrap_or_else(|e| exit_unreadable(&e));
            if *json {
                println!("{}", escaped_json(&serde_json::to_string_pretty(&surface)?));
            } else {
                println!("{}", surface.render());
            }
            Ok(())
        }
        CliCommand::Explain { id, path, report } => {
            let text = run_explain(id, path, report.as_deref()).unwrap_or_else(|e| exit_unreadable(&e));
            println!("{text}");
            Ok(())
        }
        CliCommand::Triage { action, path, report } => {
            let text = run_triage(action.as_ref(), path, report.as_deref()).unwrap_or_else(|e| exit_unreadable(&e));
            println!("{text}");
            Ok(())
        }
        CliCommand::Memory(MemoryOptions { action, path, json }) => {
            super::memory::run(action.as_ref(), path, *json).unwrap_or_else(|e| exit_unreadable(&e));
            Ok(())
        }
        CliCommand::TestRules { samples, rules, engine } => {
            let set = scan::own::RuleSet::with(rules).unwrap_or_else(|e| exit_unreadable(&e));
            scan::own::activate(set);
            begin(samples);
            let (text, same) =
                scan::own::test(samples, engine.clone()).unwrap_or_else(|e| exit_unreadable(&e));
            println!("{text}");
            if !same {
                shared::run::exit(1);
            }
            Ok(())
        }
        CliCommand::Fuzz { what } => super::fuzz::run(what),
        CliCommand::Patch {
            finding,
            path,
            report,
            max_patches,
            test_command,
            test_timeout,
            allow_fuzz,
            reports_dir,
            engine,
            token_budget,
            provider,
            model,
            api_key,
            base_url,
            effort,
            role_model,
            role_effort,
            no_thinking,
            json,
        } => {
            let mut config = Config::load_with_base_url(
                provider.as_deref(), model.as_deref(), api_key.as_deref(), base_url.as_deref(),
                *no_thinking, effort.as_deref(), false, None, None, Some(*token_budget),
            );
            config.role_models = role_model.iter().cloned().collect();
            config.role_efforts = role_effort.iter().cloned().collect();
            let path = path.clone().map_or_else(std::env::current_dir, Ok)?;
            begin(&path);
            let options = agent::patch::Options {
                max: *max_patches as usize,
                test: test_command.clone(),
                test_timeout: std::time::Duration::from_secs(*test_timeout),
                fuzz: allow_fuzz.then(Default::default),
            };
            write_patches(
                finding, &path, report.as_deref(), reports_dir.as_deref(), engine.as_deref(), &config,
                *token_budget, &options, *json,
            )
        }
        CliCommand::Review {
            target, path, base, saved, post, only, max_comments, no_rules, no_model, format, json, reports_dir,
            token_budget, provider, model, api_key, base_url, effort, role_model, role_effort, no_thinking,
        } => {
            let reports_dir = reports_dir.clone();
            let format = if *json { ReviewFormat::Json } else { *format };
            let config = || {
                let mut config = Config::load_with_base_url(
                    provider.as_deref(), model.as_deref(), api_key.as_deref(), base_url.as_deref(),
                    *no_thinking, effort.as_deref(), false, None, None, Some(*token_budget),
                );
                config.role_models = role_model.iter().cloned().collect();
                config.role_efforts = role_effort.iter().cloned().collect();
                config
            };
            super::review::run(super::review::Asked {
                path,
                target: match base {
                    Some(base) => Target::Changes { base: Some(base.clone()) },
                    None => Target::parse(target.as_deref().unwrap_or_default()).unwrap_or_else(|e| exit_unreadable(&e)),
                },
                saved: *saved,
                post: *post,
                only,
                most: *max_comments as usize,
                rules: !no_rules,
                config: (!no_model && !saved).then(config),
                token_budget: *token_budget,
                format,
                reports_dir,
            })
        }
        CliCommand::Mcp { allow_dir, allow_analysis, allow_eval, allow_exploits, exploit_image, allow_fuzz, engine } => {
            let dirs = if allow_dir.is_empty() { vec![PathBuf::from(".")] } else { allow_dir.clone() };
            let allowed: Result<Vec<PathBuf>, String> = dirs
                .iter()
                .map(|d| d.real_path().map_err(|e| format!("--allow-dir {}: {e}", d.display())))
                .collect();
            let options = mcp::Options {
                allowed: allowed?,
                analysis: *allow_analysis,
                eval: *allow_eval,
                exploits: *allow_exploits,
                exploit_image: exploit_image.clone(),
                fuzz: *allow_fuzz,
                engine: engine.clone(),
            };
            // Each project that is opened names itself.
            shared::run::sweep();
            mcp::Server::new(options).serve(io::stdin().lock(), io::stdout().lock())?;
            Ok(())
        }
        CliCommand::Lsp { .. } => {
            use_rules(&[]);
            shared::run::sweep();
            let options = chennai::lsp::Options {
                program: std::env::current_exe()?,
                every: std::time::Duration::from_secs(2),
            };
            let status = chennai::lsp::serve(io::BufReader::new(io::stdin()), io::stdout().lock(), options)?;
            shared::run::exit(status);
        }
        CliCommand::Completions { shell } => Ok(shell_files::completions(*shell, &mut io::stdout().lock())?),
        CliCommand::Man { folder } => Ok(shell_files::manual(folder.as_deref(), &mut io::stdout().lock())?),
        CliCommand::Analyze { path, engine } => {
            let path = path.clone().unwrap_or_else(|| PathBuf::from("."));
            begin(&path);
            println!("{}", mcp::analyze(&path, engine.clone())?);
            Ok(())
        }
        CliCommand::Session { action } => {
            run_session(action).unwrap_or_else(|e| exit_unreadable(&e));
            Ok(())
        }
        CliCommand::Doctor { path, engine, json } => {
            let path = path.as_deref().unwrap_or(Path::new("."));
            let report = scan::doctor::examine(path, engine.as_deref()).unwrap_or_else(|e| exit_unreadable(&e));
            if *json {
                println!("{}", escaped_json(&serde_json::to_string_pretty(&report.json())?));
            } else {
                print!("{}", report.text());
            }
            if !report.is_ready() {
                shared::run::exit(1);
            }
            Ok(())
        }
        CliCommand::Report { report, format, source, output, min_severity, include_low_value } => {
            let view = View {
                min_severity: min_severity.map(Into::into),
                include_low_value: *include_low_value,
            };
            let (text, notes) = agent::report::rerender(report, source.as_deref(), *format, output.as_deref(), &view)
                .unwrap_or_else(|e| exit_unreadable(&e));
            print!("{text}");
            for note in notes {
                eprintln!("[report] {note}");
            }
            Ok(())
        }
        CliCommand::Diff { old, new, json, fail_on } => {
            let read = |path: &Path| Report::read(path).unwrap_or_else(|e| exit_unreadable(&e)).0;
            let (old, new) = (read(old), read(new));
            let diff = agent::diff::diff(&old, &new);
            if *json {
                println!("{}", escaped_json(&serde_json::to_string_pretty(&diff)?));
            } else {
                let entries = [&diff.new, &diff.no_longer_reported, &diff.not_seen, &diff.changed, &diff.unchanged];
                let places = entries.into_iter().flatten().map(|e| (e.file.as_str(), e.line));
                let root = new.path.as_deref().map(Path::new).filter(|p| p.is_absolute());
                let text = diff.render_text();
                print!("{}", root.map_or_else(|| text.clone(), |root| outside::say::printed(&text, places, root)));
            }
            if *fail_on == Some(FailOn::New) {
                if !diff.new_complete {
                    eprintln!("[diff] The new run is incomplete, so it may have missed findings.");
                }
                if diff.newly_asserted > 0 {
                    eprintln!("[diff] {} newly asserted finding(s).", diff.newly_asserted);
                    shared::run::exit(1);
                }
            }
            Ok(())
        }
        CliCommand::ThreatModel { action: ThreatModelCommand::Init { path, source, engine } } => {
            begin(source.as_deref().map(Path::new).or(path.as_deref()).unwrap_or(Path::new(".")));
            init_threat_model(path.as_deref(), source.as_deref(), engine.as_deref())
        }
    }
}

/// `chennai session`. Leaves with status 1 when something that was to be removed is still there.
fn run_session(action: &SessionCommand) -> Result<(), String> {
    use session::plan::{self, Action};
    let archives = session::archive::directory();
    let project = |path: &Option<PathBuf>| {
        let path = path.clone().unwrap_or_else(|| PathBuf::from("."));
        // git and safer-exec-rt are not taken from the project.
        shared::run::about(&path);
        path
    };
    let pretty = |value: serde_json::Value| serde_json::to_string_pretty(&value).map_err(|e| e.to_string());
    let (options, action, all) = match action {
        SessionCommand::List { path, json } | SessionCommand::Show { path, json } => {
            let listing = plan::list(&project(path), archives.as_deref())?;
            let files = matches!(action, SessionCommand::Show { .. });
            match (json, files) {
                (true, _) => println!("{}", escaped_json(&pretty(listing.json(files))?)),
                (false, true) => print!("{}", listing.show()),
                (false, false) => print!("{}", listing.words()),
            }
            return Ok(());
        }
        SessionCommand::Clear { options, all_projects } => (options, Action::Clear, *all_projects),
        SessionCommand::Archive { options } => (options, Action::Archive, false),
        SessionCommand::Delete { options, with_decisions } => {
            (options, Action::Delete { decisions: *with_decisions }, false)
        }
    };
    let plan = match all {
        true => plan::plan_all(plan::cache_root().as_deref(), shared::run::others_run()),
        false => plan::plan(&project(&options.path), action)?,
    };
    if options.dry_run {
        match options.json {
            true => println!("{}", escaped_json(&pretty(plan.json())?)),
            false => println!("{}Nothing was changed.", plan.words()),
        }
        return Ok(());
    }
    if matches!(action, Action::Delete { .. }) && !options.yes {
        if options.json || !io::stdin().is_terminal() {
            return Err("delete needs --yes when it cannot ask".into());
        }
        print!("{}Delete these files? [y/N] ", plan.words());
        io::stdout().flush().map_err(|e| e.to_string())?;
        let mut answer = String::new();
        io::stdin().read_line(&mut answer).map_err(|e| e.to_string())?;
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            println!("Nothing was removed.");
            return Ok(());
        }
    } else if !options.json {
        print!("{}", plan.words());
    }
    let done = match all {
        true => plan::apply_all(&plan),
        false => plan::apply(&plan, archives.as_deref())?,
    };
    match options.json {
        true => println!("{}", escaped_json(&pretty(serde_json::json!({"plan": plan.json(), "done": done.json()}))?)),
        false => print!("{}", done.words()),
    }
    if !done.failed.is_empty() {
        shared::run::exit(1);
    }
    Ok(())
}

/// Leave with status 2 when a report cannot be read, apart from the 1 of `--fail-on`.
/// The project, and the last report about it with the decisions that count today.
fn open_report(
    path: &Path,
    report: Option<&Path>,
) -> Result<(PathBuf, Report, agent::triage::Decisions), String> {
    let root = path.real_path().map_err(|e| format!("{}: {e}", path.display()))?;
    let in_project = default_reports_dir(&root).join("report.json");
    let given = report.is_some();
    let mut report = agent::triage::own_report(report.unwrap_or(&in_project))?;
    // A decision about another project would be saved here and never be used.
    let about = report.path.as_deref().map(Path::new).filter(|p| given && p.is_absolute() && p.is_dir());
    if let Some(about) = about.filter(|p| p.real_path().is_ok_and(|p| p != root)) {
        return Err(format!("the report is about {0}; add --path {0}", about.display()));
    }
    let decisions = agent::triage::Decisions::load(&root)?;
    decisions.show_in(&mut report.findings);
    Ok((root, report, decisions))
}

fn run_explain(id: &str, path: &Path, report: Option<&Path>) -> Result<String, String> {
    let (root, report, _) = open_report(path, report)?;
    Ok(agent::explain::explain(agent::triage::find(&report, id)?, root.to_str()))
}

/// What a baseline says about the findings that it leaves out.
fn disputed_words(report: &Report) -> String {
    match agent::triage::left_out(report) {
        0 => String::new(),
        n => format!(
            " {n} finding(s) are left out, because their refutation is not verified. Decide about them with \
             `chennai triage accept` or `chennai triage dismiss`."
        ),
    }
}

/// `chennai triage`. Returns the text for stdout.
fn run_triage(action: Option<&TriageCommand>, path: &Path, report: Option<&Path>) -> Result<String, String> {
    use agent::triage::{self, Decisions, POSTPONE_DAYS, Triage, TriageState};
    let (root, report, mut decisions) = open_report(path, report)?;
    let Some(action) = action else {
        let places = outside::say::places_of(&report.findings);
        return Ok(outside::say::printed(&agent::markdown::plain_list(&report.findings), places, &root));
    };
    let (id, triage) = match action {
        TriageCommand::Accept { id, reason } => {
            (id, Some(Triage { state: TriageState::Accepted, reason: reason.clone(), until: None }))
        }
        TriageCommand::Dismiss { id, reason } => {
            (id, Some(Triage { state: TriageState::Dismissed, reason: Some(reason.clone()), until: None }))
        }
        TriageCommand::Postpone { id, until, reason } => {
            let today = chrono::Local::now().date_naive();
            let until = until.or(today.checked_add_days(chrono::Days::new(POSTPONE_DAYS)));
            if until.is_none_or(|until| until <= today) {
                return Err("the date of --until has to be after today".into());
            }
            (id, Some(Triage { state: TriageState::Postponed, reason: reason.clone(), until }))
        }
        TriageCommand::Clear { id } => (id, None),
        TriageCommand::Baseline { output: Some(file) } => {
            let mut baseline = Decisions::default();
            let count = baseline.add_baseline(&report)?;
            baseline.write_baseline(file)?;
            return Ok(format!("{count} finding(s) are in {}.{}", file.display(), disputed_words(&report)));
        }
        TriageCommand::Baseline { output: None } => {
            let count = decisions.add_baseline(&report)?;
            decisions.save(&root)?;
            return Ok(format!("{count} finding(s) are known now. The next run leaves them out.{}", disputed_words(&report)));
        }
    };
    let finding = triage::find(&report, id)?;
    let done = match triage {
        Some(triage) => {
            let words = triage.words();
            decisions.decide(finding, triage)?;
            words
        }
        None if decisions.clear(finding) => "open again".into(),
        None => return Err(format!("there is no decision about {}", finding.id)),
    };
    decisions.save(&root)?;
    let (title, place) = (&finding.title, agent::markdown::plain_place(finding));
    let said = agent::markdown::visible(&format!("{} {title} ({place}): {done}. The next run uses it.", finding.id));
    let at = [(finding.sink.file.as_str(), finding.sink.line)];
    Ok(outside::say::printed(&said, at.into_iter(), &root))
}

/// Build the full system prompt for a given project path (dump mode — no BOM enrichment).
fn build_dump_prompt(
    path: &Path,
    source_root: Option<&str>,
    engine_cmd: Option<&str>,
) -> Result<String, Box<dyn std::error::Error>> {
    let source_dir = source_root.map(PathBuf::from).unwrap_or_else(|| path.to_path_buf());
    let _recording = session::Recording::start(&source_dir, &default_reports_dir(&source_dir));
    if let Some(language) = analysis::language_without_atom(path, &source_dir) {
        let backend = analysis::load_or_run(&language, &source_dir, &default_reports_dir(&source_dir))?;
        let source_root = project_root(&source_dir).to_string_lossy();
        return Ok(non_atom_prompt(&language, Some(&backend), &BomStore::new(), &source_root, None));
    }

    let atom = find_atom_file(path)?;
    let atom_str = atom.to_string_lossy().to_string();
    let command = Engine::resolve_command(engine_cmd).ok_or(
        "engine binary not found; build it with `sbt stage` in engine/, or set CHENNAI_ENGINE",
    )?;
    let mut eng = Engine::spawn(&command, Some(&atom), &[&source_dir])?;
    let open_args = match source_root {
        Some(src) => json!({ "path": atom_str, "sourceRoot": src }),
        None      => json!({ "path": atom_str }),
    };
    let _open: OpenInfo = eng.request("open", open_args)?;
    let summary: Summary = eng.request("summary", json!({}))?;
    let atom_tags = fetch_atom_tags(&mut eng);
    let memory_index = memory_index(source_root);
    let prompt = AgentCtx::build_system_prompt(
        &summary.language, &summary.version, &summary.rows,
        None, None, None, memory_index.as_deref(), atom_tags.as_deref(),
    );
    Ok(prompt)
}

/// Build a template system prompt with placeholder data (no atom required).
fn build_template_prompt() -> String {
    use chennai::model::SummaryRow;
    let rows = vec![
        SummaryRow { label: "Files".into(), count: 0 },
        SummaryRow { label: "Methods".into(), count: 0 },
        SummaryRow { label: "Calls".into(), count: 0 },
        SummaryRow { label: "Tags".into(), count: 0 },
    ];
    AgentCtx::build_system_prompt("<language>", "<version>", &rows, None, None, None, None, None)
}

/// Connect or disconnect each agent. One that fails does not keep the others from it.
fn connect(agents: &[Agent], places: &setup::Places, remove: bool, dry_run: bool) -> Result<(), Box<dyn std::error::Error>> {
    let mut failed = 0;
    for agent in agents {
        let done = if remove { agent.disconnect(places, dry_run) } else { agent.connect(places, dry_run) };
        println!("{}", agent.title());
        match done {
            Ok(done) => {
                done.iter().for_each(|line| println!("  {line}"));
            }
            Err(e) => {
                failed += 1;
                println!("  Failed: {}", e.replace('\n', "\n  "));
            }
        }
    }
    if !remove && !dry_run && failed < agents.len() {
        println!("\nStart a new session of the agent in a project and ask: Review the security of my branch against main.");
    }
    if failed > 0 { Err(format!("{failed} of {} agents could not be changed", agents.len()).into()) } else { Ok(()) }
}

/// After the tools: ask whether to connect the coding agents that are found and not connected.
fn offer_agents() -> Result<(), Box<dyn std::error::Error>> {
    let mut places = setup::Places::of_user(&[])?;
    let mut agents = Agent::found(&places);
    agents.retain(|agent| agent.state(&places) == "not connected");
    if agents.is_empty() {
        return Ok(());
    }
    let names = agents.iter().map(|a| a.title()).collect::<Vec<_>>().join(", ");
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        eprintln!("\nTo use chennai from {names}, run: chennai setup agents");
        return Ok(());
    }
    if !agreed(&format!("\nFound {names}. Give them the skills and the MCP server of chennai?"), true)? {
        eprintln!("`chennai setup agents` does it later.");
        return Ok(());
    }
    if agreed("May they start scans without asking you? A scan writes the folder .chen into the project.", false)? {
        places = setup::Places::of_user(&["--allow-analysis".into()])?;
    } else {
        eprintln!("`chennai setup agents --allow-analysis` allows it later.");
    }
    connect(&agents, &places, false, false)
}

/// Ask a question in the terminal, where Enter means `default`.
pub(super) fn agreed(question: &str, default: bool) -> io::Result<bool> {
    eprint!("{question} {} ", if default { "[Y/n]" } else { "[y/N]" });
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    Ok(is_yes(&answer, default))
}

/// Whether a line that was read means yes. The end of the input, which has no line, is a no.
fn is_yes(line: &str, default: bool) -> bool {
    match line.trim().to_lowercase().as_str() {
        "" => default && !line.is_empty(),
        "y" | "yes" => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::is_yes;

    #[test]
    fn enter_gives_the_default_and_the_end_of_the_input_is_a_no() {
        assert!(is_yes("\n", true) && !is_yes("\n", false));
        assert!(!is_yes("", true) && !is_yes("", false));
        for default in [true, false] {
            assert!(is_yes("Y\r\n", default) && is_yes("yes\n", default));
            assert!(!is_yes("n\n", default) && !is_yes("what?\n", default));
        }
    }
}
