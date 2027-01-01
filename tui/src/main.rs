//! The command line of chennai. What it shares with other interfaces is in the library.

mod cli;

use chennai::config::{Config, Limits};
use chennai::hub::{Hub, Template};
use chennai::startup::{self, Options, Project, StartError};
use chennai::terminals::{self, Choice, Kind, Launch, Place};
use chennai::themes::Places;
use chennai::ui::theme::Asked;
use chennai::ui::theme_picker::Appearance;
use chennai::wake::Waker;
use clap::Parser;
use std::ffi::OsString;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use cli::args::Args;
use cli::{commands, exit_unreadable, headless, terminal, use_rules};

/// Set up what every command needs: programs that are ended with chennai, however it ends.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A program that another terminal was opened with, which nothing else comes before.
    terminals::run_if_asked();
    terminals::take_opened_in();
    let mut args = Args::parse();
    let _process = startup::prepare_process(args.sandbox, terminal::restore)
        .unwrap_or_else(|e| exit_unreadable(&e));
    chennai::shared::places::configure(args.work_dir.as_deref()).unwrap_or_else(|e| exit_unreadable(&e));

    if let Some(cli::args::CliCommand::Gui { .. }) = &args.command {
        std::process::exit(cli::gui::open(&args)?);
    }

    if let Some(atom) = &args.atom_copy {
        chennai::analysis::current::use_atom_copy(atom.clone());
    }
    if let Some(file) = &args.events {
        report_to(file, &args)?;
    }
    // These two need the options that stand before them.
    match &args.command {
        Some(cli::args::CliCommand::Sessions { action, json }) => {
            return ended(cli::running::sessions(action.as_ref(), *json).or_else(|why| exit_unreadable(&why.to_string())));
        }
        Some(cli::args::CliCommand::Workspace { path }) => {
            let opened = cli::running::workspace(&args, path.as_deref());
            return ended(opened.or_else(|why| exit_unreadable(&why.to_string())));
        }
        Some(cli::args::CliCommand::AgentPane { folder }) => {
            return ended(cli::agent_pane::run(folder, args.theme.as_deref()));
        }
        _ => {}
    }
    // Check for subcommands before anything else.
    if let Some(cmd) = &args.command {
        return ended(commands::run_subcommand(cmd, args.work_dir.as_deref(), args.terminal));
    }
    use_rules(&[]);


    let mut config = Config::load_with_base_url(args.provider.as_deref(), args.model.as_deref(), args.api_key.as_deref(), args.base_url.as_deref(), args.no_thinking, args.effort.as_deref(), args.orchestrate, args.max_subagents, args.turn_budget, args.token_budget);
    config.debug = args.debug;
    config.allow_fuzz = args.allow_fuzz;
    config.conversations &= !args.no_conversations;
    config.role_models = args.role_model.iter().cloned().collect();
    config.role_efforts = args.role_effort.iter().cloned().collect();
    if let Some(word) = &args.theme {
        Appearance::check(word, &Places::of_user()).unwrap_or_else(|why| exit_unreadable(&why));
    }
    let theme = Asked::new(args.theme.as_deref(), Config::theme(), |name| std::env::var(name).ok());
    let json = args.json.then_some(args.schema);
    if !args.more.is_empty() {
        let refused = several_projects_refused(&args.more, args.source.is_some(), args.reports_dir.is_some(), args.ask.is_some(), args.json);
        if let Some(why) = refused {
            exit_unreadable(&why);
        }
    }

    let terminal = match args.ask {
        Some(_) => Choice::Off,
        None => chosen_terminal(args.terminal),
    };
    let mut terminal_args: Vec<OsString> = std::env::args_os().skip(1).filter(|a| a != "--" || args.path.is_some()).collect();
    // Several projects on the command line begin with the list of projects over them.
    let listed = !args.more.is_empty() && !args.chosen;
    let headless = args.ask.is_some() || args.events.is_some();
    let tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    if args.more.is_empty()
        && terminals::looks_in_rex(terminal, headless, tty)
        && let Some(project) = args.path.clone().or_else(|| std::env::current_dir().ok())
        && terminals::focus_in_rex(&project).is_some()
    {
        eprintln!("chennai has this project open in Rex, with the options that it was started with. It is in front now.");
        return Ok(());
    }
    let destination = terminals::destination(terminal, headless, tty);
    if destination == Some(Kind::Tmux) && args.command_names_no_project() {
        // Asked here and not in the session, which is named after the project and found by it.
        let mut chosen = terminal::choose_start(&theme).into_iter();
        let first = chosen.next();
        let listed = first.is_some();
        args.path = first.or_else(|| std::env::current_dir().ok());
        args.more = chosen.collect();
        if listed {
            terminal_args.push("--chosen".into());
        }
        terminal_args.extend(args.path.iter().chain(&args.more).map(|path| path.clone().into()));
    }
    if let Some(kind) = destination
        && moved(kind, &args, terminal_args)
    {
        return Ok(());
    }
    // Asked before the banner, and not again for what was chosen before the terminal was chosen.
    if destination != Some(Kind::Tmux) && args.command_names_no_project() {
        let mut chosen = terminal::choose_start(&theme).into_iter();
        args.path = chosen.next();
        args.more = chosen.collect();
    }
    eprintln!(
        r#"
                         _  _  _  _  __
 _ |_  _ __ __  _  o    |_ / \/ \/ \  /|_|
(_ | |(/_| || |(_| |    |_)\_/\_/\_/ /   |
        "#);

    let template = Template {
        config,
        engine: args.engine,
        system_prompt: args.system_prompt,
        min_severity: args.min_severity,
        export: args.export,
    };
    let options = |waker| {
        let path = args.path.clone().unwrap_or_default();
        Options {
            path: args.path.clone(),
            source: args.source.clone(),
            reports_dir: args.reports_dir.clone(),
            ..template.options(&path, waker)
        }
    };

    if let Some(question) = args.ask {
        let project = Project::open(options(Waker::default())).map_err(failed)?;
        return ended(headless::ask(project, question, json));
    }
    let mut hub = Hub::new(template.clone(), Limits::load(), Waker::default());
    if let Ok(program) = std::env::current_exe() {
        hub.set_program(program);
    }
    let first = hub.reserve(args.path.as_deref().unwrap_or(Path::new(".")));
    // Listed from here on, also while the analysis is made.
    let mut presence = terminals::Presence::start();
    if let Some(presence) = &mut presence {
        let path = args.path.clone().or_else(|| std::env::current_dir().ok()).unwrap_or_default();
        presence.note(vec![terminals::OpenProject { path, findings: None, working: Some("opening".into()) }], 0);
    }
    let driver = first
        .scope()
        .run(|| Project::open(options(first.waker.clone()))?.start(&terminal::Prompts))
        .map_err(failed)?;
    // The folder that was opened, also when the path was left out.
    let first = match args.path {
        Some(_) => first,
        None => first.at(std::env::current_dir()?),
    };
    hub.adopt(first, driver);
    for path in &args.more {
        hub.open(path);
    }
    terminal::run(hub, theme, terminals::split(terminal), presence, listed)
}

/// The setting `terminal` that counts. A wrong value of the config file is said and passed over.
fn chosen_terminal(flag: Option<Choice>) -> Choice {
    let setting = terminals::setting(flag).unwrap_or_else(|why| exit_unreadable(&why));
    if let Some(problem) = setting.problem {
        eprintln!("chennai: {problem}");
    }
    setting.choice
}

/// Start this command again in the terminal `kind`. `false` when it has to run here, after saying why.
fn moved(kind: Kind, args: &Args, own_args: Vec<OsString>) -> bool {
    let here = || std::env::current_dir().ok();
    let project = args.path.clone().or_else(here).filter(|_| args.more.is_empty());
    if kind == Kind::Tmux
        && let Some(pane) = project.as_deref().and_then(terminals::running)
    {
        // A second chennai could not open the analysis, which the first one has locked.
        eprintln!("chennai has this project open in tmux, with the options that it was started with.");
        eprintln!("chennai stays here. {}", chennai::views::one_line(&terminals::attach(&pane)));
        return false;
    }
    let opened = std::env::current_exe().map_err(|e| e.to_string()).and_then(|own| {
        let mut launch = Launch::new(own, own_args);
        launch.project = project;
        terminals::open(kind, &launch, Place::Here)
    });
    match opened {
        Ok(opened) => {
            eprintln!("chennai {}.", opened.said);
            if let Some(pane) = opened.attach {
                // The session is there, so it can still be shown by hand.
                eprintln!("{}", chennai::views::one_line(&terminals::attach(&pane)));
            }
        }
        Err(why) => {
            eprintln!("chennai stays here. {}", chennai::views::one_line(&why));
            return false;
        }
    }
    true
}

/// Say in the events how a run ended.
fn ended(outcome: Result<(), Box<dyn std::error::Error>>) -> Result<(), Box<dyn std::error::Error>> {
    chennai::events::finished(i32::from(outcome.is_err()), outcome.as_ref().err().map(ToString::to_string));
    outcome
}

/// Write the events of this run to `file`, and take what the program that reads them says on
/// standard input: `stop`, or the end of the input, which is its own end.
fn report_to(file: &Path, args: &Args) -> Result<(), Box<dyn std::error::Error>> {
    use cli::args::CliCommand;
    let workflow = match &args.command {
        Some(CliCommand::Scan { .. }) => "scan",
        Some(CliCommand::Audit { .. }) => "audit",
        Some(CliCommand::Patch { .. }) => "patch",
        Some(CliCommand::Fuzz { .. }) => "fuzz",
        Some(CliCommand::Review { .. }) => "review",
        Some(CliCommand::MakeBom { .. }) => "bom",
        None if args.ask.is_some() => "question",
        _ => "other",
    };
    chennai::events::start(file, workflow).map_err(|e| format!("{}: {e}", file.display()))?;
    std::thread::spawn(|| {
        let mut line = String::new();
        loop {
            line.clear();
            match std::io::stdin().read_line(&mut line) {
                Ok(0) | Err(_) => chennai::shared::run::exit(130),
                Ok(_) if line.trim() == "stop" => chennai::shared::run::stop_now(),
                Ok(_) => {}
            }
        }
    });
    Ok(())
}

/// Why `more` projects cannot be opened with what else was asked for. A headless run answers for
/// one project, and a source or reports folder that is named belongs to one.
fn several_projects_refused(more: &[PathBuf], source: bool, reports: bool, ask: bool, json: bool) -> Option<String> {
    let option = [(source, "--source"), (reports, "--reports-dir"), (ask, "--ask"), (json, "--json")]
        .into_iter()
        .find_map(|(given, name)| given.then_some(name));
    if let Some(option) = option {
        return Some(format!("{option} is about one project: open one project with it, or several without it"));
    }
    let missing = more.iter().find(|path| !path.exists())?;
    Some(format!("there is no file or folder {}", missing.display()))
}

/// Report why there is no session, as every command does.
fn failed(error: StartError) -> Box<dyn std::error::Error> {
    match error {
        StartError::Unreadable(why) => exit_unreadable(&why),
        StartError::Failed(why) => why,
    }
}
