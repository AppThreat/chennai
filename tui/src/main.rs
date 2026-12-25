//! The command line of chennai. What it shares with other interfaces is in the library.

mod cli;

use chennai::config::Config;
use chennai::startup::{self, Options, Project, StartError};
use chennai::ui::theme::Theme;
use chennai::wake::Waker;
use clap::Parser;
use cli::args::Args;
use cli::{commands, exit_unreadable, headless, terminal, use_rules};

/// Set up what every command needs: programs that are ended with chennai, however it ends.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let _process = startup::prepare_process(args.sandbox, terminal::restore)
        .unwrap_or_else(|e| exit_unreadable(&e));

    if let Some(cli::args::CliCommand::Gui { .. }) = &args.command {
        std::process::exit(cli::gui::open(&args)?);
    }

    // Check for subcommands before anything else.
    if let Some(cmd) = &args.command {
        return commands::run_subcommand(cmd);
    }
    use_rules(&[]);

    eprintln!(
        r#"
                         _  _  _  _  __
 _ |_  _ __ __  _  o    |_ / \/ \/ \  /|_|
(_ | |(/_| || |(_| |    |_)\_/\_/\_/ /   |
        "#);

    let mut config = Config::load_with_base_url(args.provider.as_deref(), args.model.as_deref(), args.api_key.as_deref(), args.base_url.as_deref(), args.no_thinking, args.effort.as_deref(), args.orchestrate, args.max_subagents, args.turn_budget, args.token_budget);
    config.debug = args.debug;
    config.role_models = args.role_model.iter().cloned().collect();
    config.role_efforts = args.role_effort.iter().cloned().collect();
    let theme = Theme::choose(args.theme.as_deref(), |name| std::env::var(name).ok())
        .unwrap_or_else(|why| exit_unreadable(&why));
    let json = args.json.then_some(args.schema);

    let project = Project::open(Options {
        path: args.path,
        source: args.source,
        engine: args.engine,
        reports_dir: args.reports_dir,
        system_prompt: args.system_prompt,
        config,
        min_severity: args.min_severity,
        export: args.export,
        waker: Waker::default(),
    })
    .map_err(failed)?;

    if let Some(question) = args.ask {
        return headless::ask(project, question, json);
    }
    let driver = project.start(&terminal::Prompts).map_err(failed)?;
    terminal::run(driver, &theme)
}

/// Report why there is no session, as every command does.
fn failed(error: StartError) -> Box<dyn std::error::Error> {
    match error {
        StartError::Unreadable(why) => exit_unreadable(&why),
        StartError::Failed(why) => why,
    }
}
