//! What `chennai-gui` takes. The options are those of `chennai` that make sense with a window.

use chennai::agent::report::{ExportFormat, MinSeverity};
use chennai::config::{Config, role_effort, role_model};
use chennai::shared::programs::RealPath;
use chennai::shared::sandbox::Mode;
use chennai::startup::Options;
use chennai::wake::Waker;
use clap::Parser;
use std::path::{Component, Path, PathBuf};

/// `path` as it is remembered and shown: absolute, so that `.` names its folder and means the
/// same project from anywhere.
pub fn absolute(path: &Path) -> PathBuf {
    // What a `..` leads to depends on links, so the file system is asked.
    let climbs = path.components().any(|c| c == Component::ParentDir);
    let real = climbs.then(|| path.real_path().ok()).flatten();
    real.or_else(|| std::path::absolute(path).ok()).unwrap_or_else(|| path.to_path_buf())
}

#[derive(Parser, Debug, Clone, Default)]
#[command(name = "chennai-gui", version, about = "Desktop interface of chennai")]
pub struct Args {
    /// Project folder, .atom file or binary to open. Without one the window starts with the recent
    /// projects.
    pub path: Option<PathBuf>,
    /// The engine program to use instead of the one that is found.
    #[arg(long)]
    pub engine: Option<String>,
    /// The folder with the source code of an atom or a binary.
    #[arg(long)]
    pub source: Option<String>,
    /// Where reports are written (default: .chen/chennai-reports in the project).
    #[arg(long)]
    pub reports_dir: Option<PathBuf>,
    /// Run the analyzers in a sandbox: off, auto or require.
    #[arg(long, value_enum)]
    pub sandbox: Option<Mode>,
    /// Keep what chennai makes for a project below DIR, and write nothing into the project.
    #[arg(long, value_name = "DIR")]
    pub work_dir: Option<PathBuf>,
    /// light, dark, system, ghostty (as Ghostty shows) or the name of a theme of Ghostty.
    #[arg(long)]
    pub theme: Option<String>,
    /// The terminal that is opened for an editor that draws in one and for the terminal interface:
    /// auto, ghostty, rex, tmux or off. Also CHENNAI_TERMINAL and `terminal` in the config file.
    #[arg(long, value_enum)]
    pub terminal: Option<chennai::terminals::Choice>,
    #[arg(long)]
    pub provider: Option<String>,
    #[arg(long)]
    pub model: Option<String>,
    #[arg(long)]
    pub api_key: Option<String>,
    /// Base URL of the model's API.
    #[arg(long)]
    pub base_url: Option<String>,
    #[arg(long)]
    pub no_thinking: bool,
    /// low, medium, high, xhigh or max.
    #[arg(long)]
    pub effort: Option<String>,
    /// A file with a system prompt that replaces the built-in one.
    #[arg(long)]
    pub system_prompt: Option<PathBuf>,
    #[arg(long)]
    pub debug: bool,
    /// Let the agent write fuzz targets and run them, in containers without a network.
    #[arg(long)]
    pub allow_fuzz: bool,
    #[arg(long)]
    pub orchestrate: bool,
    /// Model of one role in orchestrated mode, as role=model. May be repeated.
    #[arg(long, value_name = "ROLE=MODEL", value_parser = role_model)]
    pub role_model: Vec<(String, String)>,
    /// Effort of one role in orchestrated mode, as role=effort. May be repeated.
    #[arg(long, value_name = "ROLE=EFFORT", value_parser = role_effort)]
    pub role_effort: Vec<(String, String)>,
    #[arg(long)]
    pub max_subagents: Option<usize>,
    #[arg(long)]
    pub turn_budget: Option<u64>,
    #[arg(long)]
    pub token_budget: Option<u64>,
    /// Leave findings below this severity out of reports and exports.
    #[arg(long, value_enum)]
    pub min_severity: Option<MinSeverity>,
    /// Also write these exports into the reports folder.
    #[arg(long, value_enum, value_delimiter = ',')]
    pub export: Vec<ExportFormat>,
}

impl Args {
    /// The settings of the model, from the options, the environment and the user's config file.
    pub fn config(&self) -> Config {
        let mut config = Config::load_with_base_url(
            self.provider.as_deref(),
            self.model.as_deref(),
            self.api_key.as_deref(),
            self.base_url.as_deref(),
            self.no_thinking,
            self.effort.as_deref(),
            self.orchestrate,
            self.max_subagents,
            self.turn_budget,
            self.token_budget,
        );
        config.debug = self.debug;
        config.allow_fuzz = self.allow_fuzz;
        config.role_models = self.role_model.iter().cloned().collect();
        config.role_efforts = self.role_effort.iter().cloned().collect();
        config
    }

    /// How to open `path`. Every start reads the settings again.
    pub fn options(&self, path: PathBuf, waker: Waker) -> Options {
        // `--source` and `--reports-dir` belong to the project that was named on the command line.
        let named = self.path.as_deref().map(absolute) == Some(absolute(&path));
        Options {
            path: Some(path),
            source: self.source.clone().filter(|_| named),
            engine: self.engine.clone(),
            reports_dir: self.reports_dir.clone().filter(|_| named),
            system_prompt: self.system_prompt.clone(),
            min_severity: self.min_severity,
            export: self.export.clone(),
            waker,
            ..Options::new(self.config())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The options that `chennai gui` passes on, as `tui/src/cli/gui.rs` writes them.
    #[test]
    fn what_chennai_gui_passes_on_is_taken() {
        let valued = [
            "source", "engine", "reports-dir", "theme", "provider", "model", "base-url", "effort",
            "system-prompt", "max-subagents", "turn-budget", "token-budget", "min-severity",
            "export", "sandbox", "role-model", "role-effort", "work-dir", "terminal",
        ];
        let value = |name: &str| match name {
            "theme" => "light",
            "min-severity" => "high",
            "export" => "sarif,vdr",
            "sandbox" => "auto",
            "terminal" => "rex",
            "role-model" => "reporter=m",
            "role-effort" => "reporter=high",
            _ => "7",
        };
        let mut line = vec!["chennai-gui".to_string()];
        line.extend(valued.into_iter().flat_map(|name| [format!("--{name}"), value(name).into()]));
        line.extend(["--no-thinking", "--orchestrate", "--debug", "--", "p"].map(String::from));
        let args = Args::try_parse_from(&line).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(args.token_budget, Some(7));
        assert_eq!(args.export.len(), 2);
    }

    #[test]
    fn the_source_is_that_of_the_project_on_the_command_line_however_it_was_written() {
        let here = std::env::current_dir().unwrap();
        assert_eq!(absolute(Path::new(".")), here);
        assert_eq!(absolute(Path::new("src/..")), here.real_path().unwrap());
        let args = Args { path: Some(".".into()), source: Some("code".into()), ..Default::default() };
        assert_eq!(args.options(here.clone(), Waker::default()).source.as_deref(), Some("code"));
        assert_eq!(args.options(here.join("src"), Waker::default()).source, None);
    }
}
