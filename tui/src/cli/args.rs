//! What the command line takes.

use chennai::agent::report::{ExportFormat, MinSeverity, ReportFormat, SchemaVersion};
use chennai::shared;
use clap::Parser;
use std::path::PathBuf;

pub use chennai::config::{role_effort, role_model};

/// Find weaknesses in a project and explore its code, data flows and dependencies.
#[derive(Parser, Debug)]
#[command(name = "chennai", version)]
pub struct Args {
    /// Project path (directory, .atom file or binary) to analyse.
    /// Omit this to run a subcommand (e.g. `chennai setup`).
    #[arg()]
    pub path: Option<PathBuf>,
    /// More projects, each of which is opened as a session of its own (Ctrl+T switches).
    #[arg(value_name = "MORE_PATHS")]
    pub more: Vec<PathBuf>,
    /// The projects were chosen on the list of all projects, which is not shown again.
    #[arg(long, hide = true)]
    pub chosen: bool,
    #[arg(long)]
    pub engine: Option<String>,
    /// Run the analyzers and other programs in a sandbox made with safer-exec: off (the default),
    /// auto (where it can be had) or require (else nothing runs). Also `sandbox` in
    /// ~/.config/chennai/config.toml and CHENNAI_SANDBOX.
    #[arg(long, global = true, value_enum)]
    pub sandbox: Option<shared::sandbox::Mode>,
    /// The colors: auto, dark, light, no-color, 16-color, ghostty or the name of a theme. Without
    /// it `theme` of config.toml, or auto; no colors when NO_COLOR is set.
    #[arg(long)]
    pub theme: Option<String>,
    /// The terminal that chennai opens: auto (the default; it stays where it is started), ghostty,
    /// rex, tmux or off. Also CHENNAI_TERMINAL and `terminal` in ~/.config/chennai/config.toml.
    #[arg(long, value_enum)]
    pub terminal: Option<chennai::terminals::Choice>,
    #[arg(long)]
    pub source: Option<String>,
    #[arg(long)]
    pub ask: Option<String>,
    #[arg(long)]
    pub provider: Option<String>,
    #[arg(long)]
    pub model: Option<String>,
    #[arg(long)]
    pub api_key: Option<String>,
    /// Base URL for the LLM API (e.g., https://api.deepseek.com for OpenAI-compatible,
    /// or https://api.deepseek.com/anthropic for Anthropic-compatible).
    #[arg(long)]
    pub base_url: Option<String>,
    /// Keep what chennai makes for a project in a folder of its own below DIR, and write nothing
    /// into the project. Also CHENNAI_WORK_DIR, and `work_dir` in ~/.config/chennai/config.toml.
    /// Without any of them it is `.chen` of the project, or a folder of your caches when the project
    /// cannot be written.
    #[arg(long, global = true, value_name = "DIR")]
    pub work_dir: Option<PathBuf>,
    /// Directory to write markdown reports into. Defaults to `.chen/chennai-reports/`
    /// under the source root (or atom directory when --source is not set).
    #[arg(long)]
    pub reports_dir: Option<PathBuf>,
    /// Omit the `thinking` block from the LLM request body. Use with Anthropic-compatible
    /// endpoints (e.g. DeepSeek) that may not support the Anthropic-specific thinking parameter.
    #[arg(long, default_value_t = false)]
    pub no_thinking: bool,
    /// Reasoning/output effort for Anthropic models (low|medium|high|xhigh|max).
    /// Defaults to `medium`. Ignored by providers that don't support it.
    #[arg(long)]
    pub effort: Option<String>,
    /// Model of one role in orchestrated mode, as role=model. May be repeated.
    #[arg(long, value_name = "ROLE=MODEL", value_parser = role_model)]
    pub role_model: Vec<(String, String)>,
    /// Effort of one role in orchestrated mode, as role=effort. May be repeated.
    #[arg(long, value_name = "ROLE=EFFORT", value_parser = role_effort)]
    pub role_effort: Vec<(String, String)>,
    /// Path to a custom system prompt file. Overrides the built-in system prompt entirely.
    #[arg(long)]
    pub system_prompt: Option<PathBuf>,
    /// Enable debug logging of custom tool calls (atom_*, bom_*, rusi_*, golem_*, kosi_*,
    /// dosai_*, blint_*) to timestamped JSON files under `.chen/chennai-debug-logs/`.
    #[arg(long, default_value_t = false)]
    pub debug: bool,
    /// Do not keep the questions and answers of an interactive session below `.chen`.
    /// `conversations = false` in the config file does the same.
    #[arg(long)]
    pub no_conversations: bool,
    /// Let the agent write fuzz targets and run them, in containers without a network. The code of
    /// the project runs there. Only this option allows it.
    #[arg(long)]
    pub allow_fuzz: bool,
    /// Use the orchestrator loop: the agent delegates analysis to focused
    /// sub-agents with isolated contexts, then synthesizes their results.
    #[arg(long, default_value_t = false)]
    pub orchestrate: bool,
    /// Maximum number of sub-agents the orchestrator may spawn (default 8).
    /// This is a hard cap — the one guaranteed termination backstop.
    #[arg(long)]
    pub max_subagents: Option<usize>,
    /// Advisory global turn budget. When exceeded, a warning is surfaced to
    /// the orchestrator but sub-agents are still spawned (default 80).
    #[arg(long)]
    pub turn_budget: Option<u64>,
    /// Advisory global token budget in weighted tokens (input, cache writes and output
    /// count 1, cache reads 0.1). When exceeded, a warning is surfaced to the orchestrator
    /// but sub-agents are still spawned (default 256,000).
    #[arg(long)]
    pub token_budget: Option<u64>,
    /// Emit structured JSON on stdout (schema: chennai.audit.v2, see --schema).
    /// Applies to --ask (headless) and --orchestrate (headless) modes.
    #[arg(long, default_value_t = false)]
    pub json: bool,
    /// Shape of the --json document: v2, or v1 for consumers of the old shape.
    #[arg(long, value_enum, default_value_t = SchemaVersion::V2)]
    pub schema: SchemaVersion,
    /// Also write these exports into the reports directory in headless runs: sarif, vdr
    /// (CycloneDX) and advisory (a draft per confirmed finding, for a person to send).
    #[arg(long, value_enum, value_delimiter = ',')]
    pub export: Vec<ExportFormat>,
    /// Leave findings below this severity out of the Markdown reports and the exports. The number
    /// left out is printed, and report.json keeps all.
    #[arg(long, value_enum)]
    pub min_severity: Option<MinSeverity>,
    /// For a program that runs chennai: append what the run does to this file, as one JSON object a
    /// line. The schema is in the documentation of the events module. With it the run takes `stop`
    /// on standard input as a first Ctrl+C, and ends when that input is closed.
    #[arg(long, global = true, hide = true, value_name = "FILE")]
    pub events: Option<PathBuf>,
    /// For a program that runs chennai: an atom of the code as it is, to use in place of one that
    /// this run would make, or that the program has open and locked.
    #[arg(long, global = true, hide = true, value_name = "FILE")]
    pub atom_copy: Option<PathBuf>,
    /// Subcommand to run instead of launching the TUI.
    #[command(subcommand)]
    pub command: Option<CliCommand>,
}

impl Args {
    /// Whether the interface is started without anything that says on what.
    pub fn command_names_no_project(&self) -> bool {
        let given = self.path.is_some() || self.source.is_some() || self.reports_dir.is_some();
        !given && self.more.is_empty() && self.ask.is_none()
    }
}

#[derive(Parser, Debug)]
pub enum SetupCommand {
    /// Give coding agents the skills and the MCP server of chennai, for this user.
    ///
    /// Claude Code gets a plugin. For the others the skills are written into their skill folder and the
    /// server into their settings, where nothing else changes. Run it again after an update of chennai.
    Agents {
        /// The agents (default: all that are found for this user).
        #[arg(value_enum)]
        agents: Vec<chennai::setup::Agent>,
        /// Let the agents start analyzers and scans, which write into the project.
        #[arg(long, conflicts_with_all = ["remove", "list"])]
        allow_analysis: bool,
        /// Let the agents run tests that they write, in containers, to prove a finding.
        #[arg(long, conflicts_with_all = ["remove", "list"])]
        allow_exploits: bool,
        /// Let the agents write fuzz targets and run them, in containers without a network.
        #[arg(long, conflicts_with_all = ["remove", "list"])]
        allow_fuzz: bool,
        /// A directory whose projects the agents may open (repeatable). The default is the directory
        /// in which an agent starts the server, mostly that of the project.
        #[arg(long, conflicts_with_all = ["remove", "list"])]
        allow_dir: Vec<PathBuf>,
        /// Take the skills and the server out again.
        #[arg(long, conflicts_with = "list")]
        remove: bool,
        /// Say which agents are found and connected, and change nothing.
        #[arg(long)]
        list: bool,
        /// Say what would change, and change nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Choose the terminal that chennai opens, Ghostty, Rex or tmux, for this user.
    ///
    /// Without a word it takes the terminal it runs in, or else the only one that is installed, or
    /// else it asks. It writes `terminal` into ~/.config/chennai/config.toml.
    Terminal {
        /// The setting to write.
        #[arg(value_enum, conflicts_with = "list")]
        choice: Option<chennai::terminals::Choice>,
        /// Say which terminals are found and which setting counts, and change nothing.
        #[arg(long)]
        list: bool,
        /// Say what would change, and change nothing.
        #[arg(long, conflicts_with = "list")]
        dry_run: bool,
    },
}

/// Subcommands for auxiliary operations.
#[derive(Parser, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum CliCommand {
    /// Make the SBOM of a project with cdxgen, for an interface that shows it.
    #[command(name = "make-bom", hide = true)]
    MakeBom {
        #[arg()]
        path: PathBuf,
        #[arg(long)]
        reports_dir: PathBuf,
    },
    /// Open the desktop interface, chennai-gui. It is looked for next to this program and on PATH.
    Gui {
        /// Project path (directory, .atom file or binary). Without one the window shows the
        /// recent projects.
        path: Option<PathBuf>,
        /// Source root directory.
        #[arg(long)]
        source: Option<String>,
        /// Path to the chennai-engine binary.
        #[arg(long)]
        engine: Option<String>,
        /// Directory for the reports (default: .chen/chennai-reports in the project).
        #[arg(long)]
        reports_dir: Option<PathBuf>,
    },
    /// Install or reinstall the analysis tools (cdxgen, atom, atom-parsetools) via npm, or connect
    /// coding agents with `chennai setup agents`.
    Setup {
        #[command(subcommand)]
        what: Option<SetupCommand>,
    },
    /// Dump the full system prompt as markdown and exit. Optionally write to a file with `-o`.
    #[command(name = "dump-system-prompt")]
    DumpSystemPrompt {
        /// Project path (directory or .atom file) to build the prompt for.
        #[arg()]
        path: Option<PathBuf>,
        /// Source root directory.
        #[arg(long)]
        source: Option<String>,
        /// Override engine binary path.
        #[arg(long)]
        engine: Option<String>,
        /// Output file path (defaults to stdout).
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
    },
    /// Deterministic audit: run a fixed pipeline of sub-agents in a fixed order.
    ///
    /// Unlike `--orchestrate` (which lets an LLM decide which roles to spawn),
    /// `audit` runs a code-driven pipeline so the orchestration shape is
    /// deterministic and the run is scriptable in CI.
    ///
    /// Default fixed pipeline: recon → sink-hunter → taint-prover → auth-boundary → bypass-hunter → supply-chain → reporter
    ///
    /// Only the pipeline shape and cost envelope are deterministic; the LLM's
    /// per-stage text is not. Recommend `--effort high` (or `--effort max`) and
    /// temperature 0 where supported for maximum reproducibility.
    Audit {
        /// Leave out the findings that this file lists, written with `chennai triage baseline`.
        #[arg(long, value_name = "FILE")]
        baseline: Option<PathBuf>,
        /// Also use the scan rules of this TOML file. Can be given more than once.
        #[arg(long, value_name = "FILE")]
        rules: Vec<PathBuf>,
        /// Project path (directory, .atom file or binary) to analyse.
        #[arg()]
        path: Option<PathBuf>,
        /// Source root directory.
        #[arg(long)]
        source: Option<String>,
        /// Override engine binary path.
        #[arg(long)]
        engine: Option<String>,
        /// Analysis objective (free text). Defaults to a full security audit.
        #[arg(long)]
        objective: Option<String>,
        /// Audit only what changed since this revision, such as origin/main: everything between the
        /// merge base and the files on disk. One role reviews the change instead of the full
        /// pipeline, and findings that do not touch a changed function are set aside.
        #[arg(long, value_name = "REVISION")]
        since: Option<String>,
        /// Override the default pipeline with a comma-separated list of role names.
        /// Reporter must be last. Example: --pipeline recon,sink-hunter,reporter
        #[arg(long, value_delimiter = ',')]
        pipeline: Option<Vec<String>>,
        /// Directory to write markdown/JSON reports into.
        #[arg(long)]
        reports_dir: Option<PathBuf>,
        /// Advisory per-stage turn budget (default: role-dependent).
        #[arg(long)]
        turn_budget: Option<u64>,
        /// Token budget of the run in weighted tokens (input, cache writes and output count 1,
        /// cache reads 0.1). Each stage keeps a share, and a stage that uses up its allowance
        /// gets one last turn (default 2,000,000).
        #[arg(long)]
        token_budget: Option<u64>,
        /// LLM provider (anthropic|openai).
        #[arg(long)]
        provider: Option<String>,
        /// LLM model name.
        #[arg(long)]
        model: Option<String>,
        /// API key for the LLM provider.
        #[arg(long)]
        api_key: Option<String>,
        /// Base URL for the LLM API.
        #[arg(long)]
        base_url: Option<String>,
        /// Reasoning/output effort for Anthropic models (low|medium|high|xhigh|max).
        #[arg(long)]
        effort: Option<String>,
        /// Model of one role, as role=model, for example reporter=claude-sonnet-5-6.
        /// May be repeated.
        #[arg(long, value_name = "ROLE=MODEL", value_parser = role_model)]
        role_model: Vec<(String, String)>,
        /// Effort of one role, as role=effort. May be repeated.
        #[arg(long, value_name = "ROLE=EFFORT", value_parser = role_effort)]
        role_effort: Vec<(String, String)>,
        /// Omit the thinking block from the LLM request body.
        #[arg(long, default_value_t = false)]
        no_thinking: bool,
        /// Emit structured JSON on stdout (schema: chennai.audit.v2, see --schema).
        #[arg(long, default_value_t = false)]
        json: bool,
        /// Shape of the --json document: v2, or v1 for consumers of the old shape.
        #[arg(long, value_enum, default_value_t = SchemaVersion::V2)]
        schema: SchemaVersion,
        /// Enable debug logging of tool calls.
        #[arg(long, default_value_t = false)]
        debug: bool,
        /// Skip unknown roles in the pipeline instead of erroring.
        #[arg(long, default_value_t = false)]
        skip_missing_roles: bool,
        /// Resume a previously interrupted audit: skip stages that already completed
        /// and restore prior findings/notes from .chen/agent-state/.
        #[arg(long, default_value_t = false)]
        resume: bool,
        /// Include findings that are not asserted (refuted, mismatched, or unchecked with low
        /// confidence) in the Markdown report. report.json always includes all.
        #[arg(long, default_value_t = false)]
        include_low_value: bool,
        /// A saved BOM, or a directory with BOMs or the results of a dep-scan scan, to use as
        /// evidence. May be repeated.
        #[arg(long, value_name = "PATH")]
        evidence: Vec<PathBuf>,
        /// Also write these exports into the reports directory: sarif, vdr (CycloneDX) and
        /// advisory (a draft per confirmed finding, for a person to send).
        #[arg(long, value_enum, value_delimiter = ',')]
        export: Vec<ExportFormat>,
        /// Leave findings below this severity out of the Markdown reports and the exports. The
        /// number left out is printed, and report.json keeps all.
        #[arg(long, value_enum)]
        min_severity: Option<MinSeverity>,
        /// Do not run the refuter, which otherwise tries to disprove each asserted finding. The
        /// rules of a threat model still apply.
        #[arg(long, default_value_t = false)]
        no_refute: bool,
        /// How many findings the refuter reviews at the same time. Use 1 when the provider limits
        /// parallel requests.
        #[arg(long, value_name = "N", default_value_t = 4,
              value_parser = clap::value_parser!(u64).range(1..=16))]
        refute_jobs: u64,
        /// Let the model write tests for the findings and run them in a container without a
        /// network. Needs docker or podman.
        #[arg(long, default_value_t = false)]
        reproduce: bool,
        /// The only image the tests may use; it is pulled when it is not present. Without this, an
        /// official image that is already present is used.
        #[arg(long, requires = "reproduce")]
        reproduce_image: Option<String>,
        /// Seconds one test may run.
        #[arg(long, requires = "reproduce", default_value_t = 120,
              value_parser = clap::value_parser!(u64).range(1..=3600))]
        reproduce_timeout: u64,
    },
    /// Find weaknesses with a fixed set of rules, without a model, a key or a network.
    ///
    /// The project is analyzed first, and that analysis is used again until a file changes. The rules then look
    /// at the paths from input to dangerous calls. A finding says that such a path exists. Nobody
    /// has reviewed it, and the report lists the paths that the rules left out. Exit status: 0 when the
    /// scan ran, 1 when --fail-on applies, 2 when nothing could be assessed. It is 2 too, unless it is 1,
    /// when an analyzer failed and nothing of its language was analyzed.
    Scan {
        /// Project directory, or an .atom file (default: the current directory).
        #[arg()]
        path: Option<PathBuf>,
        /// More projects, which are scanned one after the other. A table at the end names what
        /// each has, and the exit status is that of the worst.
        #[arg(value_name = "MORE_PATHS")]
        more: Vec<PathBuf>,
        /// Source root directory.
        #[arg(long)]
        source: Option<PathBuf>,
        /// Path to the chennai-engine binary.
        #[arg(long)]
        engine: Option<String>,
        /// Report only what changed since this revision, such as origin/main.
        #[arg(long, value_name = "REVISION")]
        since: Option<String>,
        /// Directory for the reports (default: .chen/chennai-reports in the project).
        #[arg(long)]
        reports_dir: Option<PathBuf>,
        /// Print the report as JSON instead of Markdown (schema: chennai.audit.v2).
        #[arg(long, default_value_t = false)]
        json: bool,
        /// How the output is printed. `json` is as `--json`, and with `--watch` one document on a
        /// line for each scan (schema: chennai.watch.v1).
        #[arg(long, value_enum, conflicts_with = "json")]
        format: Option<PrintFormat>,
        /// Scan again whenever files of the project were saved, and print what is new and what is
        /// no longer reported since the scan before. Ctrl+C ends it.
        #[arg(long, default_value_t = false, conflicts_with_all = ["fail_on", "list_rules"])]
        watch: bool,
        /// Also write these exports into the reports directory: sarif, vdr (CycloneDX) and
        /// advisory.
        #[arg(long, value_enum, value_delimiter = ',')]
        export: Vec<ExportFormat>,
        /// Leave findings below this severity out of the Markdown reports and the exports.
        #[arg(long, value_enum)]
        min_severity: Option<MinSeverity>,
        /// Exit with status 1 when there is a finding of at least this severity.
        #[arg(long, value_enum, value_name = "SEVERITY")]
        fail_on: Option<MinSeverity>,
        /// Leave out the findings that this file lists, written with `chennai triage baseline`.
        #[arg(long, value_name = "FILE")]
        baseline: Option<PathBuf>,
        /// Use this threat model instead of the one in the project. An empty file stands for none.
        #[arg(long, value_name = "FILE")]
        threat_model: Option<PathBuf>,
        /// Also use the rules of this TOML file. Can be given more than once. The file
        /// ~/.config/chennai/rules.toml is always used.
        #[arg(long, value_name = "FILE")]
        rules: Vec<PathBuf>,
        /// Let analyzers build the project where they find more that way. This runs its build scripts and
        /// macros, so use it only for code that you would build yourself. Now used for unsafe Rust code.
        #[arg(long, default_value_t = false)]
        allow_build: bool,
        /// Print the rules and exit.
        #[arg(long, default_value_t = false)]
        list_rules: bool,
    },
    /// Show where input enters a project and which dangerous calls it reaches.
    ///
    /// Lists the entry points with the calls each one reaches, and the functions that most paths go
    /// through. It uses the analysis of `chennai scan` and no model.
    Surface {
        /// The project, or an `.atom` file (default: the current directory).
        path: Option<PathBuf>,
        /// The source of an `.atom` file or a binary.
        #[arg(long)]
        source: Option<PathBuf>,
        /// Path to the chennai-engine binary.
        #[arg(long)]
        engine: Option<String>,
        /// Directory for the analysis (default: .chen/chennai-reports in the project).
        #[arg(long)]
        reports_dir: Option<PathBuf>,
        /// Print the lists as JSON.
        #[arg(long, default_value_t = false)]
        json: bool,
        /// Also follow the sources and calls of this rule file. Can be given more than once.
        #[arg(long, value_name = "FILE")]
        rules: Vec<PathBuf>,
    },
    /// Explain a finding of the last scan or audit in words.
    ///
    /// Uses templates and no model. It says how the value gets to the dangerous call, why that is
    /// dangerous, how it is usually fixed, and what is left to check.
    Explain {
        /// The id of the finding, or its start.
        id: String,
        /// The project.
        #[arg(long, default_value = ".")]
        path: PathBuf,
        /// The report with the finding (default: .chen/chennai-reports/report.json in the project).
        #[arg(long, value_name = "FILE")]
        report: Option<PathBuf>,
    },
    /// Decide about the findings of the last scan or audit.
    ///
    /// Without a command it lists the findings with the decisions about them. A decision holds
    /// until the code of the finding changes.
    Triage {
        #[command(subcommand)]
        action: Option<TriageCommand>,
        /// The project.
        #[arg(long, global = true, default_value = ".")]
        path: PathBuf,
        /// The report to decide about (default: .chen/chennai-reports/report.json in the project).
        #[arg(long, global = true, value_name = "FILE")]
        report: Option<PathBuf>,
    },
    /// Read, write and share the facts that chennai remembers about a project.
    ///
    /// Without a command it lists them. They are kept in files in .chen, or with
    /// `memory_store = "git-notes"` in ~/.config/chennai/config.toml in git notes, which can be shared.
    Memory(MemoryOptions),
    /// Check rules of your own against samples.
    ///
    /// Scans a copy of a directory and compares the findings with its marks. A comment
    /// `scan: <rule>` marks the line of a call that has to be found. With --rules, only the rules of
    /// those files are compared.
    #[command(name = "test-rules")]
    TestRules {
        /// The directory with the samples of one language.
        samples: PathBuf,
        /// The rule file to test. Can be given more than once.
        #[arg(long, value_name = "FILE")]
        rules: Vec<PathBuf>,
        /// Path to the chennai-engine binary.
        #[arg(long)]
        engine: Option<String>,
    },
    /// Write patches for one finding of a saved report, each checked on a copy of the project.
    ///
    /// One agent writes the fixes, code checks them with a new analysis, and a second agent tries to
    /// reject them. The result is patch files; nothing in the project is changed.
    Patch {
        /// The id of the finding, its beginning, or its fingerprint.
        finding: String,
        /// Project directory (default: cwd).
        path: Option<PathBuf>,
        /// The report.json with the finding (default: the one in the reports directory).
        #[arg(long)]
        report: Option<PathBuf>,
        /// How many different fixes to ask for.
        #[arg(long, value_name = "N", default_value_t = 3, value_parser = clap::value_parser!(u64).range(1..=3))]
        max_patches: u64,
        /// A command that runs the project's tests, such as "npm test". It runs with a shell, in copies
        /// of the project, and it runs the project's own code. Without it no code of the project runs.
        #[arg(long, value_name = "COMMAND")]
        test_command: Option<String>,
        /// Seconds the test command may run.
        #[arg(long, requires = "test_command", default_value_t = 600,
              value_parser = clap::value_parser!(u64).range(1..=7200))]
        test_timeout: u64,
        /// For a finding of a fuzz run: try each patch in a container without a network, with the input,
        /// all earlier inputs, a new run of a minute and the regression test of the patch. It executes
        /// the code of the project.
        #[arg(long, default_value_t = false)]
        allow_fuzz: bool,
        /// Directory for the patches and, without --report, of the report.
        #[arg(long)]
        reports_dir: Option<PathBuf>,
        /// Path to the chennai-engine binary.
        #[arg(long)]
        engine: Option<String>,
        /// The most weighted tokens the run may use.
        #[arg(long, default_value_t = 400_000)]
        token_budget: u64,
        /// LLM provider to use (anthropic or openai).
        #[arg(long)]
        provider: Option<String>,
        /// LLM model name.
        #[arg(long)]
        model: Option<String>,
        /// API key for the LLM provider.
        #[arg(long)]
        api_key: Option<String>,
        /// Custom API base URL.
        #[arg(long)]
        base_url: Option<String>,
        /// Reasoning effort: low, medium, high, xhigh or max.
        #[arg(long)]
        effort: Option<String>,
        /// Model of one role (patcher or patch-reviewer), as role=model. May be repeated.
        #[arg(long, value_name = "ROLE=MODEL", value_parser = role_model)]
        role_model: Vec<(String, String)>,
        /// Effort of one role, as role=effort. May be repeated.
        #[arg(long, value_name = "ROLE=EFFORT", value_parser = role_effort)]
        role_effort: Vec<(String, String)>,
        /// Omit the thinking block from the LLM request body.
        #[arg(long, default_value_t = false)]
        no_thinking: bool,
        /// Print patches.json on stdout.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Run code of the project on many damaged inputs, in a container, and report what fails.
    ///
    /// Only `run`, `resume`, `repeat` and `minimize` execute code of the project, and only with
    /// --allow-fuzz. It runs in a container without a network, on a copy of the source.
    Fuzz {
        #[command(subcommand)]
        what: FuzzCommand,
    },
    /// Review a pull request, a commit, a branch or all of the code, and comment on it.
    ///
    /// The rules of `chennai scan` and, with a key, a model look at the change. What they find is
    /// put into a few remarks, each on its line and columns, and printed. Nothing is posted without
    /// --post.
    Review {
        /// What to review: a pull request (26, or its address), `pr` for the one of this branch, a
        /// commit, a range such as main...feature, `repo` for all of the code. Without it, your
        /// changes since the default branch, also those that are not committed.
        #[arg(value_name = "WHAT", conflicts_with = "saved")]
        target: Option<String>,
        /// The project directory (default: cwd).
        #[arg(long, value_name = "DIR", default_value = ".")]
        path: PathBuf,
        /// The branch or commit that your changes are compared with.
        #[arg(long, value_name = "REV", conflicts_with_all = ["target", "saved"])]
        base: Option<String>,
        /// Take the last review instead of making a new one.
        #[arg(long, default_value_t = false)]
        saved: bool,
        /// Post the remarks on GitHub, as one review of the pull request or one comment on the commit.
        /// It uses the login of the program gh.
        #[arg(long, default_value_t = false)]
        post: bool,
        /// Post only the remarks with these numbers, such as 1,3.
        #[arg(long, value_name = "NUMBERS", value_delimiter = ',', requires = "post")]
        only: Vec<usize>,
        /// The most remarks to make. The least severe are left out first.
        #[arg(long, value_name = "N", default_value_t = chennai::reviews::MOST as u64, value_parser = clap::value_parser!(u64).range(1..=50))]
        max_comments: u64,
        /// Do not apply the rules, which need the analyzers of the project.
        #[arg(long, default_value_t = false)]
        no_rules: bool,
        /// Ask no model, also when there is a key for one.
        #[arg(long, default_value_t = false)]
        no_model: bool,
        /// How to print the review: text, json, or annotations for the log of a GitHub workflow.
        #[arg(long, value_enum, default_value_t = ReviewFormat::Text)]
        format: ReviewFormat,
        /// Same as --format json.
        #[arg(long, default_value_t = false, conflicts_with = "format")]
        json: bool,
        /// Directory for review.json.
        #[arg(long)]
        reports_dir: Option<PathBuf>,
        /// The most weighted tokens the run may use.
        #[arg(long, default_value_t = 600_000)]
        token_budget: u64,
        /// LLM provider to use (anthropic or openai).
        #[arg(long)]
        provider: Option<String>,
        /// LLM model name.
        #[arg(long)]
        model: Option<String>,
        /// API key for the LLM provider.
        #[arg(long)]
        api_key: Option<String>,
        /// Custom API base URL.
        #[arg(long)]
        base_url: Option<String>,
        /// Reasoning effort: low, medium, high, xhigh or max.
        #[arg(long)]
        effort: Option<String>,
        /// Model of one role (change-reader or remark-editor), as role=model. May be repeated.
        #[arg(long, value_name = "ROLE=MODEL", value_parser = role_model)]
        role_model: Vec<(String, String)>,
        /// Effort of one role, as role=effort. May be repeated.
        #[arg(long, value_name = "ROLE=EFFORT", value_parser = role_effort)]
        role_effort: Vec<(String, String)>,
        /// Omit the thinking block from the LLM request body.
        #[arg(long, default_value_t = false)]
        no_thinking: bool,
    },
    /// Serve the analysis tools to another agent over the Model Context Protocol on stdio.
    ///
    /// No model and no API key is used. Without the --allow options the server only reads.
    Mcp {
        /// A directory whose projects may be opened (repeatable). The default is the working directory.
        #[arg(long)]
        allow_dir: Vec<PathBuf>,
        /// Let the client start analyzers and BOM tools, which write into the project.
        #[arg(long, default_value_t = false)]
        allow_analysis: bool,
        /// Let the client evaluate free expressions. They can run any code on this machine.
        #[arg(long, default_value_t = false)]
        allow_eval: bool,
        /// Let the client run tests that it writes, in containers without a network, to prove a
        /// finding. The project is mounted read-only.
        #[arg(long, default_value_t = false)]
        allow_exploits: bool,
        /// The one image for those tests. The default is any official image that is present.
        #[arg(long, value_name = "NAME", requires = "allow_exploits")]
        exploit_image: Option<String>,
        /// Let the client write fuzz targets and run them, in containers without a network. The
        /// project is mounted read-only.
        #[arg(long, default_value_t = false)]
        allow_fuzz: bool,
        /// Path to the chennai-engine binary.
        #[arg(long)]
        engine: Option<String>,
    },
    /// Show the findings of the last scan in an editor, as a language server on stdin and stdout.
    ///
    /// The editor starts it. Opening a folder runs nothing: a scan starts when you choose "Scan
    /// again", and a decision is recorded when you choose its action. docs/editors.md has the
    /// settings for Neovim, Helix, Zed, Sublime Text and VS Code.
    Lsp {
        /// Accepted because some editors pass it. There is no other way of talking.
        #[arg(long)]
        stdio: bool,
    },
    /// Print the completions of chennai for a shell.
    Completions {
        /// The shell that they are for.
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Write the manual pages of chennai into a folder, or print the main one.
    Man {
        /// Where `chennai.1` and a page for each command go. It is made when it is not there.
        folder: Option<PathBuf>,
    },
    /// Analyze a project for later use, without a model: the atom or the report of its analyzer, the
    /// SBOM and what the BOM rules say about it. An analysis that exists is kept.
    Analyze {
        /// Project directory, or a binary that has a blint report.
        #[arg()]
        path: Option<PathBuf>,
        /// Path to the chennai-engine binary.
        #[arg(long)]
        engine: Option<String>,
    },
    /// Show and remove what chennai has written for a project.
    ///
    /// The interfaces that run are another command, `chennai sessions`, and all projects are
    /// listed by `chennai projects`.
    ///
    /// Atoms, caches, reports, audit state and decisions lie in the `.chen` folder of the project.
    /// Files of the project itself, `.chennai/` and `.chen/agents/` are never removed, and a file
    /// that chennai does not know is kept and named.
    Session {
        #[command(subcommand)]
        action: SessionCommand,
    },
    /// The projects that chennai knows on this machine: the last scan of each, its undecided
    /// findings, whether the code changed since, and whether an interface runs with it.
    ///
    /// Each project is listed with what needs attention first. The interfaces that run are
    /// another command, `chennai sessions`, and the files of one project are `chennai session`.
    Projects {
        #[command(subcommand)]
        action: Option<ProjectsCommand>,
        /// Print the list as JSON.
        #[arg(long)]
        json: bool,
    },
    /// The chennai interfaces that run in tmux and Rex, and going to one of them.
    ///
    /// Each line has the number, the project, the terminal, since when it runs, its findings, what
    /// it works on and whether somebody looks at it. The files that chennai keeps for a project are
    /// another command, `chennai session`.
    Sessions {
        #[command(subcommand)]
        action: Option<SessionsCommand>,
        /// Print the list as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Open chennai at the left, your editor at the right and a shell below it.
    ///
    /// In tmux as a window or a session of its own, in Rex as a tab, and in Ghostty on macOS as a
    /// window. The editor is the one of VISUAL or EDITOR. `--terminal` names which of the three.
    Workspace {
        /// Project directory (default: the current directory).
        path: Option<PathBuf>,
    },
    /// Draw the transcript of an agent in a pane of its own.
    #[command(name = "agent-pane", hide = true)]
    AgentPane {
        /// The folder that the interface writes the transcript to.
        folder: PathBuf,
    },
    /// Say what a scan of a project needs and which of it is missing here.
    ///
    /// Looks at the languages of the project, the analyzers, the programs that they start and the build
    /// files. Runs nothing of the project. The exit status is 1 when a language cannot be analyzed.
    Doctor {
        /// Project directory (default: the current directory).
        #[arg()]
        path: Option<PathBuf>,
        /// Path to the chennai-engine binary.
        #[arg(long)]
        engine: Option<String>,
        /// Print the result as JSON.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Work with the project's threat model.
    #[command(name = "threat-model")]
    ThreatModel {
        #[command(subcommand)]
        action: ThreatModelCommand,
    },
    /// Render a report.json again, without a model.
    Report {
        /// The report.json of a run.
        #[arg()]
        report: PathBuf,
        #[arg(long, value_enum, default_value_t = ReportFormat::Short)]
        format: ReportFormat,
        /// The project, for the code in the html form (default: the project that the report is in).
        #[arg(long, value_name = "DIR")]
        source: Option<PathBuf>,
        /// A file, or a directory to write into. Without it the result goes to stdout.
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
        /// Leave findings below this severity out.
        #[arg(long, value_enum)]
        min_severity: Option<MinSeverity>,
        /// Show findings that are not asserted in the short form too.
        #[arg(long, default_value_t = false)]
        include_low_value: bool,
    },
    /// Compare two report.json files by fingerprint.
    Diff {
        old: PathBuf,
        new: PathBuf,
        /// Print the difference as JSON.
        #[arg(long, default_value_t = false)]
        json: bool,
        /// Exit with status 1 when the new report asserts a finding that the old one did not.
        #[arg(long, value_enum)]
        fail_on: Option<FailOn>,
    },
}

#[derive(clap::Subcommand, Debug)]
pub enum ProjectsCommand {
    /// Take a project off the list. Nothing of the project or of what chennai made for it is
    /// removed, which `chennai session` does.
    Forget {
        /// The folder of the project, also one that is gone.
        path: PathBuf,
    },
}

#[derive(clap::Subcommand, Debug)]
pub enum SessionsCommand {
    /// Go to an interface that runs: attach to tmux or switch to it, or focus it in Rex.
    Open {
        /// Its number in `chennai sessions`, or the folder or the name of its project. Without it
        /// you are asked, on a terminal.
        target: Option<String>,
    },
}

#[derive(clap::Subcommand, Debug)]
pub enum SessionCommand {
    /// What the project holds, by folder, with size, age and owner.
    List {
        /// The project (default: the current directory).
        path: Option<PathBuf>,
        /// Print the result as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Every file that chennai keeps for the project, with its class.
    Show {
        /// The project (default: the current directory).
        path: Option<PathBuf>,
        /// Print the result as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Remove atoms, slices, caches, tool logs and leftovers of ended runs.
    Clear {
        #[command(flatten)]
        options: RemovalOptions,
        /// Remove the caches that all projects share and the leftovers of all runs instead.
        #[arg(long, conflicts_with = "path")]
        all_projects: bool,
    },
    /// Pack reports, audit state, decisions and notes into one file outside the project, then
    /// remove them and what `clear` removes. Decisions and notes stay.
    Archive {
        #[command(flatten)]
        options: RemovalOptions,
    },
    /// Remove everything that chennai made for the project, except decisions and notes.
    Delete {
        #[command(flatten)]
        options: RemovalOptions,
        /// Remove decisions about findings and remembered facts as well.
        #[arg(long)]
        with_decisions: bool,
    },
}

#[derive(clap::Args, Debug)]
pub struct RemovalOptions {
    /// The project (default: the current directory).
    pub path: Option<PathBuf>,
    /// Say what would be removed and kept, and change nothing.
    #[arg(long)]
    pub dry_run: bool,
    /// Do not ask. `delete` needs this without a terminal.
    #[arg(long)]
    pub yes: bool,
    /// Print the result as JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(clap::Subcommand, Debug)]
pub enum TriageCommand {
    /// The finding is real. It stays in the reports.
    Accept {
        /// The id of the finding, or its start.
        id: String,
        #[arg(long)]
        reason: Option<String>,
    },
    /// The finding is not a problem. Reports leave it out and give the reason.
    Dismiss {
        /// The id of the finding, or its start.
        id: String,
        #[arg(long)]
        reason: String,
    },
    /// Leave the finding out until a date.
    Postpone {
        /// The id of the finding, or its start.
        id: String,
        /// The day on which it is back, such as 2027-03-31 (default: in 30 days).
        #[arg(long)]
        until: Option<chrono::NaiveDate>,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Take a decision back.
    Clear {
        /// The id of the finding, or its start.
        id: String,
    },
    /// Record all findings without a decision as known, so that later runs show only new ones.
    Baseline {
        /// Write them to a file for --baseline, instead of storing them for this user.
        #[arg(long, value_name = "FILE")]
        output: Option<PathBuf>,
    },
}

/// The types of a fact.
const FACT_TYPES: [&str; 4] = ["project", "finding", "reference", "feedback"];

/// `chennai memory`. The options have types of their own, because the parser for all of them in one
/// function needs more stack than a thread has.
#[derive(clap::Args, Debug)]
pub struct MemoryOptions {
    #[command(subcommand)]
    pub action: Option<MemoryCommand>,
    /// The project.
    #[arg(long, global = true, default_value = ".")]
    pub path: PathBuf,
    /// Print the result as JSON.
    #[arg(long, global = true)]
    pub json: bool,
}

#[derive(clap::Subcommand, Debug)]
pub enum MemoryCommand {
    /// List the facts about the commit that is checked out.
    List {
        #[command(flatten)]
        filter: MemoryFilter,
    },
    /// Print one fact with everything about it.
    Show {
        /// The name of the fact. One of somebody else is name@key, with the start of the key.
        name: String,
        /// Look among the facts of people who are not trusted. It needs --author.
        #[arg(long, requires = "author")]
        untrusted: bool,
        /// The person who wrote it: the full key, or the name you gave.
        #[arg(long, value_name = "KEY|NAME")]
        author: Option<String>,
    },
    /// Find facts by a word in their name, description or text.
    Search {
        query: String,
        #[command(flatten)]
        filter: MemoryFilter,
    },
    /// Save a private fact.
    Save(MemorySave),
    /// Change a private fact. What is not given stays.
    Update(MemoryUpdate),
    /// Forget a private fact.
    Forget { name: String },
    /// Take over the facts that are kept in files.
    Import,
    /// Lower the confidence of facts whose files are all gone, and with files remove what is too much.
    Prune,
    /// Write the notes again without the text of forgotten facts and without their history.
    Purge {
        /// The shared facts instead of the private ones.
        #[arg(long)]
        shared: bool,
    },
    /// Print your key and list whose facts are here and who is trusted.
    Authors,
    /// Use the facts of a person in this project. With files: use a fact file that chennai did not write.
    Trust(MemoryTrust),
    /// No longer use the facts of a person, in any project.
    Distrust {
        /// The full key, or the name you gave.
        #[arg(value_name = "KEY|NAME")]
        key: String,
    },
    /// Copy private facts to the shared ones, after showing them. Only `push` sends them.
    Share(MemoryShare),
    /// Take a fact out of the shared ones.
    Unshare { name: String },
    /// Send your shared facts to a remote of the repository, after showing them.
    Push(MemoryPush),
    /// Fetch the facts of trusted people from a remote, and name the others who have some there.
    Pull(MemoryPull),
}

/// What `chennai memory save` takes.
#[derive(clap::Args, Debug)]
pub struct MemorySave {
    pub name: String,
    /// The text, or - to read it from standard input.
    #[arg(long)]
    pub text: String,
    #[command(flatten)]
    pub about: MemoryAbout,
    /// What the fact is about: the project, a commit, a tag or a branch.
    #[arg(long, value_parser = ["project", "commit", "tag", "branch"])]
    pub scope: Option<String>,
    /// The commit, tag or branch of --scope. Without it a commit is the one that is checked out.
    #[arg(long, value_name = "REV|NAME", requires = "scope")]
    pub at: Option<String>,
}

/// What `chennai memory update` takes.
#[derive(clap::Args, Debug)]
pub struct MemoryUpdate {
    pub name: String,
    /// The text, or - to read it from standard input.
    #[arg(long)]
    pub text: Option<String>,
    #[command(flatten)]
    pub about: MemoryAbout,
}

/// What `chennai memory trust` takes.
#[derive(clap::Args, Debug)]
pub struct MemoryTrust {
    /// The full key of the person, or with files the name of the fact.
    #[arg(value_name = "KEY")]
    pub key: String,
    /// What you call this person.
    #[arg(long)]
    pub name: Option<String>,
    /// Use the facts of this person in every project.
    #[arg(long, requires = "name")]
    pub everywhere: bool,
}

/// What `chennai memory share` takes.
#[derive(clap::Args, Debug)]
pub struct MemoryShare {
    #[arg(required = true)]
    pub names: Vec<String>,
    /// Allow facts about findings, which can tell others of a weakness that is not fixed.
    #[arg(long)]
    pub findings: bool,
    /// Do not ask.
    #[arg(long)]
    pub yes: bool,
}

/// What `chennai memory push` takes.
#[derive(clap::Args, Debug)]
pub struct MemoryPush {
    /// The name of the remote.
    pub remote: String,
    /// Give up facts of yours that only the remote has. The question names them.
    #[arg(long)]
    pub replace: bool,
    /// Do not ask.
    #[arg(long)]
    pub yes: bool,
    /// Allow a remote that is a folder of this machine.
    #[arg(long)]
    pub allow_local_remote: bool,
}

/// What `chennai memory pull` takes.
#[derive(clap::Args, Debug)]
pub struct MemoryPull {
    /// The name of the remote.
    pub remote: String,
    /// Fetch the facts of this key too, without trusting it.
    #[arg(long, value_name = "KEY")]
    pub from: Vec<String>,
    /// Take the facts of this key although some that were there before are gone.
    #[arg(long, value_name = "KEY")]
    pub accept_rewrite: Vec<String>,
    /// Allow a remote that is a folder of this machine.
    #[arg(long)]
    pub allow_local_remote: bool,
}

/// Which facts are listed.
#[derive(clap::Args, Debug, Default)]
pub struct MemoryFilter {
    /// Facts about this commit.
    #[arg(long, value_name = "REV")]
    pub commit: Option<String>,
    /// Facts about this tag.
    #[arg(long, value_name = "NAME")]
    pub tag: Option<String>,
    /// Facts about this branch.
    #[arg(long, value_name = "NAME")]
    pub branch: Option<String>,
    /// Facts of this type.
    #[arg(long = "type", value_name = "TYPE", value_parser = FACT_TYPES)]
    pub fact_type: Option<String>,
    /// Facts of this person: the full key, or the name you gave.
    #[arg(long, value_name = "KEY|NAME")]
    pub author: Option<String>,
    /// Facts of people who are not trusted, and only those.
    #[arg(long)]
    pub untrusted: bool,
    /// Also facts about commits that are not checked out.
    #[arg(long)]
    pub all: bool,
}

/// What is said about a fact beside its text.
#[derive(clap::Args, Debug, Default)]
pub struct MemoryAbout {
    /// One line that says what the fact is (default: the start of the text).
    #[arg(long, value_name = "LINE")]
    pub description: Option<String>,
    /// The type of the fact: project (the default), finding, reference or feedback.
    #[arg(long = "type", value_name = "TYPE", value_parser = FACT_TYPES)]
    pub fact_type: Option<String>,
    /// A file that the fact is about. May be repeated.
    #[arg(long = "ref", value_name = "PATH:LINE")]
    pub refs: Vec<String>,
}

#[derive(clap::Subcommand, Debug)]
pub enum ThreatModelCommand {
    /// Write a draft of .chennai/threat-model.md from what the analyzer reports, for a person to
    /// edit. Uses no model and never overwrites a file.
    Init {
        /// Project path (directory, .atom file or binary).
        #[arg()]
        path: Option<PathBuf>,
        /// Source root directory.
        #[arg(long)]
        source: Option<String>,
        /// Override engine binary path.
        #[arg(long)]
        engine: Option<String>,
    },
}

/// How `chennai scan` prints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum PrintFormat {
    Text,
    Json,
}

/// How `chennai review` prints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ReviewFormat {
    Text,
    Json,
    Annotations,
}

/// What makes `chennai diff` fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum FailOn {
    New,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn several_paths_are_several_projects_and_no_command_is_taken_for_one() {
        let parsed = |line: &str| Args::try_parse_from(line.split(' ')).unwrap();
        let args = parsed("chennai a b c");
        assert_eq!((args.path, args.more.len(), args.command.is_none()), (Some("a".into()), 2, true));
        assert!(parsed("chennai a").more.is_empty());
        for command in Args::command().get_subcommands() {
            let name = command.get_name();
            let found = Args::try_parse_from(["chennai", name, "--help"]).unwrap_err();
            assert!(found.to_string().contains(&format!("chennai {name}")), "{name}: {found}");
        }
        assert!(parsed("chennai scan a").command.is_some());
        assert!(parsed("chennai --engine e scan a").command.is_some());
    }
}

#[derive(clap::Subcommand, Debug)]
pub enum FuzzCommand {
    /// List the functions and programs that are worth fuzzing. Nothing of the project runs.
    Targets {
        /// Project directory (default: cwd).
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Only those in files that changed since this revision.
        #[arg(long, value_name = "REV")]
        since: Option<String>,
        /// Do not analyze where untrusted input goes, which takes longer than the rest.
        #[arg(long, default_value_t = false)]
        no_analysis: bool,
        /// Slices that `atom reachables` made of this project, instead of an analysis.
        #[arg(long, value_name = "FILE", conflicts_with = "no_analysis")]
        slices: Option<PathBuf>,
        /// Path to the chennai-engine binary.
        #[arg(long)]
        engine: Option<String>,
        /// List all of them.
        #[arg(long, default_value_t = false)]
        all: bool,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Have models read the project and say what to fuzz: recon maps where the attacker's input comes in, and
    /// hunters name the places that they suspect, each with the input that would show it. Nothing runs.
    ///
    /// `prepare` makes cases of what they suspect, and `targets` lists those functions first. With --allow-fuzz
    /// and --accept-harness it goes on by itself: it writes the targets, runs them and has each result reviewed.
    Hunt {
        /// What you want to know, in your own words, such as "can a tenant of the service read files of others?".
        request: Option<String>,
        /// Project directory (default: cwd).
        #[arg(long, default_value = ".")]
        path: PathBuf,
        /// Who the attacker is: outsider, insider, or your own words.
        #[arg(long, value_name = "WHO")]
        attacker: Option<String>,
        /// The most areas, each with a hunter of its own.
        #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u8).range(1..=12))]
        hunters: u8,
        /// Go on with the best targets: write their harnesses, build and run them.
        #[arg(long, default_value_t = false, requires = "accept_harness")]
        allow_fuzz: bool,
        /// Let the harnesses that the model writes run without reading them first.
        #[arg(long, default_value_t = false, requires = "allow_fuzz")]
        accept_harness: bool,
        /// How many targets to go on with.
        #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u8).range(1..=50))]
        most: u8,
        /// Seconds to spend on the inputs of each target.
        #[arg(long, value_name = "SECONDS", default_value_t = 300, value_parser = clap::value_parser!(u64).range(1..=604_800))]
        time: u64,
        /// The container image, which is pulled when it is not there.
        #[arg(long, value_name = "IMAGE", requires = "allow_fuzz")]
        image: Option<String>,
        /// Do not analyze the code first.
        #[arg(long, default_value_t = false)]
        no_analysis: bool,
        /// Slices that `atom reachables` made of this project, instead of an analysis.
        #[arg(long, value_name = "FILE", conflicts_with = "no_analysis")]
        slices: Option<PathBuf>,
        /// Path to the chennai-engine binary.
        #[arg(long)]
        engine: Option<String>,
        #[command(flatten)]
        model: FuzzModel,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Write the harness of a target, with valid files and files with suspected defects. Nothing of the
    /// project runs without --allow-fuzz.
    ///
    /// With a key for a model, the model reads the code and writes them. Without one a template is used.
    Prepare {
        /// The name of a target or of its function, a place as file:line, or what to test in your own words.
        target: String,
        /// Project directory (default: cwd).
        #[arg(long, default_value = ".")]
        path: PathBuf,
        /// Ask no model, also when there is a key for one.
        #[arg(long, default_value_t = false)]
        template: bool,
        /// A program that reads a file, such as "build/tool --check {file}". The project is at
        /// /work/src in the container.
        #[arg(long, value_name = "COMMAND")]
        program: Option<String>,
        /// Shell commands that build the program.
        #[arg(long, value_name = "COMMANDS", requires = "program")]
        build: Option<String>,
        /// A folder of the project with valid files.
        #[arg(long, value_name = "DIR", requires = "program")]
        seed_dir: Option<String>,
        /// Show the model its last harness and why it was not built.
        #[arg(long, default_value_t = false, conflicts_with_all = ["template", "program"])]
        repair: bool,
        /// Build what the model wrote, and have it correct what does not build or refuses its own valid
        /// files. This runs it, and code of the project, before you read it, in a container without a
        /// network.
        #[arg(long, default_value_t = false, conflicts_with_all = ["template", "program"])]
        allow_fuzz: bool,
        /// The container image for that, which is pulled when it is not there.
        #[arg(long, value_name = "IMAGE", requires = "allow_fuzz")]
        image: Option<String>,
        /// Neither make an SBOM nor analyze the code first. The model then has only the text of the project.
        #[arg(long, default_value_t = false)]
        no_analysis: bool,
        /// Slices that `atom reachables` made of this project, instead of an analysis.
        #[arg(long, value_name = "FILE", conflicts_with = "no_analysis")]
        slices: Option<PathBuf>,
        /// Path to the chennai-engine binary.
        #[arg(long)]
        engine: Option<String>,
        /// Replace a target that a person wrote or changed.
        #[arg(long, default_value_t = false)]
        replace: bool,
        /// Who the attacker is: outsider, insider, or your own words. Runs of the target judge by it too.
        #[arg(long, value_name = "WHO")]
        attacker: Option<String>,
        #[command(flatten)]
        model: FuzzModel,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Fuzz a target: read the valid files, try the cases, change inputs until the time is up, and judge
    /// what fails.
    ///
    /// With a key for a model, a refuter then tries to disprove each confirmed result.
    Run {
        /// The target (default: the only one, or the first that is ready).
        target: Option<String>,
        /// Project directory (default: cwd).
        #[arg(long, default_value = ".")]
        path: PathBuf,
        /// Who the attacker is: outsider, insider, or your own words, such as "a tenant of the service". The
        /// review of each result judges by it.
        #[arg(long, value_name = "WHO")]
        attacker: Option<String>,
        #[command(flatten)]
        options: FuzzRun,
        #[command(flatten)]
        model: FuzzModel,
    },
    /// Go on with a run that was paused or broken off.
    Resume {
        /// The run or its target (default: the latest run).
        run: Option<String>,
        /// Project directory (default: cwd).
        #[arg(long, default_value = ".")]
        path: PathBuf,
        /// Who the attacker is: outsider, insider, or your own words, such as "a tenant of the service". The
        /// review of each result judges by it.
        #[arg(long, value_name = "WHO")]
        attacker: Option<String>,
        #[command(flatten)]
        options: FuzzRun,
        #[command(flatten)]
        model: FuzzModel,
    },
    /// Try one input again: that of a result, or a file. Ends with status 1 while it fails.
    Repeat {
        /// The id of a result, or with --target a file.
        what: String,
        /// Project directory (default: cwd).
        #[arg(long, default_value = ".")]
        path: PathBuf,
        /// The target that the file is for.
        #[arg(long)]
        target: Option<String>,
        /// How many new processes to try it in.
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=100))]
        times: u32,
        #[command(flatten)]
        options: FuzzRun,
    },
    /// Look for a smaller input that fails in the same way.
    Minimize {
        /// The id of a result.
        result: String,
        /// Seconds to look for.
        #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..=3600))]
        seconds: u64,
        /// Project directory (default: cwd).
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[command(flatten)]
        options: FuzzRun,
    },
    /// Have a model try to disprove confirmed results: whether the attacker can cause them, and whether the
    /// harness uses the code as the project does. Nothing runs.
    ///
    /// A run does this by itself when there is a key for a model. Use it for results that were not reviewed
    /// yet, or to judge by another attacker.
    Review {
        /// The ids of results (default: those of the latest run of each target that were not reviewed).
        results: Vec<String>,
        /// Project directory (default: cwd).
        #[arg(long, default_value = ".")]
        path: PathBuf,
        /// Who the attacker is: outsider, insider, or your own words (default: that of the run).
        #[arg(long, value_name = "WHO")]
        attacker: Option<String>,
        #[command(flatten)]
        model: FuzzModel,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// List the runs.
    List {
        /// Project directory (default: cwd).
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Show a run or a result (default: the latest run).
    Show {
        what: Option<String>,
        /// Project directory (default: cwd).
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Write up confirmed results for the maintainers of the code: cause, who can do it, a CVSS 4.0 score,
    /// the input with its harness, a repair and the credit. Nothing runs and nothing is sent.
    ///
    /// With a key for a model, the model reads the code and explains the cause and a repair.
    Advisory {
        /// The ids of results (default: the confirmed ones of the latest run of each target).
        results: Vec<String>,
        /// Project directory (default: cwd).
        #[arg(long, default_value = ".")]
        path: PathBuf,
        /// Who can hand in the input, which decides the score: network, for a service that takes it from
        /// anyone, or local, for a program that is given a file.
        #[arg(long, value_enum)]
        exposure: Option<chennai::fuzz::advisory::Exposure>,
        /// Who is named in the credit, before chennai and its version.
        #[arg(long, value_name = "NAME")]
        credit: Option<String>,
        /// The folder for the write-ups (default: .chen/fuzz/advisories).
        #[arg(long, value_name = "DIR")]
        to: Option<PathBuf>,
        /// Ask no model, also when there is a key for one.
        #[arg(long, default_value_t = false)]
        template: bool,
        #[command(flatten)]
        model: FuzzModel,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Have a run that goes on save what it has and end. `resume` goes on with it.
    Pause {
        run: Option<String>,
        #[arg(long, default_value = ".")]
        path: PathBuf,
    },
    /// Have a run that goes on judge what it has and end.
    Stop {
        run: Option<String>,
        #[arg(long, default_value = ".")]
        path: PathBuf,
    },
}

/// What the commands that run code of the project share.
#[derive(clap::Args, Debug)]
pub struct FuzzRun {
    /// Execute the code of the project, in a container without a network.
    #[arg(long, default_value_t = false)]
    pub allow_fuzz: bool,
    /// Run a harness that a model wrote or that was changed, without being asked. Read it first.
    #[arg(long, default_value_t = false)]
    pub accept_harness: bool,
    /// The container image to build and run in, which is pulled when it is not there. Without it an
    /// image that is there is used.
    #[arg(long, value_name = "IMAGE")]
    pub image: Option<String>,
    /// Seconds to spend on inputs.
    #[arg(long, value_name = "SECONDS", default_value_t = 300, value_parser = clap::value_parser!(u64).range(1..=604_800))]
    pub time: u64,
    /// Seconds to add to a run that is resumed.
    #[arg(long, value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..=604_800))]
    pub more_time: Option<u64>,
    /// The seed of the changes. The same seed gives the same inputs.
    #[arg(long)]
    pub seed: Option<u64>,
    /// Milliseconds that one input may take.
    #[arg(long, value_name = "MS", default_value_t = 2000, value_parser = clap::value_parser!(u64).range(50..=60_000))]
    pub input_timeout: u64,
    /// Megabytes of memory of the container.
    #[arg(long, value_name = "MB", default_value_t = 2048, value_parser = clap::value_parser!(u64).range(128..=65_536))]
    pub memory: u64,
    /// Megabytes that the copy of the source and the build may take.
    #[arg(long, value_name = "MB", default_value_t = 1024, value_parser = clap::value_parser!(u64).range(64..=65_536))]
    pub disk: u64,
    /// Leave out the fuzzer that the image or the project has.
    #[arg(long, default_value_t = false)]
    pub no_native: bool,
    /// A file to try as it is, beside the cases. Can be given more than once.
    #[arg(long, value_name = "FILE")]
    pub input: Vec<PathBuf>,
    /// Directory for a report of the run, beside what is kept in .chen/fuzz.
    #[arg(long, value_name = "DIR")]
    pub reports_dir: Option<PathBuf>,
    /// Also write these exports of the findings: sarif, vdr (CycloneDX), advisory and html.
    #[arg(long, value_enum, value_delimiter = ',')]
    pub export: Vec<ExportFormat>,
    /// End with status 1 if a confirmed result is at least this severe.
    #[arg(long, value_enum, value_name = "SEVERITY")]
    pub fail_on: Option<MinSeverity>,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

/// The model that writes a harness, reviews results and explains them.
#[derive(clap::Args, Debug)]
pub struct FuzzModel {
    /// The most weighted tokens the model may use. 400000 without it, and 1000000 from the effort high on.
    #[arg(long)]
    pub token_budget: Option<u64>,
    /// LLM provider to use (anthropic or openai).
    #[arg(long)]
    pub provider: Option<String>,
    /// LLM model name.
    #[arg(long)]
    pub model: Option<String>,
    /// API key for the LLM provider.
    #[arg(long)]
    pub api_key: Option<String>,
    /// Custom API base URL.
    #[arg(long)]
    pub base_url: Option<String>,
    /// Omit the `thinking` block from the request, for endpoints that do not know it.
    #[arg(long, default_value_t = false)]
    pub no_thinking: bool,
    /// Reasoning effort: low, medium, high, xhigh or max.
    #[arg(long)]
    pub effort: Option<String>,
}
