# Configuration

This page lists every setting of chennai: the config file, the options of `chennai` and `chennai-gui`, the environment variables, and the other files that hold settings.

For most settings a command-line option comes before an environment variable, which comes before the config file. The exceptions are said where the setting is listed. An environment variable that is set to nothing counts as not set.

## Where settings are kept

| Where | What it holds |
| --- | --- |
| `~/.config/chennai/config.toml` | Your settings, see [config file](#config-file) |
| `~/.config/chennai/gui.json` | What the desktop interface remembers, see [gui.json](#guijson) |
| `~/.config/chennai/sessions.json`, `tabs.json` | The recent and open projects, which [`chennai projects`](terminal.md#all-projects) lists, and the tabs of the desktop interface |
| `~/.config/chennai/rules.toml` | [Rules of your own](scan.md#rules-of-your-own), used by every scan and audit |
| `~/.config/chennai/agents/` | Your prompts for slash commands, and roles in `agents/roles/` |
| `~/.config/chennai/themes/` | Themes of your own, for [both](terminal.md#themes) [interfaces](desktop.md#themes) |
| `~/.config/chennai/running/` | A record of each terminal interface that runs in tmux or Rex, for [`chennai sessions`](terminals.md#interfaces-that-run) |
| `~/.config/chennai/state.key` | The key that seals what chennai keeps about projects and signs [facts that you share](memory.md#share-facts) |
| `~/.config/chennai/memory-trust.json` | The people whose [shared facts](memory.md#share-facts) are used |
| `.chennai/` and `.chen/` in a project | [Files of a project](#files-of-a-project) |

The folder is `.config/chennai` in your home folder on every system. `XDG_CONFIG_HOME` does not move it. The home folder is `HOME`, or `USERPROFILE` where `HOME` is not set.

## Config file

```toml
provider = "openai"
model = "deepseek-chat"
base_url = "https://api.deepseek.com"
effort = "high"
sandbox = "auto"
terminal = "ghostty"
theme = "auto"
work_dir = "~/chennai-work"
conversations = false

[limits]
workflows = 1
```

| Key | Values | Default | Option | Environment variable |
| --- | --- | --- | --- | --- |
| `provider` | `anthropic`, `openai` or `openai-compatible` | `anthropic` | `--provider` | `CHENNAI_PROVIDER` |
| `model` | the name of a model | `claude-opus-5-6` | `--model` | `CHENNAI_MODEL` |
| `base_url` | the address of the model's API. One for OpenAI's API that ends in a version, such as `/v1` or `/v4`, is used as it is, and others get `/v1` | that of the provider | `--base-url` | `CHENNAI_BASE_URL`, then `ANTHROPIC_BASE_URL` |
| `effort` | `low`, `medium`, `high`, `xhigh` or `max` | `medium` | `--effort` | none |
| `compaction_tokens` | a number of tokens | follows the context window of the model | none | none |
| `conversations` | `true` or `false` | `true` | `--no-conversations` | none |
| `work_dir` | a folder, absolute or starting with `~/` | none | `--work-dir` | `CHENNAI_WORK_DIR` |
| `sandbox` | `off`, `auto` or `require` | `off` | `--sandbox` | `CHENNAI_SANDBOX` |
| `terminal` | `auto`, `ghostty`, `rex`, `tmux` or `off` | `auto` | `--terminal` | `CHENNAI_TERMINAL` |
| `theme` | `auto`, `dark`, `light`, `no-color`, `16-color`, `ghostty` or the name of a [theme](terminal.md#themes) | `auto` | `--theme` | `NO_COLOR` |
| `memory_store` | `files` or `git-notes`: where [facts about a project](memory.md) are kept. With another value it is `files`, and chennai says so | `files` | none | `CHENNAI_MEMORY_STORE` |
| `rescan` | `ask` or `on-save`: whether the terminal interface analyzes the code again after a file was saved | `ask` | none | none |
| `links` | `auto` or `off` | `auto` | none | none |
| `progress` | `auto` or `off` | `auto` | none | none |

The provider has one more rule. When neither `--provider` nor `CHENNAI_PROVIDER` names one and `ANTHROPIC_AUTH_TOKEN` or `ANTHROPIC_BASE_URL` is set, the provider is `anthropic`, whatever the file says. A name that is none of the three counts as `anthropic`.

The variables with which Claude Code is set up for another endpoint work for chennai too. When `ANTHROPIC_BASE_URL` is the address in use and nothing names a model, chennai uses the one of `ANTHROPIC_DEFAULT_OPUS_MODEL`. A name may end in `[1m]`, which stands for a context window of a million tokens: chennai then summarizes a conversation much later, and leaves the ending out of its requests.

`compaction_tokens` sets the size at which a long conversation with a model is replaced by a summary. [Work folders](project-files.md#read-only-projects-and-work-folders) says what `work_dir` does, [the sandbox](sandbox.md#turning-it-on) what `sandbox` does, and [Ghostty, Rex and tmux](terminals.md) what `terminal` does. `links` turns the [links on file places](terminals.md#links-on-file-places) off, and `progress` the [progress bar, window title and tmux status](terminals.md#progress-window-title-and-tmux-status).

The file holds no API key: set the key in the environment or pass `--api-key`. Keys that chennai does not know are ignored. Without `--sandbox`, chennai does not start when the file is not valid TOML. When one of `provider`, `model`, `base_url`, `effort`, `compaction_tokens`, `conversations` or `work_dir` has a value of the wrong type, none of these is taken from the file. The settings page of the desktop interface says what is wrong with such a file.

The [desktop interface](desktop.md#settings) has a page that changes the file and keeps its comments, and `chennai setup terminal` writes `terminal`.

## Limits for several projects

The `[limits]` table says how much the interfaces do at once, over all open projects. Every value is at least 1, and there is no option or environment variable for any of them.

| Key | Default | What it limits |
| --- | --- | --- |
| `conversations_at_once` | 4 | Questions to the agent that are answered at once. The others wait |
| `model_calls` | 4 | Calls to the model at once, of all conversations and workflows |
| `workflows` | 2 | Workflows at once. The others wait |
| `analyzers` | 1, and 2 from 32 GB on | Analyzers and atom builds at once |
| `engines` | 4 | Engines that are open at once |
| `engine_memory_percent` | 25 | The part of the memory, in percent from 1 to 100, that the engines may hold together |

A conversation that waits for its turn begins when another one ends, in the order in which the questions were asked, and can be withdrawn before that. A run holds a place of the model only while one call is answered, so conversations and their sub-agents cannot keep each other waiting for ever. The key `conversations` outside this table is another setting: whether conversations are kept.

## Options

These are the options of `chennai [path]`. `--sandbox` and `--work-dir` also work with every subcommand.

| Option | Default | Description |
| --- | --- | --- |
| `--engine PATH` | found by itself | Path to the chennai-engine binary (atom mode only) |
| `--source PATH` | the project folder | Source root for an atom or a binary |
| `--theme NAME` | `auto` | `auto`, `dark`, `light`, `no-color`, `16-color`, `ghostty` or the name of a [theme](terminal.md#themes) |
| `--terminal NAME` | `auto` | `auto`, `ghostty`, `rex`, `tmux` or `off` ([Ghostty, Rex and tmux](terminals.md)) |
| `--ask TEXT` | none | Ask a question without the interface and print the answer |
| `--json` | off | Print a JSON document on stdout (with `--ask` or `--orchestrate`) |
| `--schema v1` or `v2` | `v2` | Shape of the `--json` document |
| `--orchestrate` | off | [Orchestrate](audit.md#orchestrated-audits) a broad audit |
| `--max-subagents N` | 8 | Hard cap on sub-agents per orchestrated run |
| `--turn-budget N` | 80 | Advisory total turn budget: warns the coordinator and blocks nothing |
| `--token-budget N` | 256000 | Advisory total token budget. `audit` enforces its own, which is 2000000 by default |
| `--provider NAME` | `anthropic` | Provider of the model |
| `--model NAME` | `claude-opus-5-6` | Name of the model |
| `--api-key KEY` | from the environment | API key of the provider |
| `--base-url URL` | none | Address of the API, for compatible endpoints |
| `--effort LEVEL` | `medium` | Reasoning effort: `low`, `medium`, `high`, `xhigh` or `max`. Not every model accepts each, and a compatible endpoint that refuses it is asked without it. From `high` on, a model other than Claude may write up to 128,000 tokens a reply, because its thinking counts as output |
| `--no-thinking` | off | Leave the thinking block out of the request to a Claude model, tell another model on an Anthropic-compatible endpoint not to think, or send the effort `none` to an OpenAI-compatible one |
| `--role-model ROLE=MODEL` | none | Model of one role (repeatable) |
| `--role-effort ROLE=EFFORT` | none | Effort of one role (repeatable) |
| `--system-prompt PATH` | none | A file whose text replaces the built-in system prompt |
| `--reports-dir PATH` | `.chen/chennai-reports`, and `files/<name>-<hash>` in it for a single program or package | Folder for reports and BOM files |
| `--work-dir PATH` | none | Keep what chennai makes outside of the project ([work folders](project-files.md#read-only-projects-and-work-folders)) |
| `--sandbox MODE` | `off` | Run analyzers and other programs in a [sandbox](sandbox.md): `off`, `auto` or `require` |
| `--export LIST` | none | In runs without the interface, also write `html`, `sarif`, `vdr` or `advisory` files |
| `--min-severity LEVEL` | none | Leave lower severities out of the Markdown reports and exports |
| `--allow-fuzz` | off | Let the agent write fuzz targets and [run them](fuzzing.md) in containers. This executes code of the project, and no setting or variable can turn it on |
| `--no-conversations` | off | Do not keep questions and answers below `.chen` |
| `--debug` | off | Log tool calls to `.chen/chennai-debug-logs/` |

The default model, Claude Opus 5.6, needs 30-day data retention. An organization with zero data
retention gets an error 400 from it and can use `--model claude-opus-5-5`. The model can also decline
a security question; chennai then says so instead of reporting an empty result.

### Options of `chennai-gui`

`chennai gui [path]` starts `chennai-gui` and passes the options on. `chennai-gui` can also be started by itself.

| Option | What it does |
| --- | --- |
| `--engine`, `--sandbox`, `--work-dir`, `--system-prompt`, `--debug` | As for `chennai` |
| `--source`, `--reports-dir` | As for `chennai`, for the project named on the command line only |
| `--provider`, `--model`, `--api-key`, `--base-url`, `--effort`, `--no-thinking` | The model, as for `chennai` |
| `--orchestrate`, `--role-model`, `--role-effort`, `--max-subagents`, `--turn-budget`, `--token-budget` | Orchestration, as for `chennai` |
| `--min-severity`, `--export` | Reports and exports, as for `chennai` |
| `--allow-fuzz` | As for `chennai`. The page Fuzz asks by itself and does not need it |
| `--theme NAME` | `light`, `dark`, `system`, `ghostty` or the name of a theme. It is remembered in `gui.json`. Without it, what was chosen in the window counts, then `theme` of config.toml |
| `--terminal NAME` | `auto`, `ghostty`, `rex`, `tmux` or `off` ([Ghostty, Rex and tmux](terminals.md#in-the-desktop-interface)) |

`chennai gui` takes one project. It refuses `--ask`, `--json`, `--schema`, `--no-conversations` and the themes `no-color` and `16-color`, and hands `--api-key` over in the environment.

### Options of the subcommands

`chennai <command> --help` lists the options of each command.

| Command | Where it is described |
| --- | --- |
| `chennai scan`, `doctor`, `analyze`, `surface`, `explain`, `test-rules` | [Scanning](scan.md) |
| `chennai triage` | [Triage](triage.md) |
| `chennai audit`, `patch`, `threat-model` | [Audits](audit.md) |
| `chennai fuzz` | [Fuzzing](fuzzing.md) |
| `chennai report`, `diff` | [Reports and exports](reports.md) |
| `chennai session` | [Project files](project-files.md#cleaning-up-chennai-session) |
| `chennai memory` | [What chennai remembers](memory.md) |
| `chennai projects` | [All projects](terminal.md#all-projects). `--json` prints the list, `forget <folder>` takes one off |
| `chennai sessions`, `workspace` | [Ghostty, Rex and tmux](terminals.md#interfaces-that-run) |
| `chennai gui` | [The desktop interface](desktop.md). Its own options are `--source`, `--engine` and `--reports-dir` |
| `chennai setup` | [Installing](install.md#chennai-setup), [your coding agent](agents.md) and [Ghostty, Rex and tmux](terminals.md#setting-it-up) |
| `chennai mcp` | [Your coding agent](agents.md) |
| `chennai lsp` | [Editors](editors.md) |
| `chennai completions`, `man` | [Installing](install.md#shell-completions-and-manual-pages) |
| `chennai dump-system-prompt` | [The agent](agent.md#chennai-dump-system-prompt) |

## Environment variables

### The model

| Variable | What it does |
| --- | --- |
| `ANTHROPIC_API_KEY` | Key for the anthropic provider |
| `ANTHROPIC_AUTH_TOKEN` | Used when `ANTHROPIC_API_KEY` is not set, as Claude Code and compatible gateways set it. It also selects the anthropic provider |
| `ANTHROPIC_BASE_URL` | Address of the Anthropic API, when `CHENNAI_BASE_URL` is not set. It also selects the anthropic provider |
| `ANTHROPIC_DEFAULT_OPUS_MODEL` | The model, when `ANTHROPIC_BASE_URL` is in use and no model is named |
| `OPENAI_API_KEY` | Key for the openai provider |
| `CHENNAI_PROVIDER` | Same as `--provider` |
| `CHENNAI_MODEL` | Same as `--model` |
| `CHENNAI_BASE_URL` | Same as `--base-url` |
| `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY` | The proxy for calls to the model, and the hosts that are reached without it. The lower case names work too. Containers that run tests get none of them |

### Audits

| Variable | What it does |
| --- | --- |
| `CHENNAI_ORCHESTRATE` | `1`, `true`, `yes` or `on` turns orchestration on, as `--orchestrate` does |
| `CHENNAI_MAX_SUBAGENTS` | Same as `--max-subagents` |
| `CHENNAI_TURN_BUDGET` | Same as `--turn-budget` |
| `CHENNAI_TOKEN_BUDGET` | Same as `--token-budget` |

### Where chennai keeps things

| Variable | What it does |
| --- | --- |
| `CHENNAI_WORK_DIR` | Same as `--work-dir` |
| `CHENNAI_STATE_KEY_FILE` | The file that holds the key for sealing state, see [audit options](audit.md#audit-options) |
| `CHENNAI_MEMORY_STORE` | `files` or `git-notes`, before `memory_store` of the config file ([facts about a project](memory.md)) |
| `CHENNAI_CACHE_DIR` | The cache folder, for what can be made again: the jars of the engine, the caches of atom for each project, the Go build cache of the sandbox and the state of read-only projects. The default is that of the system, such as `~/.cache/chennai` |
| `XDG_CACHE_HOME`, `XDG_DATA_HOME` | On Linux, move the cache folder and the data folder (archives of `chennai session`, the plugin of `chennai setup agents`) |
| `LOCALAPPDATA` | On Windows, holds the cache and data folders |
| `TMPDIR`, `TEMP`, `TMP` | The temp folder of the system. chennai gives the programs that it starts a folder of its own where it needs to |
| `HOME`, `USERPROFILE` | The home folder |

### The engine and Java

| Variable | What it does |
| --- | --- |
| `CHENNAI_ENGINE` | Path to the engine, in place of the one that is found. The launcher of the npm package sets it to the engine of its package, over your value |
| `CHENNAI_JAVA_HOME` | Home of the Java (23 or newer) that the native engine uses for REPL queries. Otherwise it tries `JAVA_HOME`, `JDK_HOME`, `java` on `PATH` and the usual install folders |
| `JAVA_HOME`, `JDK_HOME` | Where Java is looked for. `JAVA_HOME` also runs a kosi jar and the Java version of atom |
| `CHENNAI_JAVA_OPTS` | Extra options for the engine's Java process, such as `-Xmx8g` |
| `CHENNAI_ENGINE_LIB` | Folder of the engine's jars (a stage's `lib`), in place of the copy that the native engine unpacks |

### Analyzers and their toolchains

| Variable | What it does |
| --- | --- |
| `CDXGEN_CMD` | Path to cdxgen |
| `CDX_AUDIT_CMD` | Path to cdx-audit, which comes with cdxgen |
| `DEPSCAN_CMD` | Path to [dep-scan](sbom.md#vulnerabilities-memory-safety-and-post-quantum-cryptography) |
| `VDB_HOME` | The folder of dep-scan's vulnerability database, when it is not the one that dep-scan chooses itself |
| `ATOM_CMD` | Path to atom, such as `/path/to/atom/atom.sh` |
| `ATOM_JAVA_HOME` | Java for the Java version of atom, before `JAVA_HOME`. atom uses that version on a system that it has no native program for |
| `ATOM_JVM_ARGS` | Passed on to atom, also inside the sandbox |
| `RUSI_CMD`, `GOLEM_CMD`, `KOSI_CMD`, `DOSAI_CMD`, `BLINT_CMD` | Path to that analyzer, in place of the one on `PATH`. `KOSI_CMD` may name a jar |
| `PHP_PARSER_BIN` | The `php-parse` that atom uses instead of that of atom-parsetools |
| `RUSTUP_TOOLCHAIN` | The Rust toolchain for rusi. When it is not set, chennai uses the active one of your own folder, not one that the project names |
| `PATH` | Where programs are looked for. Folders inside the analyzed project are left out |

### The sandbox

| Variable | What it does |
| --- | --- |
| `CHENNAI_SANDBOX` | `off`, `auto` or `require`, as `--sandbox` |
| `SAFER_EXEC_RT_CMD` | Path to `safer-exec-rt`, the engine of the [sandbox](sandbox.md), in place of the installed one |
| `SAFER_EXEC_CMD` | No longer used. chennai says so when it is set |

A sandboxed program may read the toolchains where these point, so that it finds them: `RUSTUP_HOME`, `CARGO_HOME`, `DOTNET_ROOT`, `NUGET_PACKAGES`, `PHPRC`, `PHP_INI_SCAN_DIR`, `GIT_CONFIG_GLOBAL` and `XDG_CONFIG_HOME` (for the settings of git). chennai asks `go env` for `GOROOT`, `GOPATH`, `GOMODCACHE` and `GOFLAGS`. `DOTNET_SYSTEM_GLOBALIZATION_INVARIANT` is passed on to .NET, `GOCACHE` is where Go builds unless chennai has to move it, and what you set in `JAVA_TOOL_OPTIONS` is kept after the options that chennai adds.

### The interfaces

| Variable | What it does |
| --- | --- |
| `NO_COLOR` | Set to anything but nothing, and without `--theme`, the terminal interface has no colors. `TERM=dumb` does the same |
| `COLORTERM`, `TERM` | How many colors the terminal shows |
| `COLORFGBG` | The colors of the terminal, as some terminals set them. The `auto` theme reads it when the terminal does not answer what its background is |
| `VISUAL`, `EDITOR` | The editor that opens the place of a finding, and whose URL scheme the [links](terminals.md#links-on-file-places) take. `VISUAL` comes first |
| `LC_ALL`, `LC_CTYPE`, `LANG` | On Linux, a locale without UTF-8 is replaced by `C.UTF-8` for the engine, atom and kosi |
| `DISPLAY`, `WAYLAND_DISPLAY`, `WAYLAND_SOCKET` | On Linux, whether there is a screen for the desktop interface |
| `SHELL` | The shell that the desktop interface asks for its environment |
| `XDG_CONFIG_HOME`, `GHOSTTY_RESOURCES_DIR` | Where the desktop interface looks for Ghostty's settings and themes |
| `XDG_CONFIG_HOME`, `CODEX_HOME` | Where `chennai setup agents` finds the settings of OpenCode and Codex |

A desktop interface that was started from the Finder or a desktop entry has a short environment. It then asks your login shell once, takes its `PATH`, and takes these when it has none of its own: `JAVA_HOME`, `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `ANTHROPIC_BASE_URL`, `ANTHROPIC_DEFAULT_OPUS_MODEL`, `OPENAI_API_KEY`, `CHENNAI_PROVIDER`, `CHENNAI_MODEL`, `CHENNAI_BASE_URL` and `CHENNAI_TERMINAL`. Other variables that only your shell sets do not reach it.

### Ghostty, Rex and tmux

| Variable | What it does |
| --- | --- |
| `CHENNAI_TERMINAL` | `auto`, `ghostty`, `rex`, `tmux` or `off`, as `--terminal` |
| `REX_BIN_DIR` | Folder that holds the `rex` program, looked at before `PATH` |
| `TERM_PROGRAM`, `REX_BLOCK`, `GHOSTTY_SURFACE_ID`, `TMUX`, `TMUX_PANE` | Set by the terminals. chennai reads them to see which one it runs in |
| `SSH_CONNECTION`, `SSH_TTY` | Set by SSH. chennai then does not open Ghostty or Rex, and writes its [links](terminals.md#links-on-file-places) without the URL scheme of an editor |
| `TERM_PROGRAM_VERSION`, `WT_SESSION`, `ConEmuANSI`, `VTE_VERSION`, `KITTY_WINDOW_ID`, `LC_TERMINAL` | Set by the terminals. chennai reads them to see whether [links](terminals.md#links-on-file-places) and a [progress bar](terminals.md#progress-window-title-and-tmux-status) can be written |
| `STY`, `ZELLIJ`, `ALACRITTY_WINDOW_ID`, `KONSOLE_VERSION` | Set by GNU screen, Zellij, Alacritty and Konsole. chennai then writes no progress bar |

### The npm launcher

The `chennai` of the npm package is a small program that starts the native one. These variables are its own.

| Variable | What it does |
| --- | --- |
| `CHENNAI_DEBUG` | Set to anything to see where the launcher looks for the programs |
| `CHENNAI_CWD` | The folder to start chennai in |
| `CHENNAI_TIMEOUT` | Milliseconds after which the launcher ends the run |
| `GLOBAL_NODE_MODULES_PATH`, `npm_config_prefix`, `PREFIX` | More places where the launcher looks for the platform packages |

## gui.json

The desktop interface writes `~/.config/chennai/gui.json` itself. A file that it cannot read as settings is kept as `gui.json.damaged` beside the new one, and a file that is read only is left as it is.

| Key | Values | Default | What it holds |
| --- | --- | --- | --- |
| `theme` | `system`, `light` or `dark` | `system` | Light or dark for the window's own theme |
| `scheme` | the name of a theme, `ghostty` or empty | empty | A colour theme. Empty means the window's own, which `theme` chooses |
| `theme_chosen` | `true` or `false` | `false` | Whether a theme was chosen. Until then `theme` of config.toml counts |
| `code_size` | 9 to 24, or 0 | 0, which is 13 | The size of the text of code |
| `wrap` | `true` or `false` | `false` | Whether long lines of code wrap |
| `width`, `height` | numbers | 1200 by 760 | The size of the window. A size below 860 by 560 is not used |
| `section` | the name of a section | the first one | The section that was open last |
| `recent` | a list of folders | empty | Projects. The list is now kept in `sessions.json`, and what is found here is added to it |
| `export_folder` | a folder | the downloads folder | Where the last export was saved |
| `notifications` | `on` or `off` | `on` | [Notifications](desktop.md#notifications) of the system while the window is not in front |

## Files of a project

A project can set a little for its own analysis. It cannot choose the model, the key, the terminal or the work folder.

| File in the project | What it sets |
| --- | --- |
| `.chennai/config.toml` | The key `sandbox` only, and it can only make the mode stricter, also than `--sandbox` |
| `.chennai/threat-model.md`, or `.oss-scanner/threat_model.md` | The [threat model](audit.md#checking-the-findings) |
| `.chennai/rules.toml` | [Rules](scan.md#rules-of-your-own), used only when `--rules` names the file |
| `.chen/agents/orchestrate.toml` | `max_subagents`, `turn_budget` and `token_budget`, which can only lower yours, `roles` (which roles may be used) and `orchestrator_prompt` (a file inside the project) |
| `.chen/agents/roles/*.md` | Roles of the project. They cannot choose a model or raise the effort, and they cannot replace the refuter |

When `roles` in `orchestrate.toml` leaves out roles, an orchestrated audit says which ones when it starts, and its report lists them under what was not assessed and does not count as complete.
