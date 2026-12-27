# Configuration

Settings come from command-line flags, environment variables and the file `~/.config/chennai/config.toml`. Flags take precedence over environment variables, which take precedence over the file.

## Config file

```toml
provider = "openai"
model = "deepseek-chat"
base_url = "https://api.deepseek.com"
effort = "high"
sandbox = "auto"
conversations = false

[limits]
workflows = 1
```

The [desktop interface](desktop.md#settings) has a page that changes the file and keeps its comments.

The file holds `provider`, `model`, `base_url`, `effort`, `compaction_tokens`, `conversations`, `sandbox` and the `[limits]` table. It holds no API key: set the key in the environment or pass `--api-key`. `compaction_tokens` sets the size at which a long conversation with a model is replaced by a summary.

## Limits for several projects

The `[limits]` table says how much the interfaces do at once, over all open projects. Every value is at least 1.

| Key                     | Default                    | What it limits                                                        |
| ----------------------- | -------------------------- | --------------------------------------------------------------------- |
| `conversations_at_once` | 4                          | Questions to the agent that are answered at once. The others wait     |
| `model_calls`           | 4                          | Calls to the model at once, of all conversations and workflows        |
| `workflows`             | 2                          | Workflows at once. The others wait                                    |
| `analyzers`             | 1, and 2 from 32 GB on     | Analyzers and atom builds at once                                     |
| `engines`               | 4                          | Engines that are open at once                                         |
| `engine_memory_percent` | 25                         | The part of the memory that the engines may hold together             |

A conversation that waits for its turn begins when another one ends, in the order in which the questions were asked, and can be withdrawn before that. A run holds a place of the model only while one call is answered, so conversations and their sub-agents cannot keep each other waiting for ever. The key `conversations` outside this table is another setting: whether conversations are kept.

## Options

| Option                 | Default               | Description                                                         |
| ---------------------- | --------------------- | ------------------------------------------------------------------- |
| `--engine PATH`        | auto                  | Path to the chennai-engine binary (atom mode only)                  |
| `--theme NAME`         | by the terminal       | `dark`, `light`, `no-color` or `16-color` ([themes](terminal.md#themes))     |
| `--source PATH`        | project dir           | Project source root for file resolution                             |
| `--ask TEXT`           | none                  | Headless mode: ask a question and print the answer                  |
| `--json`               | false                 | Print a JSON document on stdout (with `--ask`/`--orchestrate`)      |
| `--schema v1/v2`       | v2                    | Shape of the `--json` document                                      |
| `--orchestrate`        | false                 | [Orchestrate](audit.md#orchestrated-audits) a broad audit           |
| `--max-subagents N`    | 8                     | Hard cap on sub-agents per orchestrated run (guarantees termination) |
| `--turn-budget N`      | 80                    | Advisory total turn budget; warns the coordinator, never blocks     |
| `--token-budget N`     | 256000                | Advisory total token budget; `audit` enforces it, default 2000000   |
| `--provider STR`       | anthropic             | LLM provider (anthropic, openai or openai-compatible)                                  |
| `--model STR`          | claude-opus-5-6       | LLM model name                                                      |
| `--role-model R=M`     | none                  | Model of one role (repeatable)                                      |
| `--role-effort R=E`    | none                  | Effort of one role (repeatable)                                     |
| `--api-key STR`        | env var               | API key for the LLM provider                                        |
| `--base-url STR`       | none                  | Custom API base URL for OpenAI-compatible endpoints                 |
| `--reports-dir PATH`   | .chen/chennai-reports | Directory for markdown reports and BOM files                        |
| `--work-dir PATH`      | none                  | Keep what chennai makes outside of the project ([work folders](project-files.md#read-only-projects-and-work-folders)) |
| `--sandbox MODE`       | off                   | Run analyzers and other programs in a sandbox (off, auto, require; [sandbox](sandbox.md)) |
| `--system-prompt PATH` | none                  | Path to a custom system prompt file (overrides the built-in prompt) |
| `--no-thinking`        | false                 | Omit thinking blocks from the LLM request                           |
| `--effort STR`         | medium                | Reasoning effort (low, medium, high, xhigh, max; not every model accepts each) |
| `--resume`             | false                 | Resume interrupted audit: skip completed stages, restore findings     |
| `--since REVISION`     | none                  | Audit only what changed since the merge base with this revision       |
| `--include-low-value`  | false                 | Include findings that are not asserted in report.md                 |
| `--evidence PATH`      | none                  | Saved BOMs or a dep-scan scan directory for `audit` (repeatable)     |
| `--debug`              | false                 | Log tool calls to `.chen/chennai-debug-logs/`                       |
| `--no-conversations`   | false                 | Do not keep questions and answers below `.chen`                     |
| `--export LIST`        | none                  | Also write `html`, `sarif`, `vdr` or `advisory` files               |
| `--min-severity STR`   | none                  | Leave lower severities out of the Markdown reports and exports      |

The default model, Claude Opus 5.6, needs 30-day data retention. An organization with zero data
retention gets an error 400 from it and can use `--model claude-opus-5-5`. The model can also decline
a security question; chennai then says so instead of reporting an empty result.

`chennai <command> --help` lists the options of each command.

## Environment variables

- `CHENNAI_ENGINE`: Path to the engine binary. Overrides auto-detection.
- `CHENNAI_WORK_DIR`: Work folder. Same as `--work-dir`.
- `ANTHROPIC_API_KEY`: API key for Anthropic provider.
- `ANTHROPIC_AUTH_TOKEN`: Alternate Anthropic key (as set by Claude Code and Anthropic-compatible gateways). Used when `ANTHROPIC_API_KEY` is unset.
- `ANTHROPIC_BASE_URL`: Anthropic API base URL. Honored for the anthropic provider when `CHENNAI_BASE_URL` is unset.
- `OPENAI_API_KEY`: API key for OpenAI-compatible providers.
- `CHENNAI_PROVIDER`: LLM provider (`anthropic` or `openai`). Same as `--provider`.
- `CHENNAI_MODEL`: LLM model name. Same as `--model`.
- `CHENNAI_BASE_URL`: Custom API base URL for OpenAI-compatible endpoints. Same as `--base-url`.
- `CHENNAI_MAX_SUBAGENTS`: Hard cap on sub-agents per orchestrated run. Same as `--max-subagents`.
- `CHENNAI_TURN_BUDGET`: Advisory total turn budget. Same as `--turn-budget`.
- `CHENNAI_TOKEN_BUDGET`: Total token budget. Same as `--token-budget`.
- `CDXGEN_CMD`: Path to the cdxgen binary.
- `CDX_AUDIT_CMD`: Path to the cdx-audit binary, which comes with cdxgen.
- `ATOM_CMD`: Path to the atom CLI binary (e.g. `/path/to/atom/atom.sh`).
- `RUSI_CMD`, `GOLEM_CMD`, `KOSI_CMD`, `DOSAI_CMD`, `BLINT_CMD`: Path to the binary of that analyzer. Overrides PATH lookup. `KOSI_CMD` may also name a jar.
- `VISUAL`, `EDITOR`: The editor that opens the place of a finding.
- `NO_COLOR`: Set to any value for a terminal interface without colors.
- `CHENNAI_SANDBOX`: `off`, `auto` or `require`. Same as `--sandbox`.
- `SAFER_EXEC_RT_CMD`: Path to `safer-exec-rt`, the engine of the [sandbox](sandbox.md), when another one than the installed one is wanted. It replaces `SAFER_EXEC_CMD`.
- `CHENNAI_DEBUG`: Set to any value to enable resolver diagnostics.
- `CHENNAI_JAVA_HOME`: Java 23+ home the native engine uses for REPL queries. Otherwise it tries `JAVA_HOME`, `JDK_HOME`, `java` on PATH and the usual install folders.
- `CHENNAI_JAVA_OPTS`: Extra JVM options for that Java process, such as `-Xmx8g`.
- `CHENNAI_ENGINE_LIB`: Folder of engine jars (a stage's `lib`) for that Java process, instead of the copy the native engine unpacks.
- `CHENNAI_CACHE_DIR`: Where the native engine unpacks its jars and the sandbox keeps the Go build cache (default: the platform's cache folder, such as `~/.cache/chennai`).

- `CHENNAI_ORCHESTRATE`: `1`, `true`, `yes` or `on` turns orchestration on. Same as `--orchestrate`.
- `CHENNAI_STATE_KEY_FILE`: the file that holds the key for sealing the state of an audit, see [audit options](audit.md#audit-options).
