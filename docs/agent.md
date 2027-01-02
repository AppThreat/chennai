# The agent, its tools and MCP

The agent is optional. It works with Anthropic and OpenAI compatible providers and takes its grounds from an atom, the static slices of a language analyzer or the metadata of a binary. It can run queries, follow data flows, run graph algorithms, read source files and search code, and each analyzer has its own tools and system prompt. It writes its answer in the output panel. To start one, set the key of a model as [configuration](configuration.md) describes and type a question into the REPL.

When an API key is configured (via environment variable or config file), the slash commands activate. These are entered in the REPL panel like any other command.

## Slash commands

| Command            | Purpose                                                                                                                                             |
| ------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/security-review` | Reachability-grounded vulnerability analysis. Finds source-to-sink taint paths, ranks findings, and produces a markdown report. Uses `high` effort. |
| `/code-review`     | Review code changes (diff or methods) for correctness and security. Uses `medium` effort.                                                           |
| `/explain`         | Natural-language explanation of a method, data-flow, or code structure. Uses `medium` effort.                                                       |
| `/trace`           | Prove or disprove a taint path between a given source and sink. Uses `high` effort.                                                                 |
| `/help`            | List available slash commands.                                                                                                                      |

Free text input (without a slash) is also routed to the agent for ad hoc questions.

| Command | Purpose |
| --- | --- |
| `/audit [objective]`, `/orchestrate [objective]` | Run an [orchestrated audit](audit.md#orchestrated-audits) |
| `/clear` | Clear the transcript, the token counts and the REPL history, keeping the analysis |

## Agent tools

The agent's available tools depend on the analysis mode. These are the same tools a human can run with `:tool` (see below).

`analysis_help` explains the analysis of the project to the model: which question to ask first, what the fields and tags of the slices mean, how to judge a path, what to look for at each kind of dangerous call, and how to find a check of access that is missing, which no data flow shows. When an agent reads and searches text for a while although the analysis could answer, chennai adds a hint to the answer of its last call, at most twice in a conversation.

Atom mode (24 tools): analysis_help, atom_traversal_docs, atom_summary, atom_query, atom_dsl_eval, atom_flows, atom_flows_through, atom_callsites, atom_callgraph, atom_controlflow, atom_reaches, atom_trace_back, atom_access_map, atom_detail, atom_algorithms, atom_package_uses, project_memory, bom_query, evidence_query, ripgrep, read_file, git_diff, git_log, git_show.

Rust mode (16 tools): analysis_help, rusi_endpoints, rusi_summary, rusi_query, rusi_callgraph, rusi_flows, rusi_detail, rusi_crypto, project_memory, bom_query, evidence_query, ripgrep, read_file, git_diff, git_log, git_show.

Go mode: analysis_help, golem_summary, golem_query, golem_callgraph, golem_flows, golem_sources, golem_sinks, golem_endpoints, golem_crypto, golem_detail, plus the shared tools (project_memory, bom_query, evidence_query, ripgrep, read_file, git_diff, git_log, git_show).

Kotlin mode: kosi_summary, kosi_query, kosi_callgraph, kosi_flows, kosi_sources, kosi_sinks, kosi_endpoints, kosi_crypto, kosi_detail, plus the shared tools.

.NET mode: dosai_summary, dosai_query, dosai_callgraph, dosai_flows, dosai_endpoints, dosai_trace, dosai_detail, plus the shared tools.

Binaries, APK and IPA (blint): blint_summary, blint_symbols, blint_strings, blint_capabilities, blint_behaviours, blint_findings, blint_components, blint_callgraph, blint_disassembly, plus the shared tools. When an atom is also present, blint tools are offered alongside the atom toolset.

Agent only (a target without structured analysis): project_memory, bom_query, evidence_query, ripgrep, read_file, git_diff, git_log, git_show.

The agent uses the streaming API of the configured provider and renders thinking blocks, text deltas, and tool calls in real time. Tool results are truncated to 48 KiB to stay within model token limits. When the agent produces flow results they are automatically installed into the flow view for interactive exploration.

`project_memory` reads and writes [facts about the project](memory.md). When they are kept in git notes, the agent also sees those of people whom you trust, in a block of their own and marked as hints. It writes private facts only.

Agent reports can be saved to markdown with Ctrl+S. Reports include the full transcript, token usage, and any generated data-flow paths or analysis results.

## Explaining a data flow

[The desktop interface](desktop.md#explore) (`E`) and [the terminal interface](terminal.md#output-panel) (`e`) explain the chosen data flow, and the desktop interface also a method of a call graph. The diagram, the notes and the related flows need no model.

An explanation in prose is one request to the configured model, without tools. It is only sent when you press `r` or the button for it, never by opening the explanation or by moving through the list, so it uses no tokens unasked. The request has the steps of the flow, or the method with up to 20 callers and 20 calls, and at most 12 KiB of code from the lines around them. Secrets that chennai recognises are removed first, and the text of the project is marked as untrusted. The request counts as the others do in the usage of the model.

The answer is kept for the flow and the model until chennai ends, and is not written to disk. Choosing another flow, closing the explanation or stopping it gives up a request that is on its way. The model is told not to rate or dismiss anything, and to keep apart what the analysis shows and what it infers. The answer can still be wrong.

## Investigating several data flows

`i` in the list of data flows of [the desktop interface](desktop.md#explore) and [the terminal interface](terminal.md#output-panel) gives the ticked flows, or the chosen one, to the agent as one task. The agent is asked for a verdict on each flow, with the line that shows it, and for what the flows have in common, such as a missing check that would settle several of them.

The question has the steps of the flows, up to 48 KiB in all and 40 steps of each. When not all flows fit, the question and the conversation say how many are left out. Secrets that chennai recognises are removed first, and the text is marked as untrusted text of the project. The verdicts dismiss nothing: read them, and dismiss flows yourself.

## Running tools directly (`:tool`)

Every agent tool can also be run by hand from the REPL, with no API key and no call to a model needed, by typing a colon, the tool name, and `key=value` arguments. This works in every mode and uses the same tools the agent calls:

```
:atom_summary
:atom_query kind=tags pattern=crypto.*
:atom_callsites name=executeQuery
:atom_reaches name=executeQuery sourceTags=framework-input,cli-source
:bom_query query=log4j
:atom_package_uses package=lodash
```

Arguments are parsed as `key=value` pairs; values that parse as integers or booleans are coerced (`limit=20`, `deep=true`), everything else is a string. For a value that contains spaces, pass a JSON object instead:

```
:atom_dsl_eval {"expr": "atom.method.name(\".*Handler\").caller(using NoResolve).toJson"}
```

`atom_package_uses` shows where the project uses its third-party packages, from the `callsites` slice of atom 4. Without arguments it lists the packages with their number of uses and the members used most; `package=` takes a module, a package name or a purl, and `file=` one file. The slice is made when it is first asked for, from a copy of the open atom, and is kept in the reports directory until the atom changes. The standard library is left out unless you add `include_builtins=true`.

Type `:` and press Ctrl+Space to autocomplete tool names; after a tool name and a space, Ctrl+Space completes that tool's argument keys. Only the tools for the current analysis mode are offered, so backend tools such as `:blint_strings`, `:rusi_flows`, `:golem_query`, `:kosi_flows`, and `:dosai_trace` appear automatically when their backend is loaded.

### Regex and substring matching

The atom traversal tools match with anchored regular expressions on their `name`/`code`/`fullName` arguments. Wrap partial matches in `.*`, and use `(?i)` for case-insensitivity:

| Command                                                         | Meaning                                               |
| --------------------------------------------------------------- | ----------------------------------------------------- |
| `:atom_callsites name=system`                                   | call sites of a method named exactly `system`         |
| `:atom_callsites name=(?i).*exec.*`                             | any call whose name contains `exec`, case-insensitive |
| `:atom_callsites fullName=java\.sql\.Statement\.execute.*`      | match on the fully-qualified callee                   |
| `:atom_callgraph name=(?i).*handler.* direction=callers`        | methods that call any `*handler*` method              |
| `:atom_controlflow code=.*executeQuery.* relation=controlledBy` | the conditions on the way to each `executeQuery` call |
| `:atom_reaches name=(?i).*(system\|popen\|exec)`                | prove untrusted input reaches an exec-like sink       |
| `:atom_trace_back name=executeQuery`                            | every check and change on the paths to `executeQuery` |
| `:atom_access_map path=/orders`                                 | routes under `/orders`, their protections and leads   |
| `:atom_query kind=tags pattern=framework.*`                     | tags matching the regex `framework.*`                 |

`atom_trace_back` works backwards from a dangerous call: it lists each check and change of the value from the sink to
the source, with the code of the project's own functions, the quote context at the sink, and where a value is changed
after its check. `atom_access_map` lists the routes of a web application and compares similar ones, such as a route
that lacks the check its siblings have. It compares only protections that are about access, gives a route one lead at
most, and leaves out routes declared in tests, examples, generated, compiled and served files. It also names a record
that a signed-in caller picks by id without a comparison with that user, and a generated create path on which the
caller can name the owner. Both tools give facts
and leads, and neither says that a check is enough.

The backend tools (`blint_*`, `rusi_*`, `golem_*`, `kosi_*`, `dosai_*`) instead filter with a case-insensitive substring `pattern` (not regex):

| Command                                        | Meaning                                      |
| ---------------------------------------------- | -------------------------------------------- |
| `:blint_strings pattern=http`                  | strings containing `http`                    |
| `:blint_symbols pattern=system`                | symbols whose name or type contains `system` |
| `:rusi_query kind=usages pattern=Command::new` | Rust call usages mentioning `Command::new`   |
| `:rusi_flows pattern=process-exec`             | rusi taint slices touching `process-exec`    |
| `:golem_query kind=dataflow pattern=Getenv`    | Go data-flow entries mentioning `Getenv`     |
| `:kosi_query kind=usages pattern=exec`         | Kotlin calls mentioning `exec`               |
| `:dosai_trace pattern=sql`                     | .NET taint slices touching `sql`             |

## Offline use

When no API key is set, chennai operates as a fully offline code analysis tool with the findings, all views, and all query, data-flow, and algorithm features available through the keyboard, the palette and the REPL. The slash commands and free-text agent features only activate when a provider is configured.

## `chennai mcp`

Serves the analysis to another agent over the Model Context Protocol on stdio. That agent's own model does the thinking, so chennai needs no API key, and `report_finding` runs the same check as in an audit.

```bash
chennai mcp --allow-dir ~/work
```

The server opens projects below the working directory, or below each `--allow-dir`, and only reads. `--allow-analysis` lets the client start analyzers, which write into the project, and adds the tool `scan`, which does what `chennai scan` does and records the findings in the session. `--allow-eval` lets it evaluate free expressions. Those can run any code on the machine, so leave it off for projects you do not trust.

The server has the prompts `review-change`, `security-review` and `check-claim`, which many clients offer as commands.

`chennai setup agents` connects Claude Code, Codex, Cursor, Gemini CLI, Kiro, OpenCode and ZCode with this server and with skills for audits, proofs, reviews, cryptography, hosts and binaries. [Use chennai from your coding agent](agents.md) describes it.

## Prompts

### `chennai dump-system-prompt`

Build and print the full system prompt that would be sent to the LLM agent as a markdown document. This command detects the project language and generates the appropriate prompt (for an atom, or for the analyzer of that language). Optionally write it to a file with `-o` or `--output`, and name the source root or the engine with `--source` and `--engine`:

```
# Print to stdout (requires a project path for real analysis data)
chennai dump-system-prompt /path/to/project

# Write to a file
chennai dump-system-prompt /path/to/project -o prompt.md

# Template only (no project loaded, shows placeholder values)
chennai dump-system-prompt
```

The prompts of the slash commands and of the sub-agents are Markdown files in `tui/agents/`. See [custom sub-agent roles](../tui/docs/CUSTOM_ROLES.md) and, for `--system-prompt`, [configuration](configuration.md#options).
