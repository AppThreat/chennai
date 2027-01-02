# The chennai tools

## MCP server

The plugin starts `chennai mcp`, which needs no API key. It may open projects below the directory it was started in. The person can allow others with `--allow-dir`.

| Tool | What it answers |
| --- | --- |
| `open_project` | Opens a project, an `.atom` file, a binary with a blint report or a saved BOM. Call it first. |
| `scan` | Analyzes a project, applies the rules to it or to what changed `since` a revision, and records the findings. Offered only when the person started the server with `--allow-analysis`. |
| `help` | What the analysis knows and how it is written down, which question to ask first, how to judge a path, and what to look for at each kind of dangerous call |
| `summary`, `query` | What the analysis holds, and lists of entities of one kind |
| `flows` | Whether untrusted input arrives at a dangerous call |
| `callsites`, `callgraph` | Where a function is called, who calls a method and what it calls |
| `guards` | The conditions a call depends on, with the value each has there (projects analyzed with atom) |
| `trace_back` | Every check and change of the value from a dangerous call back to its source, with their code (projects analyzed with atom) |
| `access_map` | The routes with their protections and operations, and where similar routes differ (projects analyzed with atom) |
| `detail` | One method, call, file or declaration |
| `package_uses` | Where the project uses a third-party package and which members (projects analyzed with atom) |
| `bom_query`, `evidence_query` | Components, and the records of BOM tools about cryptography, services, AI, packages and hosts |
| `report_finding` | Checks a claimed weakness and records it in the session |
| `get_findings`, `review_finding` | The recorded claims, and the verdict of a second look |
| `get_report` | The report as Markdown, JSON, SARIF or VDR text |
| `prove_finding` | Runs your test of a recorded finding in a container. For a path without a check. Offered only when the person started the server with `--allow-exploits`; [proofs.md](proofs.md) says how to write the test. |
| `prove_bypass` | Runs your test in containers to show that an input gets through a check on the path of a recorded finding. Offered only when the person started the server with `--allow-exploits`. |
| `prove_access` | The same for a missing owner, role or login check, or a rule of the program that can be broken. The test has to run the access checks that the route runs before its handler, or name them in `left_out` with a reason. Offered only with `--allow-exploits`. |
| `fuzz_targets`, `fuzz_results` | The readers of input that are worth fuzzing, and the runs with their results. They run nothing. |
| `fuzz_prepare`, `fuzz_run`, `fuzz_stop`, `fuzz_review`, `fuzz_advisory` | Write a fuzz target, run it in a container, end a run, record the review that each confirmed result needs, and write up a confirmed result for the maintainers, on this computer only. Offered only when the person started the server with `--allow-fuzz`; [fuzzing.md](fuzzing.md) says how. |
| `session` | What chennai keeps in `.chen` for a project and what a removal would remove. It removes nothing. |

`session` cannot remove anything. To remove, use the command line as [safety.md](safety.md) says. A report from `get_report` names under its coverage what the sandbox refused an analyzer.

Findings live in the session. Opening another project closes the first and forgets them, so call `get_report` before that.

## Which analyzer covers what

| Project | Analyzer | How `report_finding` proves a flow |
| --- | --- | --- |
| Java, JavaScript, TypeScript, Python, PHP, Ruby, Scala, C, C++ | atom | `sink_call`, the name of the dangerous call |
| Rust, Go, Kotlin, .NET | rusi, golem, kosi, dosai | `proof_ref`, the id of a slice that `flows` lists; without it the report is searched |
| Binary, APK, IPA | blint | It has no data flows, so a flow is not assessed |
| Any | BOM tools | `proof_ref`, the id of a lead (`E-...`) |

## Commands

These run without a model. `scan` and `analyze` write into the project, so ask first. `scan` prints its findings and leaves the analysis for `open_project`, and `get_report` with `from` set to `saved` reads its report again.

```bash
chennai scan /path/to/project
chennai scan /path/to/project --since origin/main
chennai analyze /path/to/project
chennai threat-model init /path/to/project
chennai report /path/to/report.json --format detailed
chennai diff old/report.json new/report.json --fail-on new
```

To see and remove what chennai keeps for a project, preview first:

```bash
chennai session list /path/to/project
chennai session clear /path/to/project --dry-run
chennai session archive /path/to/project --dry-run
chennai session delete /path/to/project --dry-run
```

`clear` removes what the next run makes again: atoms, slices, caches and tool logs. `archive` and `delete` also remove reports and audit state, so ask before them. Decisions and notes stay unless `--with-decisions` is given.

The sandbox is off unless the person turns it on with `--sandbox auto` or `--sandbox require`, `CHENNAI_SANDBOX` or their settings. `chennai doctor` says what it can enforce. After an incomplete run, the next scan analyzes the project again.

`chennai doctor /path/to/project` says which analyzer, runtime or build file is missing for the languages of the project. When a tool is missing, `chennai setup` installs cdxgen and atom through npm. Ask before you run it.
