# chennai documentation

## Lessons

Each lesson has one goal and is meant to be done along the way, on a [small sample project](lessons/sample).

| Lesson | What you learn |
| --- | --- |
| [1. A first finding](first-finding.md) | Install, scan, understand a finding and decide about it |
| [2. Several projects and a first workflow](lessons/projects-and-workflows.md) | Open two projects in the terminal and run work beside it |
| [3. Write a rule and test it](lessons/own-rule.md) | Teach the scan about a call of your own project |
| [4. Review a change](lessons/review-a-change.md) | `--since`, baseline, triage and the GitHub Action |
| [5. Follow input through the code](lessons/follow-input.md) | Queries, data flows and graph algorithms |
| [6. What a dependency does](lessons/dependencies.md) | The SBOM, uses of packages and project facts |
| [7. The desktop interface](lessons/desktop.md) | Build it, open a project and decide about findings |
| [8. Let a model look for more](lessons/audit.md) | Audit, checks, budget and patch |
| [9. Fuzz code that reads files](lessons/fuzz-a-reader.md) | Targets, a harness, results and checking a fix |

## Guides

| Page | What is in it |
| --- | --- |
| [Installing](install.md) | Requirements, every way to install, analyzers, container image, platforms |
| [The terminal interface](terminal.md) | Screen, findings, views, keys, themes, projects and workflows |
| [The desktop interface](desktop.md) | The upcoming window for local use |
| [Ghostty, Rex and tmux](terminals.md) | Open chennai and your editor in one of these terminals |
| [Editors](editors.md) | See the findings in the code of Neovim, Helix, Zed, Sublime Text or VS Code, with `chennai lsp` |
| [Scanning](scan.md) | `scan`, what it leaves out, rules of your own, `doctor`, `analyze`, `surface`, `explain` |
| [Reviewing](review.md) | Pull requests, commits and branches: remarks on lines and columns, and posting them on GitHub |
| [Triage](triage.md) | Decisions, baselines and SARIF suppressions |
| [Audits](audit.md) | Audits with a model, orchestration, the refuter and reproducer, patches |
| [Fuzzing](fuzzing.md) | Run code that reads input on damaged files, in a container, and judge what fails |
| [Your coding agent](agents.md) | Connect Claude Code, Codex, Cursor, Gemini CLI, Kiro, OpenCode or ZCode, and what to ask |
| [What chennai remembers](memory.md) | Facts about a project, in files or in git notes, and sharing them with others |
| [The agent](agent.md) | Slash commands, tools, `:tool`, MCP, prompts, offline use |

## Reference

| Page | What is in it |
| --- | --- |
| [Configuration](configuration.md) | Every option, environment variable, config key and settings file |
| [Reports and exports](reports.md) | Report files, HTML, SARIF, VDR, `diff`, the JSON document |
| [Dependencies and the SBOM](sbom.md) | cdxgen, `bom`, uses of packages |
| [Queries](queries.md) | The query language, data flows, graph algorithms |
| [Project files](project-files.md) | What is kept in `.chen`, clean-up, facts, conversations |
| [The sandbox](sandbox.md) | Modes, incomplete reports, what each program may do, limits |
| [Signing for macOS](signing.md) | For maintainers: the disk image, the certificate, notarization and the secrets |
| [Development and design](development.md) | Build, native image, npm packages, architecture, design |

## Uses

chennai serves to explore an atom of JavaScript, Python, Java, Scala, PHP, Ruby or C/C++ code without writing
queries by hand; to read the reports of rusi, golem, kosi and dosai for Rust, Go, Kotlin and .NET; to review a
binary, APK or IPA with blint, whose hardening findings, capability reviews and symbols are static evidence that
something is present and not proof that it runs; to trace data from a source to a sink; to run graph algorithms; and
to ask an agent for a security review, a code review, an explanation or a trace.
