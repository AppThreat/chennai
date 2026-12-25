# Chennai plugin for coding agents

This plugin gives a coding agent the analysis of chennai: data flows, call graphs, entry points, cryptography and BOM records. The agent's own model does the thinking, so no second API key is needed. Every weakness it claims is checked by an analyzer, and the answer says whether it is proven, refuted or not assessed.

Install chennai first, with `npm install -g @appthreat/chennai` or another way from the [project README](https://github.com/AppThreat/chennai/blob/main/docs/install.md). The plugin holds instructions and the configuration for `chennai mcp`, not the program.

## Contents

| Skill | Use |
| --- | --- |
| `chennai-explore` | How a program works: callers, flows, entry points, blast radius |
| `chennai-audit` | A security audit of a project |
| `chennai-variants` | The same mistake elsewhere, and incomplete fixes |
| `chennai-change-review` | The security effect of a diff or pull request |
| `chennai-injection` | Commands, queries, templates, HTML |
| `chennai-access-control` | Missing checks, object references, tenants |
| `chennai-file-access` | Paths, archives, uploads, temporary files |
| `chennai-ssrf` | Outbound requests, redirects, webhooks |
| `chennai-deserialization` | Object formats, XML, prototype pollution |
| `chennai-data-exposure` | Secrets and personal data in the wrong place |
| `chennai-ai-agents` | Prompt injection, tools, MCP servers, model output |
| `chennai-build-pipeline` | CI workflows, images and release steps |
| `chennai-bugs` | Error handling, edge cases and business logic |
| `chennai-concurrency` | Races, locks and repeated requests |
| `chennai-memory-safety` | C, C++ and unsafe borders |
| `chennai-dos` | Input that exhausts a service |
| `chennai-malicious-code` | Backdoors and planted code |
| `chennai-indicators` | Is this project affected by a report or advisory? |
| `chennai-prove` | Is this one claim true? |
| `chennai-refute` | A second, skeptical look at recorded findings |
| `chennai-crypto` | Overview of a project's cryptography |
| `chennai-crypto-keys` | Keys, passwords and randomness |
| `chennai-crypto-protocols` | TLS, tokens and signatures |
| `chennai-crypto-constructions` | Modes, nonces and custom schemes |
| `chennai-pqc-readiness` | What has to move to post-quantum cryptography |
| `chennai-package-use` | Where a dependency is used, and whether an advisory about it matters here |
| `chennai-attack-surface` | What is exposed, and to whom |
| `chennai-host` | A saved BOM of a host, an image or hardware |
| `chennai-binary` | A compiled program, from its blint report |
| `chennai-threat-model` | The project's threat model |
| `chennai-report` | Reports, exports and comparisons |
| `chennai-session` | Cleaning up what chennai kept, and incomplete results of the sandbox |
| `chennai-patch` | A fix for one proven finding, only when you ask for it |

Two agents without edit tools and without a shell, `finding-refuter` and `patch-reviewer`, take the second look. A hook says so at the start of a session when chennai is missing or older than the plugin. The rules that all skills follow are in [reference/safety.md](reference/safety.md), and the tools are described in [reference/tools.md](reference/tools.md).

For known vulnerabilities in dependencies use the [dep-scan plugin](https://github.com/owasp-dep-scan/dep-scan/tree/master/agent-plugin), and for making BOMs the [cdxgen plugin](https://github.com/cdxgen/cdxgen/tree/master/agent-plugin). The skills name them where they take over.

## Install

- **Claude Code:** `claude plugin marketplace add AppThreat/chennai`, then `claude plugin install chennai@chennai-plugins`.
- **Codex:** `codex plugin marketplace add AppThreat/chennai`, then `codex plugin add chennai@chennai-plugins`.
- **ZCode:** `zcode plugins marketplace add AppThreat/chennai`, then `zcode plugins install chennai@chennai-plugins`.
- **opencode:** add this folder's `skills` directory to the `skills` setting of `opencode.json`, and `chennai mcp` as a local MCP server.
- **Cursor and Gemini CLI** read `.cursor-plugin/marketplace.json` and `gemini-extension.json`.

Any other client can use the server alone: start `chennai mcp` over stdio. Only Claude Code has been tried with this version. The agents work in Claude Code only; elsewhere the skills go through the same steps without them.

## What the server may do

`chennai mcp` opens projects below the directory it was started in, and reads. The person who starts it can change that:

- `--allow-dir DIR` allows projects in another directory, and can be repeated. It replaces the default.
- `--allow-analysis` lets the agent start analyzers and BOM tools. They write `.chen/` into the project, and an `app.atom` for the languages that atom covers. Without it, run `chennai analyze` on the project yourself.
- `--allow-eval` lets the agent evaluate free expressions. These run in a full Scala REPL and can do anything your account can, so do not use it on a project you do not trust.

The plugin sends nothing anywhere. What the tools return becomes part of the conversation with your agent's model.

## Development

`python3 ci/agent_plugin.py` writes the manifests of all clients. `python3 ci/agent_plugin.py --check --chennai tui/target/debug/chennai` checks them, the skills, and every command and tool name in the documents. `claude plugin validate --strict ./agent-plugin` runs the validator of Claude Code. The cases in `evals/` run with `claude plugin eval ./agent-plugin`. They need `ANTHROPIC_API_KEY` or another credential in the environment, and use it.
