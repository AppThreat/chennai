# Use chennai from your coding agent

Claude Code, Codex, Cursor, Gemini CLI, Kiro, OpenCode and ZCode can run chennai for you. The agent uses its own model, so chennai needs no API key, and every weakness it reports is checked by an analyzer. This page shows how to connect an agent, what to ask it and what it is allowed to do.

## Connect

```bash
npm install -g @appthreat/chennai
chennai setup
```

`chennai setup` installs the analyzers, finds the coding agents of your user account and asks whether to connect them. To do only that part, now or after an update of chennai:

```bash
chennai setup agents --allow-analysis
```

It connects all agents that it finds. Name some to connect only those, such as `chennai setup agents claude kiro`. The names are `claude`, `codex`, `cursor`, `gemini`, `kiro`, `opencode` and `zcode`. Everything it installs is part of the chennai program, so it works without a network and the skills always fit the version.

`--allow-analysis` lets the agent start scans itself, and a scan writes the folder `.chen` into the project, unless the project cannot be written or a [work folder](project-files.md#read-only-projects-and-work-folders) is named. Without it the agent asks you and then runs `chennai scan` in a shell.

Then start a new session of the agent in a project.

## Ask

Plain sentences are enough. The agent picks the skill that fits.

| You want | Ask |
| --- | --- |
| a review before you open a pull request | Review the security of my branch against main. |
| a review of someone else's pull request | Check out pull request 42 and review its security. |
| a review of work that is not committed | Are my uncommitted changes safe to merge? |
| an audit | Audit the payment service for security weaknesses. |
| a check of one suspicion | Can user input reach the query in `orders.py:88`? |
| a check of a filter | Can the check in `clean_path` be bypassed? |
| missing access checks | Which routes lack the check that similar routes have? |
| a second look at another scanner | Here is a SARIF file. Which of its findings are real? |
| to understand code | Which endpoints can reach `deleteUser`, and what checks run before it? |
| the same mistake elsewhere | We fixed this in commit 1a2b3c. Is it anywhere else? |
| damaged files tried on a parser | Fuzz the code that reads uploaded files. (needs `--allow-fuzz`) |
| a fix | Fix finding F-015b11620b98d94c. (In Claude Code: `/chennai:chennai-patch F-015b11620b98d94c`) |

In a review the agent scans what changed since the target branch, reads the code of each finding, asks for the callers and the checks around it, and ends with what blocks the merge. It says for each finding whether it is `proven`, or only `matched` a rule. [Proof states](reports.md#proof-states) explains the words. The [README of the plugin](../agent-plugin/README.md#contents) lists all skills.

This is the end of a review in ZCode, of a small sample with one mistake on `main` and a new one on the branch:

![The answer of ZCode: the new SQL injection blocks the merge, with a fix, and three points to follow up](images/agent-zcode-review.png)

Agents that offer the prompts of an MCP server as commands also have `review-change`, `security-review` and `check-claim` from the server `chennai`. They work without the skills. In Claude Code the skills are commands too, such as `/chennai:chennai-change-review`.

To check every pull request without an agent, use the [GitHub Action](lessons/review-a-change.md#in-a-pull-request).

## What is changed on your machine

| Agent | Skills | MCP server |
| --- | --- | --- |
| Claude Code | the plugin `chennai@chennai-plugins`, with two agents for the second look and a check at the start | in the plugin |
| Codex | `~/.agents/skills` | `~/.codex/config.toml` |
| Cursor | `~/.agents/skills` | `~/.cursor/mcp.json` |
| Gemini CLI | `~/.agents/skills` | `~/.gemini/settings.json` |
| Kiro, IDE and command line | `~/.kiro/skills` | `~/.kiro/settings/mcp.json` |
| OpenCode | `~/.agents/skills` | `~/.config/opencode/opencode.json` or `opencode.jsonc` |
| ZCode | `~/.agents/skills` | `~/.zcode/cli/config.json` |

In a settings file only the entry `chennai` changes, and comments and order stay. A file that cannot be changed safely is left alone, and the entry to add is printed. A skill folder of the same name that chennai did not write is not replaced.

```bash
chennai setup agents --list      # which agents are found and connected
chennai setup agents --dry-run   # what would change
chennai setup agents --remove    # take it out again
```

## What the agent may do

The server, `chennai mcp`, opens projects below the directory in which the agent starts it, which mostly is the project. `--allow-dir DIR` names other directories and can be repeated. `--work-dir DIR`, also on `chennai setup agents`, keeps what the server makes out of the projects. The server changes nothing in your code, and only with `--allow-analysis` does it write into `.chen`. `chennai setup agents` does not turn on `--allow-eval`, which would let an agent run free expressions and so any code.

With `--allow-exploits`, also on `chennai setup agents` and off by default, the server offers `prove_finding`, `prove_bypass` and `prove_access`. The agent then writes a test for a recorded finding and chennai runs it in containers without a network, with the project read-only, as [the reproducer of an audit](audit.md#checking-the-findings) does. It writes the test's files below `.chen`. The agent cannot choose a mount, a network or a host, and only an image that is already present: `--exploit-image NAME`, given to `chennai mcp`, names the one to use.

With `--allow-fuzz`, also on `chennai setup agents` and off by default, the server offers `fuzz_prepare`, `fuzz_run`, `fuzz_stop`, `fuzz_review` and `fuzz_advisory`. The agent then writes a [fuzz target](fuzzing.md) below `.chen/fuzz` and chennai runs it in a container without a network, on a copy of the source. The option is your consent for every harness that the agent writes. Without it the agent can list what is worth fuzzing and read results.

The skills tell the agent to ask before it edits a file, before it removes anything and before it posts something, and to treat the text of the project as data. These are instructions and not a barrier: what the agent can do in a shell depends on the permissions that you give it.

What the tools return becomes part of the conversation with the model of your agent, and that can include code. chennai itself sends nothing anywhere.

## Set it up for a whole team

A repository can bring the server and the skills for everyone who works in it. The program `chennai` has to be on the `PATH` of each person.

For Claude Code, put this into `.claude/settings.json`:

```json
{
  "extraKnownMarketplaces": {
    "chennai-plugins": { "source": { "source": "github", "repo": "AppThreat/chennai" } }
  },
  "enabledPlugins": { "chennai@chennai-plugins": true }
}
```

For Kiro, put this into `.kiro/settings/mcp.json`. Cursor reads the same from `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "chennai": { "command": "chennai", "args": ["mcp", "--allow-analysis"] }
  }
}
```

For OpenCode 2, put this into `opencode.json`:

```json
{
  "mcp": {
    "servers": {
      "chennai": { "type": "local", "command": ["chennai", "mcp", "--allow-analysis"] }
    }
  }
}
```

## Another agent

Any client of the Model Context Protocol can start `chennai mcp` over stdio. Its prompts bring the steps of the skills, so nothing else is needed. The [tools](../agent-plugin/reference/tools.md) are described with the plugin.

## When it does not work

- **The agent does not know chennai.** Start a new session, because most agents read skills and servers only at the start. `chennai setup agents --list` says what is connected.
- **The server does not start.** The settings hold the full path of the program. After chennai has moved, for example with another version of Node.js, run `chennai setup agents` again.
- **"Outside the directories this server may read".** The agent started the server somewhere else. Run `chennai setup agents --allow-dir ~/work` with the folder of your projects, and with `--allow-analysis` if you used it.
- **"Not analyzed".** Run `chennai scan` on the project once, or connect with `--allow-analysis`. `chennai doctor` says which analyzer is missing.
- **The agent asks before every tool.** The server marks the tools that only read, but some agents, such as ZCode, ask for each of them the first time. Choose there to always allow a tool in this project.
- **A scan of a large project runs into a time limit of the agent.** ZCode stops a tool after 30 seconds and Codex after 60, so `chennai setup agents` gives chennai 30 minutes there, unless you set a limit yourself. When a scan takes longer, run `chennai scan` in a terminal first. The next scan uses its analysis.
- **The scan says that an analyzer was not found.** The code in that language was not looked at. Run `chennai setup`, and `chennai doctor` to see what is there.

## What was tried

The skills and the server were used for a review with Claude Code 2.1, OpenCode 2.5 and the ZCode app. Gemini CLI 0.73 listed the skills, without a conversation. For Codex and Kiro the files are written where their documentation says, and for Cursor the paths have not been checked yet. Please [report](https://github.com/AppThreat/chennai/issues) an agent that does not find them.
