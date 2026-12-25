# What chennai keeps in a project

chennai writes into the `.chen` folder of a project: atoms, caches, reports, audit state, decisions, remembered facts and saved conversations.

## Project facts

chennai maintains a persistent memory per project of durable facts (architecture,
entrypoints, auth boundaries, confirmed/refuted findings, user corrections) under
`<source_root>/.chen/facts-memory/`.

- Each fact is a markdown file with YAML frontmatter, stored only on this machine and
  ignored by git. Facts are never committed or uploaded.
- The AI agent saves facts that rest on tool results (preferring callgraph/dataflow
  results over text matches), loads the index into its system prompt every session,
  and reads full facts on demand via the `project_memory` tool.
- Use the `:memory` REPL command to inspect and manage stored facts:
  `:memory list`, `:memory show <name>`, `:memory forget <name>`,
  `:memory prune`, `:memory trust <name>`.
- Only facts that chennai wrote for you are used. A project can put files in this folder too, so
  each fact has a seal made with a key in `~/.config/chennai/state.key`. `:memory list` names the
  files without a valid seal, which includes facts of chennai 1.x and ones edited by hand. Read
  such a file before you accept it with `:memory trust <name>`.
- Facts are auto-pruned at session start and after each save (de-duplication,
  staleness demotion, eviction of low-priority facts when over budget).

`:memory save <name> -- <text>` stores a fact by hand, under a name of your choice.

## Saved conversations

Questions and answers of an interactive session are kept in `.chen/conversations` with secrets removed. `:conversations` lists them, and `:conversations 2` takes the second up again with a short summary. `--no-conversations`, or `conversations = false` in the [config file](configuration.md), turns this off.

## Cleaning up (`chennai session`)

chennai keeps atoms, caches, reports, audit state and decisions in the `.chen` folder of a project, and
writes `.chen/.gitignore` so that they stay out of `git status`. `chennai session` shows and removes them.

```bash
chennai session list                  # what there is, with size, age and owner
chennai session show --json           # every file with its class
chennai session clear --dry-run       # say what would go and what stays, and change nothing
chennai session clear                 # remove what the next run makes again
chennai session archive               # pack reports and state outside the project, then remove them
chennai session delete                # remove everything chennai made, except decisions and notes
chennai session delete --with-decisions
chennai session clear --all-projects  # the caches that projects share, and all leftovers
```

| Action | Removes | Keeps |
| --- | --- | --- |
| `clear` | atoms, slices, caches, tool logs, leftovers of ended runs | reports, audit state, decisions, notes |
| `archive` | what `clear` removes, reports and audit state, after packing reports, state, decisions and notes into one file | decisions, notes |
| `delete` | what `clear` removes, reports and audit state | decisions and notes, unless `--with-decisions` |

Decisions are what `chennai triage` recorded in `.chen/triage.json`, and notes are the remembered facts in
`.chen/facts-memory/`. Every action takes `--dry-run` and `--json`. `delete` shows the list and asks first,
and needs `--yes` without a terminal or with `--json`. The exit status is 1 when a file that was to go is
still there.

No action removes the files of the project, `.chennai/`, `.chen/agents/`, `~/.config/chennai`, a file that
chennai does not know, a file that git tracks, a hard-linked or read-only file, or a file of another user.
A link is never followed. The output names each kept file with the reason. chennai tells its own files by
their fixed names and by a sealed list in `.chen/session.json`, so a file that you save in `.chen` under one
of those names counts as one of chennai's. Nothing is removed while another chennai works in the project, or
when the project is the home folder or the root of the file system.

Archives go to `~/Library/Application Support/chennai/archive` on macOS, `$XDG_DATA_HOME/chennai/archive`
or `~/.local/share/chennai/archive` on Linux, and `%LOCALAPPDATA%\chennai\archive` on Windows. Only their
owner can read them, because reports quote source code and the secrets found in it. A report taken out of
an archive opens as not sealed, because a seal covers the folder of its file.

`--all-projects` takes no path. It removes the copies of the engine's Java jars, the Go build cache that the
sandbox uses, and what ended runs of any project left behind. In the interface, `:session` shows the same,
and a removal is shown first and needs `:session confirm`. The MCP tool `session` only lists and previews.

## When a run is stopped

On Ctrl-C, on TERM and on a closed terminal, chennai ends the programs it started, removes its containers
and temp folder, and exits with status 130. `audit`, `patch` and `--ask` take the first signal as a request
to stop in order and still write their reports; a second one ends them at once.

Nothing can run after KILL (`kill -9`), so programs, temp folders and containers can stay. The next command
that analyzes, the start of `chennai mcp`, a `chennai session` removal in that project or `chennai session
clear --all-projects` ends and removes them.
