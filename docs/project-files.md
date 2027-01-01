# What chennai keeps in a project

chennai writes into the `.chen` folder of a project: atoms, caches, reports, audit state, decisions, remembered facts and saved conversations. A project that cannot be written, or one for which you name a work folder, keeps all of that [outside of the project](#read-only-projects-and-work-folders). Where this page and the others say `.chen`, the folder that takes its place is meant then.

The results of [dep-scan](sbom.md#vulnerabilities-memory-safety-and-post-quantum-cryptography) are in `depscan/` of the reports folder: its findings, its manifest, the plan for the post-quantum transition and `run.json`, a sealed note of when and with what they were made. Results that were changed since, or that lie behind a link, are refused. `sbom-made.json` in the reports folder is a sealed list of the SBOMs and slices that chennai had made.

## Read-only projects and work folders

Every command, the MCP server, the terminal interface and the desktop interface work when the source of a project is on a read-only mount. Without options chennai then keeps what it makes in a folder of your caches, below `~/Library/Caches/chennai/projects` on macOS, `$XDG_CACHE_HOME/chennai/projects` or `~/.cache/chennai/projects` on Linux and `%LOCALAPPDATA%\chennai\cache\projects` on Windows, and says once where that is. When the cache folder cannot be written either, it uses the temp folder, which the system may empty.

To choose the folder, or to leave a project that can be written as it is, name a work folder:

```bash
chennai scan . --work-dir ~/chennai-work
chennai mcp --work-dir ~/chennai-work
chennai setup agents --work-dir ~/chennai-work     # writes it into the server's arguments
```

`CHENNAI_WORK_DIR` and `work_dir` in the [config file](configuration.md#config-file) do the same. The option comes first, then the variable, then the config file, and no file of a project can name the folder. Each project gets a folder of its own below the work folder, named after the project and its path, with a sealed `chennai-project.json` that names the project. A command that is given an atom or a report from there finds the project by it, and `chennai session` lists and removes the files of it. A work folder inside the project is refused. `--reports-dir` still decides where the reports go.

What `.chen` of such a project already holds is read and never changed. A new folder starts with a copy of the reports, atom and BOM in `.chen/chennai-reports`, of `.chen/triage.json` and of `.chen/facts-memory/`. What has a seal of yours there has one in the copy, and what has none is trusted no more than before. An analysis that is current is used again when the project is at the path where it was made. At another path, such as the mount of a container, the project is analyzed anew. Roles in `.chen/agents/` and the settings in `.chennai/` are part of the project and are read from it, under the same rules as always.

atom keeps what it parsed, and what it learned about a C compiler, in a cache that is never in the project: a project
that shipped one could hide findings. It is `atom/<name>-<hash>/cache` below your cache folder (`CHENNAI_CACHE_DIR`,
by default `~/Library/Caches/chennai`, `~/.cache/chennai` or `%LOCALAPPDATA%\chennai\cache`), or below the work folder
that you name. Each project has its own, which only you can read. A run that cannot keep it uses a temporary one.
That is so also when the cache or work folder that you name is inside the repository that holds the project,
because a pull could put files there: the run says so, and the next run parses everything again. In CI, name a folder
beside the checkout to keep the cache between runs. A repository of your home folder does not count.
chennai removes the oldest entries of a cache that is larger than 1 GB, the cache of a project that is gone, and one
that was not used for 30 days, and `chennai session` lists and clears it. What an earlier chennai left in `.chen/cache` is no longer read, and `session clear` removes it.

The programs that chennai starts are pointed at the same folder: their temp folder, the Go build cache, the Cargo build folder of `--allow-build` and the caches of atom. The Go module cache and Cargo's home, which hold downloaded packages, stay where they are. Cargo keeps the lock file of a project that is only read in a temp folder, starting from the one of the project, which takes Cargo 1.97 or newer. With an older one the project needs an up-to-date `Cargo.lock`, which `cargo generate-lockfile` makes in a copy that can be written. rusi builds in `target` of a project that can be written even when a work folder is named, and chennai removes what that added.

The key of the seals stays in `~/.config/chennai/state.key`. Only when the home folder cannot be written is it kept in the work folder, or in a folder of your own in the temp folder.

### In a container

The image runs `chennai` with its arguments. The key of the seals is made in the container, so keep it in the folder that stays, or a later run trusts nothing of an earlier one:

```bash
docker run --rm -v "$PWD":/app:ro -v chennai-work:/work \
  -e CHENNAI_STATE_KEY_FILE=/work/state.key \
  ghcr.io/appthreat/chennai scan /app --work-dir /work
```

The folder of a project is named after its path, and every project that is mounted at `/app` has the same one. Use a work folder of its own for each project, or mount each at a path of its own, so that the decisions and notes of one are not applied to another.

## Project facts

chennai maintains a persistent memory per project of durable facts (architecture,
entrypoints, auth boundaries, confirmed/refuted findings, user corrections) under
`<source_root>/.chen/facts-memory/`.

- Each fact is a markdown file with YAML frontmatter, stored only on this machine and
  ignored by git. These files are never committed or uploaded.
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

`:memory save <name> -- <text>` stores a fact by hand, under a name of your choice. `chennai memory` does the same in
a shell.

With `memory_store = "git-notes"` facts are kept in git notes instead, and those that you choose can be shared with
others through a remote. [What chennai remembers](memory.md) describes that.

## Saved conversations

Questions and answers of an interactive session are kept in `.chen/conversations` with secrets removed. `:conversations` lists them, and `:conversations 2` takes the second up again with a short summary. `--no-conversations`, or `conversations = false` in the [config file](configuration.md), turns this off.

## Cleaning up (`chennai session`)

chennai keeps atoms, caches, reports, audit state and decisions in the `.chen` folder of a project, and
writes `.chen/.gitignore` so that they stay out of `git status`. `chennai session` shows and removes them. (`chennai sessions`, with the `s`, lists [the interfaces that run](terminals.md#interfaces-that-run).)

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
| `clear` | atoms, slices, caches, tool logs, leftovers of ended runs, builds and kept inputs of fuzzing | reports, audit state, results of fuzzing, decisions, notes |
| `archive` | what `clear` removes, reports, audit state and results of fuzzing, after packing reports, state, decisions and notes into one file | decisions, notes |
| `delete` | what `clear` removes, reports, audit state and results of fuzzing | decisions and notes, unless `--with-decisions` |

Decisions are what `chennai triage` recorded in `.chen/triage.json`, and notes are the remembered facts in
`.chen/facts-memory/`. Every action takes `--dry-run` and `--json`. `delete` shows the list and asks first,
and needs `--yes` without a terminal or with `--json`. The exit status is 1 when a file that was to go is
still there.

A [fuzz target](fuzzing.md#preparing-a-target) is a folder in `.chen/fuzz`, with its runs and results. Its
build is in the cache folder, beside the cache of atom for the project. A harness that a person changed stays with every
action, and so do the targets in `.chennai/fuzz`, which belong to the project.

Facts in [git notes](memory.md) are not in `.chen`, and `chennai session` does not touch them.
`chennai memory forget` and `purge` remove those.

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

For a project whose files are in a work or cache folder, `chennai session` takes the path of the project or of that folder. `--all-projects` takes no path and leaves those folders. It removes the copies of the engine's Java jars, the caches of atom, the Go build cache that the
sandbox uses, and what ended runs of any project left behind. In the interface, `:session` shows the same,
and a removal is shown first and needs `:session confirm`. The MCP tool `session` only lists and previews.

## When a run is stopped

On Ctrl-C, on TERM and on a closed terminal, chennai ends the programs it started, removes its containers
and temp folder, and exits with status 130. `audit`, `patch` and `--ask` take the first signal as a request
to stop in order and still write their reports; a second one ends them at once.

Nothing can run after KILL (`kill -9`), so programs, temp folders and containers can stay. The next command
that analyzes, the start of `chennai mcp`, a `chennai session` removal in that project or `chennai session
clear --all-projects` ends and removes them.
