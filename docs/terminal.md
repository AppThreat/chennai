# The terminal interface

`chennai [path]` opens a project in the terminal. This page describes what is on the screen, every key, the views and the REPL, themes, and how to work on several projects with longer runs beside them. The lesson [several projects and a first workflow](lessons/projects-and-workflows.md) walks through it.

![The findings with the path of the chosen one and its code](images/terminal-findings.svg)

## The screen

The first screen shows findings. When the analysis of a project is open, the rules of `chennai scan` are applied to it in the background, without a model and without a key, and their findings appear in the output panel. Everything else can be used in the meantime. A project without an atom is asked about first; while its atom is made, the output panel says so, and it shows no findings or count of them until the code was analyzed ([making the analysis](install.md)). A query to an atom that is entered while the rules use the engine runs as soon as they are done.

`?` shows all keys, and Ctrl+P opens a palette in which you can search all views, commands, tools and findings by what they do or say, so you do not have to know their names.

A line at the top names the project, its language and its first counts, and shows the open findings by severity. The result is below it and the input box below that. The project summary of an atom opens from the top line, with a click or with Tab. The last line says where the keys go now and which three are most useful there. Tab and Shift+Tab go from one panel to the next. Esc stops what is running or goes back one step, and never quits. `q` and Ctrl+C ask a second time while an analysis is open or something runs. `[` and `]`, or Alt+Left and Alt+Right, go back and forward through the views, each as it was left.

chennai can open itself and your editor in [Ghostty, Rex or tmux](terminals.md). There is also a [desktop interface](desktop.md).

## Findings

From 100 columns on, the list is on the left, with the path of the chosen finding above the code on the right. A narrower terminal shows the list above, with Path, Code and In words as tabs below it. Each finding is one line with its severity, title, line and CWE, under the name of its file. `w` groups the list by call, CWE or severity instead.

`/` lists only the findings that have all the words you type, in their severity, CWE, title, file, method or code. Esc lists all again.

Enter or the right arrow goes from the list into the path and then into the code, and Esc or the left arrow goes back. `n` and `p` go through the steps without leaving the list. `o` opens the chosen place in the editor that `VISUAL` or `EDITOR` names, at its line for vi, vim, nvim, nano, emacs, micro, hx, VS Code, Sublime Text and IntelliJ IDEA. Code is read from the project folder only, and only from files up to 2 MiB.

Most findings say that a path was found. Others are about a single call or a record of the analyzer, and have one place and no path. Nobody has reviewed them. The last entry of the list says what was left out, for example paths with a check that the rules cannot judge or files that the analyzer could not read, and the title says when the scan is not complete. When there are no findings, the screen says what was looked at. blint does not follow values through a binary, so for binaries the findings are the weaknesses that blint reports, and when there are none the first screen shows its other records.

You can decide about the chosen finding, as [`chennai triage`](triage.md) does, and the list changes at once:

- `e` tells the finding in words, with the usual fix, as [`chennai explain`](scan.md#chennai-explain) does. `e` or Esc goes back.
- `a` accepts it. It is real and stays in the list.
- `x` dismisses it. The reason is asked for, because others have to be able to follow the decision.
- `z` postpones it for 30 days.
- `u` takes the last decision back, also when another finding is chosen by now, and then the ones before it.

Findings that are dismissed, postponed or in a baseline are at the end of the list, under a line of their own. The decisions are the same ones that the commands use, so the next `chennai scan` applies them. Your rules in `~/.config/chennai/rules.toml` are used here too.

`f` brings the findings back from any other view.

### Triage

`T` goes through the undecided findings one at a time, as does `:triage` in the REPL and "Triage the findings" in the palette. It takes what the list shows, in its order and with its filter and grouping, and starts at the chosen finding. The screen says which finding of how many this is and what was decided so far, and shows why the finding is dangerous, how it is usually fixed, its path and the code.

`a` accepts, `x` dismisses (the reason is asked for), `z` postpones and `s` skips, and each goes to the next finding at once. `u` takes the last step back and returns to that finding. `n` and `p` walk the path, `e` gives the words the whole height and back, `o` opens the editor, `F` shows the patches, and Esc leaves with a summary. The list is then where it was.

### Comparing two runs

`d` on the [workflows page](#several-projects-and-workflows) compares the chosen scan or audit with the one before
it, and `:compare` compares the two newest of the project. `:compare FILE` compares with the `report.json` in FILE.
`d` on the page chooses another older run.

The page lists what is new, what changed, what is no longer reported (or was not seen, when the newer run did not look
at everything) and, folded, what is unchanged. No list says that something was fixed. `1` to `5` show one or more
severities, `u` opens the unchanged ones, Enter opens a finding, `o` opens its file, Ctrl+S saves the comparison as
Markdown and Esc closes the page. [The window](desktop.md#comparing-runs) has the same comparison.

### Fixes

`F` on a finding shows the patches that [`chennai patch`](audit.md#patches) or a patch workflow wrote for it, with the old code on the left and the new code on the right, or in one column below 100 columns. `[`, `]` and Tab change between patches, and each says its state and the reason. Without a patch, `r` starts a patch run. Enter on a patch run in the list of workflows opens the same page.

chennai changes no code. The page gives the `git apply` command, and `y` copies it, with the clipboard of the terminal (OSC 52) and, outside SSH, with `tmux`, `pbcopy`, `clip`, `wl-copy` or `xclip` when there is one. The page warns when a file has changed since the patch was made, when the patch holds characters that are not seen, and when this chennai did not write the patch. Such a patch may have come with the project, so its state is not shown.

While a session is open, chennai looks at the sizes and times of the project's files. After you save one, the status
line says "code changed since the analysis", and `S` (also "Scan again" in the palette) analyzes the code again. With
[`rescan = "on-save"`](configuration.md) it does so without being asked.

A session opens the analysis that is there and compares it with the code beside the screen. When files have changed, or the folder was moved, chennai says so, analyzes the code again and then replaces the findings. `:analyze` does this on request. An atom or a report that you made yourself is used as it is.

### Reviewing a change

Ctrl+T `c` asks what to [review](review.md) and lists the open pull requests of the repository. Enter without an answer reviews your changes since the default branch. `:review 26` does the same from the REPL. The review runs beside the interface, and Enter on the workflows page opens it.

The page shows the diff with each remark below its line and the exact columns marked. Nothing is posted until you press `P` and then `y`.

![A review of a commit with a remark below each marked line](images/terminal-review.svg)

| Key | Action |
| --- | --- |
| `n` / `p` | Next or previous remark |
| Space | Choose whether the remark is posted |
| `e` | Change its words |
| `c` | Write a remark of your own on this line |
| Enter | Fold or unfold the file |
| `o` | Open the line in your editor |
| `P` | Post the chosen remarks on GitHub, after a question |
| Esc | Close the page |

### Fuzzing

`:fuzz` or Ctrl+T `f` opens the targets, runs and results of [fuzzing](fuzzing.md). A run goes on beside the interface, as the other workflows do. Before code of the project is executed the page says what will run and where, and asks. `h` has recon and hunters look for what to fuzz, and `v` has the refuter look at a result.

![A run with two confirmed results, and the input, stack and output of one](images/terminal-fuzz.svg)

| Key | Action |
| --- | --- |
| `w` | Write the harness with the model |
| `t` | Write it from a template |
| `r` | Run the chosen target |
| `p` / `s` | Pause the run, or stop it and judge what it has |
| `c` | Go on with a paused run |
| `a` | Repeat the input of the chosen result |
| `m` | Make its input smaller |
| `o` | Open the code in your editor |
| Esc | Close the page |

## The palette

Ctrl+P searches everything by what it does or says: views, keys, REPL commands, BOM components, project memory, session files, starter questions, slash commands, tools and findings. Enter runs the chosen entry.

![The palette after typing "flow"](images/terminal-palette.svg)

## Views

Every analysis has the same views, whether it is an atom or the report of rusi, golem, kosi, dosai or blint. `v` goes through them and `V` goes back. Each can also be opened from the palette or with a word in the REPL:

| Word         | View                                                                                       |
| ------------ | ------------------------------------------------------------------------------------------ |
| `findings`   | What the rules found                                                                       |
| `summary`    | What was analyzed, with counts. For an atom this is the summary panel                      |
| `dataflows`  | The paths from inputs to dangerous calls                                                   |
| `callgraph`  | Which function calls which, and where                                                      |
| `endpoints`  | Routes with their method, path and handler. For a binary, the functions that it exports    |
| `packages`   | The packages that the code uses, how often, and where first                                |
| `cryptos`    | Algorithms and cryptographic libraries. For an atom, the data flows that have to do with them |
| `signals`    | What the analyzer itself marks as risky. For an atom, its tags                             |

When a report cannot have a view, such as data flows of a binary, the view says why.

## Summary panel

For an atom, this shows its language, version, and row counts for files, methods, calls, literals, namespaces, annotations, config files, and dependencies. Pressing Enter on a row runs a query for that type and displays the results in the output panel. The other analyses have no such panel, and `summary` shows their counts.

When scans or audits of the project are kept (those run as [workflows](#several-projects-and-workflows)), the last line of the panel has the open findings of the latest of them as a sparkline and as numbers, such as `Scans: █▆▃ 14, 10, 4 open`. It shows the kind and scope of the newest run only, and marks a run that did not look at everything with `*`. Fewer findings do not show that one was fixed. [The window](desktop.md#findings-over-time) draws every kind and scope.

## REPL panel

A command-line input at the bottom of the screen. Enter queries here to run them. The REPL supports:

- Command labels: `files`, `methods`, `calls`, `external methods`, `internal methods`, `namespaces`, `annotations`, `imports`, `literals`, `config files`
- DSL expressions: any chen DSL expression such as `atom.method.name(".*Handler")` (atom mode only)
- Tag queries: `atom.tag.name("crypto.*")` (atom mode only)
- Views: `findings`, `summary`, `callgraph`, `endpoints`, `packages`, `signals` (see [views](#views))
- Flow presets: `dataflows`, `reachables`, `cryptos`. Arguments such as `take=200` are for an atom only
- Custom flow DSL: expressions containing `reachableByFlows` or `.df(` (atom mode only)
- DSL prefix with `=`: forces raw eval mode (atom mode only)
- BOM commands: `bom` or `bom <query>` for dependency display, `bom tree` or `bom tree <query>` for [what depends on what](sbom.md#the-dependency-tree)
- dep-scan: `:depscan` for its results, `:depscan vulnerabilities`, `:depscan memory` or `:depscan pqc` for one part, `:depscan scan`, `:depscan offline`, `:depscan fresh` with an SBOM made for it, and `:depscan stop`
- Tool commands: `:<tool_name> key=value …` runs any agent tool directly (see [running tools directly](agent.md#running-tools-directly-tool))
- Natural language: any free text is routed to the AI agent when the agent is enabled

Tab completions are available with Ctrl+Space, including tool names and argument keys for `:tool` commands. Command history is accessible with Up and Down arrows.

The tools of the other analyzers, such as `rusi_summary`, `rusi_query` and `rusi_flows`, can be run from the REPL as `:rusi_summary` and so on, or be chosen in the palette (see [running tools directly](agent.md#running-tools-directly-tool)). Their answer is shown in the output panel.

## Output panel

Shows the findings until there is another result. The other results have these display modes:

Table view: Query results are shown as a scrollable, sortable table. Columns are sorted by pressing 1 through 9 or with a click on the heading. Filter rows with /. Press Enter to open a detail pane for a row. The detail pane shows node properties, a child table (arguments, parameters, locals), and source code side by side. For a method it shows the tree of its calls, and says how many there are and where the tree was cut off.

Flow view: Data-flow paths are displayed as master-detail groups. Each group represents a source to sink path. The title of the list says how many flows are listed and found, and the title of the steps which flow they are of, as in "Flow 3 of 41". Enter goes into the steps of a flow, where the arrow keys choose a step and Enter opens the steps on the same line. The code around the chosen step is shown with it. `●` marks a source, `◆` a sink and `?` a check in the list, the steps and the code, and also in the path and the code of a finding. Sub-flows are shown with `s` and flows with a check or change on the way, marked `?`, can be hidden with `m`. `↳` marks a sub-flow and `p` a flow that has to do with a package. The mark does not say that the check is enough.

Space ticks a flow and goes to the next one, and `A` ticks all that are listed. The title counts the ticks, and Esc takes them away. What follows is about the ticked flows, or about the chosen one while none is ticked. `x` dismisses them for a reason, and first says which findings and which other flows are [dismissed with them](triage.md). They are then hidden and counted as set aside, and `H` lists them, marked `-`. `u` opens a chosen or ticked flow that is set aside again, and otherwise takes back the last decision about flows in this session. `i` gives the flows to the agent [as one task](agent.md#investigating-several-data-flows).

`e` in the flow view opens an explanation of the chosen flow in the place of the code: a diagram, whose input the value is, why the last call matters where the analysis tells, and the related flows. Those are the longer flow or its parts, flows that start or end at the same line, and flows that share a step or a method. `n` and `p` choose one, Enter goes to it, also when the list hides it, and Backspace goes back. With a model, `r` asks for an explanation in prose, which is never asked for by itself ([what is sent and kept](agent.md#explaining-a-data-flow)). A terminal does not draw the mermaid chart of an answer and shows its text diagram. Esc goes back to the flows and leaves the explanation open beside them, and `e` closes it. Call graphs are explained in [the desktop interface](desktop.md#explore).

Dependency tree: `t` on the list of components, or `bom tree`, shows [what depends on what](sbom.md#the-dependency-tree). The details of the chosen component stand beside the tree, or below it on a narrow terminal, and say what brings it in.

dep-scan: `:depscan scan` looks for [vulnerabilities, unsafe use of memory and cryptography that has to change](sbom.md#vulnerabilities-memory-safety-and-post-quantum-cryptography) in the background, and the bar shows its step. `:depscan` lists the results, with the severity, the package or place, whether the code reaches it and the advice. Enter opens the code of a row that has a place. The list and tree of components then show how many vulnerabilities it knows of. A component without a number has none that are known, or was not checked.

Agent view: The answer of the AI agent appears as it is written, in a transcript with thinking blocks, tool calls, and results. Tool results that return flow data can be installed into the flow view for further exploration.

Failures: When a query fails, the panel shows the whole message. A query without a result says so.

## Themes

The colors are those of `auto` unless something else is chosen. With `auto` chennai asks the terminal for its background color when it starts (an OSC 11 query that waits at most 150 milliseconds, and keeps what is typed meanwhile), takes `COLORFGBG` when the terminal does not answer, and takes its dark theme when neither says anything. It does not ask on a Windows console, on a Linux console or with `TERM=dumb`.

A theme is `auto`, `dark`, `light`, `no-color`, `16-color`, `ghostty` (the one that Ghostty shows), or the name of a theme: one of the eight that are built in (Catppuccin Latte and Mocha, Dracula, Nord, One Half Light, Rose Pine, Rose Pine Dawn and iTerm2 Solarized Light), a [Ghostty theme](https://ghostty.org/docs/features/theme) file in `~/.config/ghostty/themes` or `~/.config/chennai/themes`, or one of an installed Ghostty. The names are the same as in [the desktop interface](desktop.md#themes).

`:settings`, or "Settings" in the palette, shows the theme, the provider, the model, the effort, whether there is a key, and the path of [config.toml](configuration.md#config-file), with how each is changed. It changes nothing itself and never shows a key. A change of the file or of a variable counts when chennai is started again. When a question needs a model and there is none, the answer names the missing variable and this command.

"Choose a theme" of the palette and `:theme` open a list of themes at the right side, while the screen beside it shows the theme that is under the cursor. Type to search, move with the arrows, keep a theme with Enter and go back with Escape. Enter writes `theme` in [config.toml](configuration.md#config-file). `:theme NAME` takes a theme without the list. Four dots beside each name show the colors of critical, high, medium and low findings. When two of them are hard to tell apart, also with red-green color blindness, the list says so below; findings carry their severity as a word too.

`--theme NAME` chooses for one run and comes first. Next come `NO_COLOR` and `TERM=dumb`, which turn colors off, then `theme` in config.toml, and then `auto`. The background of the terminal is kept, and is painted only where the background of the theme differs from it. Colors of a theme that could not be read are changed until they can. A terminal that shows neither 256 nor true colors, which chennai reads from `COLORTERM` and `TERM`, gets 16 colors. What is chosen and where the keys go can be seen without color too.

`chennai --theme light gui` passes the theme to the desktop interface, which knows `dark`, `light`, `system`, `ghostty` and the names of themes (see [the desktop interface](desktop.md#themes)).

## Several projects and workflows

![Three projects in the strip at the top and the page of workflows](images/terminal-workflows.svg)

`chennai a b c` opens several projects at once. A strip at the top has a chip for each, with its number, a sign and its name, and after the chips of the others what they are doing. `!` marks a project that asks a question, a turning spinner one at work, `●` one where something ended while you looked elsewhere, `✗` one where something failed and `○` the rest. A click on a chip goes to its project. When there is no room for all chips, those around the current project are shown and a mark at either end counts the others. Ctrl+T leads the keys for them and shows a list of these keys: a number goes to a project, `n` and `p` to the next and the previous, Ctrl+T back to the one before, `t` lists and searches them, `o` opens another and `w` closes this one. The others keep working in the meantime, each with its own sandbox and programs.

The projects of earlier times are listed under Ctrl+T `o`, and all of them with what was found in each on the page of [all projects](#all-projects).

The keys after Ctrl+T:

| After Ctrl+T | Action |
| --- | --- |
| `n` / `p` | Next or previous project |
| `1` to `9` | Go to that project |
| Ctrl+T | Back to the project before |
| `t` | List and search the projects. Enter goes to one, Delete closes it, Esc leaves |
| `o` | Open another project |
| `w` | Close this project |
| `s` | Start a scan |
| `a` | Start an audit, after asking for an objective and budget |
| `r` | Write a patch for the chosen finding |
| `q` | Ask several agents a question |
| `b` | Make an SBOM |
| `c` | [Review](#reviewing-a-change) a pull request, a commit or your changes |
| `f` | [Fuzz](#fuzzing) code that reads input |
| `j` | Open the workflows page |
| `k` | Stop the workflows of this project |
| `v` | Open the agent in [a pane of its own](terminals.md#a-pane-for-the-agent), also `:agent-pane` |
| Esc | Leave the list of keys |

The first findings are those of the main language. The other languages follow and are added to the list, so that it ends with what `chennai scan` finds. Findings of earlier audits stay, marked "audit", while their code is unchanged. Questions and answers are kept in `.chen/conversations` with secrets removed: `:conversations` lists them, and `:conversations 2` takes the second up again with a short summary. `--no-conversations`, or `conversations = false` in the config file, turns this off.

Longer work runs beside the interface: Ctrl+T and then `s` starts a scan, `a` an audit, `r` a patch for the chosen finding, `q` a question for several agents and `b` an SBOM. `:run` does the same from the REPL, as in `:run audit --budget 500000 command injection`. Ctrl+T `j` opens the page of these workflows with their stages, time, tokens and results, and there Enter opens a result, `l` its log, and `x` stops one. A scan or audit is `partial` when its report names something that it did not cover. Each writes to a folder of its own in `.chen/chennai-reports/runs`, and none changes your code.

On the workflows page Enter opens a result, `d` [compares](#comparing-two-runs) a scan or audit with the one before it, `l` the log, `x` stops a run, `r` starts it again, Delete removes it and Esc closes the page. The list has a line for each run, and beside it (below it on a narrow terminal) are the stages and folder of the chosen run and the end of its log.

A project that is still opening, asks a question before it opens or could not be opened has a page that says so and names the keys. A long reason or question scrolls with the arrows, Page Up, Page Down and the wheel.

## All projects

The page of all projects lists what chennai knows on this machine, with what needs attention first: projects with undecided critical and high findings, then those whose code changed since their scan, then other findings, projects without a scan and clean ones, and folders that are gone at the end. Each has its name, the undecided findings by severity in words, its path, the date of its last scan, "code changed since" when a file was saved after that, and the interface that has it open in tmux or Rex.

The page is shown:

- when `chennai` is started without a path and several projects were open the last time,
- when it is started without a path in a folder that holds no code, such as your home folder,
- over the first project when several are named on the command line,
- and with `:projects` in the REPL or "all projects" in the palette.

In a folder with code, `chennai` opens that folder as before. Type to search by name or path, move with the arrows, Page Up, Page Down, Home, End or the wheel, and press Enter to open. Tab marks several, which Enter then opens together, Ctrl+A marks those that were open the last time, Ctrl+O opens the folder that you started in, Ctrl+R reads everything again and Esc clears the search and then leaves.

The same list is printed by `chennai projects`, and `chennai projects --json` gives it to a program. `chennai projects forget <folder>` takes a project off the list, also one whose folder is gone. It removes nothing else: [`chennai session`](project-files.md#cleaning-up-chennai-session) does that for the files of a project, and [`chennai sessions`](terminals.md#interfaces-that-run) lists the interfaces that run.

A project gets on the list when an interface opens it, or when `chennai scan` runs in a terminal. A scan whose output goes to a file or a pipe, as in a build, leaves the list alone. A list that chennai cannot read, such as one that was edited by hand with a mistake, is left as it is and nothing is added to it until you repair or remove it. Findings are counted from the newest report that `chennai scan`, `chennai audit` or a scan or audit workflow wrote in the reports folder of the project, without those that you have decided about since. What an interface found without writing a report is not counted, so such a project says "no saved scan". A report without your seal, which may have come with the project, is not counted and says "report not by chennai". A scan that could not analyze the code says "nothing was assessed" and shows no counts, and a report that is newer than the counted one and cannot be read is named beside the counts. Reports over 16 MiB are not read, and no more than 20,000 files are looked at to tell whether the code changed. A file that was removed from the top folder of a project is not noticed.

## Limits

How much runs at once is set in the `[limits]` table of `~/.config/chennai/config.toml`:

| Setting                 | Default                    | Meaning                                                               |
| ----------------------- | -------------------------- | --------------------------------------------------------------------- |
| `engines`               | 4                          | Engines that stay open. The longest idle one ends, and starts again when it is needed |
| `engine_memory_percent` | 25                         | The share of the memory that engines may take                         |
| `analyzers`             | 1, and 2 from 32 GB on     | Analyzers at once                                                     |
| `model_calls`           | 4                          | Calls to the model at once                                            |
| `conversations_at_once` | 4                          | Questions to the agent answered at once, over all projects            |
| `workflows`             | 2                          | Workflows at once. The others wait                                    |

## Keys

`?` lists the keys of the place you are in. In the REPL, `?` is a question mark when there is text before it.

### Most used

| Key                          | Action                                                      |
| ---------------------------- | ----------------------------------------------------------- |
| ?                            | Show all keys and the commands for the REPL                 |
| Ctrl+P                       | Search all views, commands, tools and findings              |
| f                            | Show the findings                                           |
| T                            | Triage the findings one at a time                           |
| F                            | Show the fixes of a finding                                 |
| S                            | Analyze the code again                                      |
| v / V                        | Go to the next or the previous view                         |
| n / p                        | Next or previous step of the path of a finding              |
| e                            | Tell the finding in words                                   |
| a / x / z                    | Accept, dismiss or postpone the finding                     |
| u                            | Take the last decision back                                 |
| w                            | Group the findings by file, call, CWE or severity           |
| o                            | Open the place of the finding in your editor                |
| [ / ] (or Alt+Left/Right)    | Go back or forward through the views                        |
| Tab / Shift+Tab              | Cycle panels forward/backward                               |
| Up/Down (or j/k)             | Navigate lists, scroll output                               |
| PageUp/PageDown (or b/Space) | Page through lists                                          |
| Enter                        | Open a row, or run the command in the REPL                  |
| Esc                          | Stop what is running, or go back                            |
| c                            | Stop a query or the agent                                   |
| /                            | Filter the findings or the table                            |
| 1-9                          | Sort table by column                                        |
| s                            | Toggle sub-flows in flow view                               |
| m                            | Show or hide flows with a check in flow view                |
| d / r                        | Run dataflows or reachables preset                          |
| Ctrl+S                       | Save report to markdown file                                |
| q                            | Quit, after asking when there is something to lose          |

<details>
<summary>Every key, by place</summary>

| Place | Keys | Action |
| --- | --- | --- |
| Anywhere | Ctrl+P | Search views, commands and tools |
| Anywhere | Ctrl+S | Save what is shown as a Markdown report |
| Anywhere | Ctrl+C | Stop what is running, else leave as `q` does |
| Anywhere | Alt+Left, Alt+Right | Go back or forward through the views, also while typing |
| Panels | `?` | Overview of the keys |
| Panels | `f` | Findings of the rules |
| Panels | `F` | Findings of the rules; in the findings, the fixes of the chosen one |
| Panels | `v`, `V` | Next or previous view |
| Panels | `d`, `D` | Data flows |
| Panels | `r`, `R` | Data flows that have to do with a package |
| Panels | `s` | Show or hide flows that are part of a longer one |
| Panels | `m` | Show or hide flows with a check on the way |
| Panels | Tab, Shift+Tab | Next or previous panel |
| Panels | Up or `k`, Down or `j` | Move |
| Panels | PageUp or `b`, PageDown or Space | Move by a page |
| Panels | Home or `g`, End or `G` | First or last row |
| Panels | Enter | Open the row, or run it when it is a question |
| Panels | `c`, `C` | Stop a request that is still running |
| Panels | `q`, `Q` | Leave. It asks once more while there is something to lose |
| Panels | Esc | Stop what is running, or go one step back |
| Panels | `[`, `]` | Go back or forward through the views |
| Findings | Enter, Right, `l` | Go into the path, then the code |
| Findings | Left, `h`, Esc (inside a finding) | Scroll back to the left, then go towards the list |
| Findings | `n`, `p` | Next or previous step of the path |
| Findings | `e` | Tell the finding in words |
| Findings | `a`, `x`, `z`, `u` | Accept, dismiss, postpone for 30 days, undo |
| Findings | `/` | Search the findings by words |
| Findings | `w` | Group by file, call, CWE or severity |
| Findings | `o` | Open the place in `$VISUAL` or `$EDITOR` |
| Findings | `T`, `F` | Triage one at a time, show the fixes |
| Triage | `a`, `x`, `z`, `s`, `u` | Accept, dismiss, postpone, skip, undo |
| Triage | `n`, `p`, `e`, `o`, `F` | Walk the path, show the words at full height, editor, fixes |
| Triage | Up or `k`, Down or `j`, PageUp or `b`, PageDown or Space | Scroll the words |
| Triage | `?`, Esc or `q` | Keys, leave |
| End of triage | Enter, Esc or `q`, `u`, `?` | Back to the list, undo, keys |
| Fixes | `]` or Tab, `[` or Shift+Tab | Next or previous patch |
| Fixes | Up, Down, PageUp, PageDown, Home, End, Left, Right, `h`, `l` | Scroll |
| Fixes | `y`, `o`, `r` | Copy the command, open the file, start a patch run |
| Fixes | `?`, Esc or `q` | Keys, back |
| Dismiss reason | Enter, Esc, Backspace | Dismiss, do not dismiss, delete a character |
| Data flows | Enter, Right, `l` | Go into the steps |
| Data flows | Space, `A` | Tick the flow and go on, tick all that are listed or none |
| Data flows | `H` | List or hide the flows that are set aside |
| Data flows, flow steps | `x` | Dismiss the ticked flows, or the chosen one |
| Data flows, flow steps | `u` | Open flows again, or undo the last decision about flows |
| Data flows, flow steps | `i` | Have the agent investigate the ticked flows, or the chosen one |
| Data flows, flow steps | `e` | Open or close the explanation of the flow |
| Flow steps | Up, Down, PageUp, PageDown, Home, End | Choose a step |
| Flow steps | Enter | Open or close the steps of one line |
| Flow steps | Left, `h`, Esc | Back to the list of flows |
| Explanation | `r` | Ask the model to explain the flow, or to do it again |
| Explanation | `n`, `p`, Enter | Choose the next or previous related flow, go to it |
| Explanation | Backspace | Back to the flow that you came from |
| Explanation | Up or `k`, Down or `j`, PageUp or `b`, PageDown or Space, Home or `g`, End or `G` | Scroll |
| Explanation | Left, `h`, Esc, `e` | Back to the flows, close |
| Tables | `/` | Filter the rows; Enter keeps the filter, Esc removes it |
| Tables | `1` to `9` | Sort by that column, again to turn the order round |
| Components | `t` | Show the components as a tree of what depends on what |
| Dependency tree | Right or `l` | Unfold, then go into it, and into the details at the end |
| Dependency tree | Left or `h` | Fold, then go to the component above |
| Dependency tree | Enter | Unfold or fold, or go to where the component is unfolded |
| Dependency tree | `+`, `-` | Unfold everything up to 5000 rows, fold everything |
| Dependency tree | `/` | Search; Enter keeps it, Esc removes it |
| Dependency tree | `i`, `t` | Go into the details, back to the list |
| Beside the tree | Up or `k`, Down or `j`, PageUp or `b`, PageDown or Space, Home or `g`, End or `G` | Scroll the details |
| Beside the tree | Left, `h`, `i`, Esc | Back to the tree |
| Details | Right or `l`, Left or `h`, Esc | Enter the pane, return to the table, close |
| Failure message | Up, Down, PageUp, PageDown, Esc | Scroll, close |
| Agent | `c` | Stop the agent |
| Agent | `t` | Show the thinking in full or shortened |
| Agent | `e` | Remove the answer and show what was there before |
| Agent | Up, Down, PageUp, PageDown, Home, End | Scroll; End follows new text |
| Agent | Esc | Stop the agent, or remove a finished answer |
| REPL | Enter | Run the command or ask the question |
| REPL | Ctrl+Space | Complete |
| REPL | Up, Down | Earlier or later command |
| REPL | Left, Right, Home, End, Backspace, Delete | Edit the line |
| REPL | Tab, Shift+Tab | Next or previous panel |
| REPL | Esc | Stop what is running, clear the line, or go back to the result |
| Completions | Up, Down, Tab or Enter, Esc | Choose, take, close |
| Palette | Up, Down, PageUp, PageDown, Enter, Backspace, Esc or Ctrl+P | Choose, run, edit, close |
| Key overview | Up, Down, PageUp, PageDown, Home, End, Esc, `?`, `q`, Enter | Scroll, close |

</details>

The mouse works too: the wheel scrolls and a click chooses.
