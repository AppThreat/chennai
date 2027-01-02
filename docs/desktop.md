# The desktop interface

The desktop interface is upcoming. It is for use on your own machine and for people who like to try things early: it is
not in the npm package, and a release may not be signed.

`chennai gui [path]` opens a project in a window. It shows the same analysis, findings and decisions as the terminal
interface, but more of them at once, and everything can be clicked, selected and copied. The lesson
[use the desktop interface](lessons/desktop.md) walks through it.

![A finding with its path and its code](images/desktop-findings.png)

## Installation

### macOS on Apple silicon: the disk image

When a release has `chennai-darwin-arm64.dmg`, it holds `chennai.app` with the window, `chennai` and `chennai-engine`.
Nothing else of chennai has to be installed. The analyzers of the languages, such as atom, are found as
[installation](install.md) says.

1. Compare the file with `chennai-darwin-arm64.dmg.sha256`: `shasum -a 256 -c chennai-darwin-arm64.dmg.sha256`.
2. Open the image and drag `chennai` onto Applications. Then eject the image.
3. Open chennai from Applications. A release that is signed and notarized opens after the usual question about a
   download. One that is not signed is blocked: open it once, then allow it under Privacy & Security in the System
   Settings.

macOS asks the first time the app reads your Desktop, Documents or Downloads folder, a removable disk or a network
volume, and before it lets chennai tell Ghostty what to do. A folder can be dropped on the icon, or opened with "Open
With" in the Finder. It joins the window that is open. chennai never becomes the program that opens folders. A
`chennai-gui` that was started from a terminal is another window of its own.

To use the `chennai` of the app in a terminal, link to it from a folder on your PATH, for example
`ln -s /Applications/chennai.app/Contents/MacOS/chennai /usr/local/bin/chennai`. The minimum version of macOS is that
of the programs inside; Finder shows it, and `vtool -show-build` tells it for each program.

### The archives

When a release has an archive `chennai-gui-<platform>`, unpack it into the folder that holds `chennai` and
`chennai-engine`, or put `chennai-gui` on PATH. The npm package and the container image do not have it. `NOTICES.txt` in the archive
lists the licences of what is built into the program.

- **macOS:** the archive holds `chennai.app` with the window only. When it is not signed with a Developer ID, macOS
  blocks a copy that was downloaded with a browser until you allow it under Privacy & Security in the System Settings.
- **Linux:** glibc 2.35 or newer, and the libraries `libxkbcommon` and `libwayland-client` for Wayland, or those of X11. A Vulkan
  driver is used when there is one. There is no build for musl.
- **Windows:** x64.

To build it from source, run these in a clone of this repository. The program is `gui/target/release/chennai-gui`; put it
beside `chennai` or on PATH.

```bash
git clone https://github.com/AppThreat/chennai
cd chennai
cargo build --release --manifest-path gui/Cargo.toml
```

Started from the Finder or a desktop entry, `chennai-gui` takes `PATH` from your login shell, and `JAVA_HOME` and the settings of the
model and `CHENNAI_TERMINAL` too if it has none. `chennai gui` says by name when an option has no meaning in a window.

A folder that is itself named `gui` is opened with `chennai ./gui`.

`chennai-gui` can also be started by itself and takes the same options as `chennai gui`; `chennai-gui --help` lists them. Without a
path it shows all projects and what can be opened.

## Open a project

The first page says what chennai can open: a folder with source code, a package such as a jar, a program, or an atom.
"Open folder" (Cmd+O, or Ctrl+O on Linux and Windows) and "Open file" choose one, and either can be dropped on the
window. When chennai was started in the folder of a project that is not in the list, the page offers that one.

A project in a language that atom reads needs an atom, a file with a map of the code in which chennai looks for
findings. When there is none, the page explains what it is and asks before it is made. While it is made, the page names
the step that runs. With "No" the page says that the project is not analyzed, and "Make the atom" makes it after all.
When the atom cannot be made, the page gives the reason and "Try again". Findings and their count are shown only for
code that was analyzed. When only a part of a project could be, a note above the list names the languages that are missing.

## Several projects

`chennai gui` can hold several projects at once. They are listed at the top of the sidebar with their name, what each
is doing in words, and a mark when one has something new or needs an answer. Open one more with "Open another", with
Cmd+O (Ctrl+O on Linux and Windows) or by dropping a folder on the window. Cmd or Ctrl with 1 to 9 goes to a project,
and Ctrl+Tab and Ctrl+Shift+Tab to the next and the one before. Each project keeps its section, its choice, its filters,
where it was scrolled to and what was typed but not sent. A question of a project that is not on screen waits there.
Closing a project that is doing something asks first, and closing the window ends everything that runs for all of them.

The same folder is one project: opening it again goes to it. The list of projects is the one of the terminal
interface, and the first page offers to open again those that were open when either was last left.

When no project is open, the first page lists [all projects](terminal.md#all-projects) with what needs attention first:
the undecided findings of each by severity, the date of its last scan, "code changed since" and the interface that has
it open. Type to search, choose with the arrows and press Enter, or click a project. "Read again" reads the list and the
reports again.

![The workflows of one project beside the list of several projects](images/desktop-projects.png)

## Tabs

Agent, Explore and Files each have a strip of tabs, and every project has its own. Cmd+T (Ctrl+T on Linux and Windows)
or the `+` of the strip opens a tab, and Cmd or Ctrl with W, the cross of a tab or a click with the middle button closes
one. When there is nothing to close, Cmd+W closes the window on macOS as before. Cmd or Ctrl with Shift and `[` or `]`,
or with Page Up and Page Down, goes to the tab before and after. Tabs can be dragged into another order, and a strip
with many of them scrolls. Each tab keeps where it was scrolled to, what was chosen and filtered, and what was typed but
not sent.

Each tab of Agent is a conversation of its own, and several are answered at the same time. Views and queries of the project can be opened meanwhile. The mark of a tab shows with its
shape whether it runs (a triangle), waits for its turn (a clock), has something new (a dot) or failed (a cross), and
the tooltip and the name for a screen reader say it in words. Its title is the first question; a double
click or F2 gives it another name. Closing a conversation that is not answered yet asks first and stops the run. What had
arrived of the answer is kept with the conversation, marked as stopped. How many conversations are answered at once, over all projects, is
`conversations_at_once` in the [limits](configuration.md#limits-for-several-projects), which is 4 unless you change it.

A result of a new query goes to the tab that asked for it, where Back still reaches the earlier one. Pin the tab (`p`)
to keep what it shows: the next result then comes in a new tab. `o` opens the shown result in a new tab. In
Files, a click shows a file in the tab on screen and `t`, or the button above the file, opens it in a tab of its own.
The tree and its filter are the same in every tab.

The tabs of each project come back when it is opened again. Conversations are read from those that are kept in the
project, files by their paths, and a result only as the command or view that gave it, with "Run again": nothing is
run, sent to a model or evaluated by itself. A question for a model is not offered to be run again. Text that was
typed but not sent comes back too, unless it looks like a secret. With `conversations = false` no conversation is named in what is remembered. "Earlier"
(`h`) lists the conversations that are kept for the project, filtered by the words of their first question, and opens
one in a tab.

## Settings

"Settings" at the end of the sidebar and on the first page opens the settings page, as do Cmd or Ctrl and the comma, the
File menu and the command palette, also while no project is open. It shows and changes what `~/.config/chennai/config.toml` says about how much happens at once, whether
conversations are kept, where [facts about a project](memory.md) are kept, and the provider, model and effort ([configuration](configuration.md)), and it has the theme
of the window and the terminal to use ([Ghostty, Rex and tmux](terminals.md#in-the-desktop-interface)). Each line says when a change applies: conversations and workflows at once, keeping conversations
and the place of facts apply at once, model calls and analyzers at once after chennai is started again, and provider, model and effort to
projects and workflows that are started afterwards. Where a command-line option or an environment variable wins over
the file, the line says which. A key of a model is never shown or written: the page names the variable that it comes
from and says whether it is set, and what to do when it is not.

When the agent has no model, its page, the panel that explains a flow and the messages about it have a button that opens
the settings at the model. A project that is open keeps the model that it was opened with, so close it and open it again after a change. A key
that was missing is read when chennai is started again.

The file is read each time the page is opened. A change keeps its comments, its order and the keys that the page does
not show, and is written to another file that then takes its place. A file that chennai cannot read is left as it is,
with what is wrong with it on the page. "Open the file" opens it in the editor of `VISUAL` or `EDITOR` when that one
has a window of its own, and otherwise in what the system opens a text file with.

## The terminal

An editor that draws in a terminal, such as Vim, opens in Ghostty, Rex or tmux. "Open in the terminal interface", in the File
menu and the command palette, starts `chennai` there on the project that is shown, and the window stays as it is. Which
terminal is used, and what the terminal interface is given, is on the page [Ghostty, Rex and tmux](terminals.md#in-the-desktop-interface).

## What it shows

### Overview

Overview has the open findings by severity and kind, the files with the most of them, what was left out or not
assessed with the reason, and what did the analysis. A click on a number lists those findings.

#### Findings over time

Below the counts, a chart has a column for each scan and audit that was run in Workflows (or with `:run` in the
terminal interface) and is kept with the project. A column shows its open findings by severity, with the first letter of
each severity in its parts and the numbers below, and a `*` when the run did not look at everything. Scans and audits
have charts of their own, as do runs limited to a change or given an objective, because their counts cannot be compared.
Choosing a column opens the [comparison](#comparing-runs) of that run with the one before it in the same chart.

The counts are those of the report of the run: the reported findings that no decision had set aside at that time. A lower
column does not show that a finding was fixed. Only finished runs whose record and report this chennai sealed count,
at most the 20 newest scans and audits of the project. A `chennai scan` in a shell keeps no run folder, so it has no
column.

### Findings

Findings has the list, the path of the chosen finding and the whole file with all steps of the path marked. The list can be
filtered by words and severity and grouped. Several findings can be ticked and accepted, dismissed or postponed
together, and undone together. Other tabs explain the finding and show its evidence. Ticked findings can also be
compared side by side (`v`, up to four) and patched at once (`p`), which asks first because each patch is a run of a model. The list says which languages are still being looked
at or were not analyzed, and marks what an audit found and the rules did not.

#### Triage

`T`, the "Triage" button below the list and "Triage the findings" in the palette go through the undecided findings of
the list one at a time, as [in the terminal interface](terminal.md#triage). The page says how far the round is and what
was decided, and shows why the finding is dangerous, how it is usually fixed, its path and the code. `a` accepts, `x`
dismisses (the reason is asked for), `z` postpones and `s` skips, and each goes to the next finding. `u` takes the last
step back. `p` and `n` walk the path, `e` gives the words the whole page and back, `o` opens the editor, and Esc leaves
with a summary. Each has a button of the same name. A round stays while another page is looked at, and ends when a
finding is opened from elsewhere. Patches are on the Workflows page, so `F` of the terminal interface is not here.

### Files

Files is the tree of the project with the number and worst severity of the findings in each folder and file. What git
ignores and the folders of dependencies are not listed.

### Explore

Explore runs the commands and views of the REPL. Tables can be filtered (`word` or `column:word`), sorted, resized and
copied as CSV. Data flows are shown as steps beside the code.
`●` marks a source, `◆` a sink and `?` a check in the list, the steps, the code, the graph and the path of a finding, as
in the terminal interface. The marks of the chosen flow are in its row, its steps and the open file. Back and forward return to earlier results.

![A data flow with its steps marked in the code](images/desktop-flows.png)

A result that has a graph can be shown as one with the switch beside its title or with `g`: data flows, callers,
callees, dominators and the nodes of a query or of a CPGQL expression, which are asked of the engine when the switch is
used. When the engine no longer has the result of an expression, the window asks before it evaluates the expression
again. The call tree of the chosen method is shown with `t`. Each node has its label, its kind and its `file:line`.
Sources, sinks and checks are named and differ in their mark, colour and shape.

Above a graph of data flows it says which of them are drawn, as in "Flow 3 of 41" with its source and sink or "All 41
listed flows", and how many are hidden or were not read. "This flow" and "All flows" switch between the two, also with
`a`, and the choice stays when the list is shown in between. `n` and `N` go to the next and the previous flow. A
click on a node in a graph of several flows chooses a flow that passes it. The line above the graph names that flow and
says how many pass the node. It is the flow that Explain is about and that `x`, `u` and `i` act on, whatever is ticked
in the list. Other graphs say whether they show the whole result, and a call tree how deep it was followed.

![Data flows as a graph, with the code of the chosen step](images/desktop-graph.png)

The code of the chosen node is beside the graph, its neighbours are marked, and Enter opens it in Files. A small window
shows the graph alone until `v` adds the code below it. The wheel, a pinch and `+` and `-` zoom, dragging pans, `0`
shows the whole graph and `f` finds a node by its label or file. The arrow keys that point the way the edges go follow
them, the other two step across a layer, and Shift with an arrow pans. Pointing at a node or an edge dims what is not
connected with it. A graph too large to be read when fitted opens at its start, with a small map of the whole.

A graph of more than 150 nodes starts with the nodes of each file, or of each method when there is one file, closed
into a group. A click, Enter or `o` opens a group, and `o` closes it again. At most 800 nodes are drawn. The view says
when nodes are left out, and the list stays.

Each data flow in the list has a box. Space or a click ticks a flow, `A` ticks all that are listed, and Esc takes the ticks
away. The row above the list counts them, also those that a switch hides, and its buttons are about the ticked flows, or
about the chosen one while none is ticked. `x` or Dismiss asks for a reason, and says which findings and which other
flows are [dismissed with them](triage.md). Those flows are then set aside: they are left out of the list and its graph,
and counted on a button that lists them, as `H` does. `u` opens a chosen or ticked flow that is set aside again, and
otherwise takes back the last decision about flows. `i` or Investigate gives the flows to the agent
[as one task](agent.md#investigating-several-data-flows).

`E` or Explain opens a panel that explains the chosen flow, or in a graph the chosen node. In a graph of data flows it is
about the chosen flow, and in a call graph about the method and its calls. The panel stays open or closed until
you change it, and is open at first in a window at least 1400 points wide. There it is beside the code of a flow. In a
narrower window it takes the place of the code, and in a small one with a graph it is below the graph. `v` brings the
code back.

Without a model the panel has a diagram of the places, whose input the value is, why the last call matters where the
analysis tells, whether there is a check on the way, and the related flows. With a model, `r` or Ask the model asks for
an explanation in prose, with a diagram and a chart when the way is not a straight line. The answer says apart what the
analysis shows and what the model infers. It gives no verdict and can be wrong. [What is sent and
kept](agent.md#explaining-a-data-flow) is described with the agent.

The related flows are found by comparing places, without a model: the longer flow or its parts, flows that start or end
at the same line, and flows that share a step or a method. Each says why it is listed, and a click goes to it. A related
flow that the list hides is listed again, which the window says. `b` or Back returns to the flow before. For a method the
panel links to its callers and the methods that it calls.

### Components

Components lists the software bill of materials with licences, package URLs, the vulnerabilities that the BOM or dep-scan names and the
places in the code that use a component. The places are matched by package name, so an empty list does not
show that a component is unused.

The switch at the top has List, Tree and Security. Tree, or `t`, shows the components as a tree of what depends on what, when the BOM records it.
A component is unfolded in one place only. Elsewhere it says "shown elsewhere", or "depends on itself, shown above" when
it is part of a circle, and Enter goes to the place where it is unfolded. Right and Left unfold and fold, `+`
unfolds everything up to 5000 rows and `-` folds it. A search leaves the components that match with the ways that lead
to them. Components for which the BOM records no relation are listed apart at the end.

In both views "What brings it in" says whether the project depends on the component directly or through others, and
lists the shortest ways from the project to it. When the BOM records no dependencies, the tree says so and names the
command that makes a BOM with them.

Security, or `a`, shows what [dep-scan](sbom.md#vulnerabilities-memory-safety-and-post-quantum-cryptography) found, in
three parts: Vulnerabilities, Memory safety and Post-quantum transition. Each row has its severity, or the year by which
cryptography has to change, with the advice and whether the code reaches it. Left and Right change the part, `j` and `k`
the row, and Enter or `o` opens the code of a row that has a place. "Scan with dep-scan" and "Scan offline" start a scan
in the background, and "Stop" ends it. When the SBOM came with the project, the page says so and offers "Scan with a fresh
SBOM". A part that was not looked at says "not assessed" with the reason. Overview has
a card with the three counts.

### Workflows

Workflows runs longer work beside the window: a scan, an audit with an objective and a token budget, patches for
the ticked or chosen findings, a question for several agents and an SBOM. Running, queued, finished and earlier runs are
listed with their stages on a timeline, time, tokens and result. A run can be stopped, removed from the queue or run
again, and its log, result and folder opened. A run is `partial` when its report names something that it did not cover,
and "What was not covered" shows that part of the report. A patch is shown as a diff file by file, to copy and apply
yourself: the window changes no code. What is copied is the patch as it was written; the window says when it holds
characters that are not seen, or when it cannot be copied. Audits, patches and questions need the key of a model. The runs are those of the
`chennai` program, which has to be beside `chennai-gui` or on PATH. How many run at once is set in the `[limits]` table
of `~/.config/chennai/config.toml`, as for the terminal interface.

#### Comparing runs

"Compare with..." (`d`) on a finished scan or audit opens a page that compares its report with that of the run of the
same kind before it. Without one, or with the "Compare with..." button of the page, another run of the project, the
`report.json` of the reports folder or a report file is chosen. The page lists what is new, what changed and how, what
is no longer reported or not seen, and what is unchanged, which is folded (`u`). The words and the rules are those of
[`chennai diff`](reports.md): a finding that is missing is never called fixed. The severities above the list filter it,
and a finding opens its page, or its place in Files when the project does not have it. A finished run also says how many
findings are new since the one before it. The Export button saves the comparison as Markdown or JSON. A report of another
version of the format is not read, and the page says why.

#### Reviewing a change

"Review..." on the workflows page asks what to [review](review.md) and lists the open pull requests of the repository.
When the review has ended, opening it shows the diff with each remark below its line and the exact columns marked. `n`
and `p` go from remark to remark, Space chooses whether one is posted, `e` changes its words, `c` adds one of your own
on the chosen line, and Enter folds a file. "Post" or `P` posts the chosen remarks on GitHub after a question. Until
then nothing leaves your machine except what the model reads.

![A review of a pull request with its remarks in the change](images/desktop-review.png)

#### Fuzzing

"Fuzz" on the workflows page, or `f`, shows the targets, runs and results of [fuzzing](fuzzing.md). The buttons write a
harness, run a target, pause or stop a run and go on with it, repeat an input and make it smaller. "Hunt" sends a recon agent and hunters through the project, and "Try to disprove" has a model review the results. Before code of the
project is executed the window says what will run and where, and asks. "Show the code" opens the place in Files.

![A confirmed result of a fuzz run with its input, stack and output](images/desktop-fuzz.png)

### Notifications

While the window is not in front, the system is told when a workflow ends as done, partial or failed, when the agent has
answered or could not, when a project asks a question as it is opened, and when an analysis fails. A run that is stopped
by hand is not told. A notification names the project and counts, never code, paths or words of the model. Events that
come within two seconds of each other are one notification. They are on unless "Notifications" in the settings is off.

| System | How it is sent | A click on it |
| --- | --- | --- |
| macOS, `chennai-gui` as a program | `osascript`, under the name of Script Editor | Does not come back to the window |
| macOS, in an app bundle | The notification centre, which asks for permission | Brings the window to the project and the page |
| Linux | The notification service of the desktop (`org.freedesktop.Notifications`) | The same, as far as the desktop raises the window |
| Windows | A toast, after `chennai-gui` has registered its name for the user | The same, as far as Windows raises the window |

The system decides whether a notification is shown: its settings and its do not disturb mode apply.

### Agent

Agent answers questions about the code while you watch. Tool calls can be opened, a `file:line` in an answer opens the
code, and a web link shows its full address and asks first. The keys of the model come from the environment, as for the
terminal interface. The window never asks for a key.

## Saving to a file

The Export button, Cmd+E (Ctrl+E on Linux and Windows), the File menu and the palette save what a section shows through
the system's save dialog. The dialog proposes a name from the project, the query and the time, and starts in the folder
that was used last. The message afterwards names the file and can show its folder. A Linux desktop without a portal has
no such dialog: the file is then saved in that folder, or in Downloads, and the message says where. The menu lists the formats that fit:

| What is shown | Markdown | JSON | CSV | GraphML |
| --- | --- | --- | --- | --- |
| Conversation | yes | yes | no | no |
| Table of a query or view | yes | yes | yes | when the rows are nodes of the code graph or name relations |
| Callers, callees, call tree, dominators and other relations | yes | yes | yes | yes |
| Data flows | yes | yes | no | yes |
| Findings, all or one | yes | yes | no | no |

A conversation is saved as its questions and answers only: tool calls, what they were given and gave back, and the
reasoning are left out, and what looks like a secret is replaced. Findings have secrets replaced too.
Tables, data flows and graphs are saved with the code as it is in the project, so a password in the code is also in the
file.

A file of data flows says how many of them, or of those left out, are [set aside](triage.md). Markdown and JSON also
have the decision with each flow, as `setAside` in JSON, and GraphML has `set_aside` on the graph.

All rows of a result are saved. While a filter is set, the menu also offers the rows that are listed. Every format says
when a limit left rows out: JSON has `"cut": true`, Markdown and CSV end with a line that says so (remove that last line
before the CSV is read as data), and GraphML has `cut` on the graph.

JSON has `"schema": "chennai.export.v1"`, the `kind` (`conversation`, `table`, `flows`, `findings` or `graph`), the
query, the project, the time, the version of chennai, the `total` and `cut`. For an expression that was evaluated, it
also has in `result` everything that the engine returned, not only the columns of the table. A CSV cell that a
spreadsheet would run as a formula starts with a `'`.

In GraphML, nodes have `label`, `kind`, `file`, `line` and `code`, and edges have `kind`. yEd shows it laid out, with
the label and the place of each node, and with sources, sinks and checks in colours and shapes of their own. Gephi,
networkx and igraph read it too. Gephi joins edges between the same two nodes unless the import dialog is told not to.
For data flows the steps are the nodes, equal places are one node, and the kind says which is a source, a sink or a
check. For the nodes of a query the edges are those that the code graph has among them (AST, CFG, CALL,
REACHING_DEF, ARGUMENT, CONTAINS and others), and `CALLS` from a method to a method that it calls, up to 5000 nodes.

![Exported data flows in yEd](images/graph-yed.png)

The engine holds the results of the last expressions. When it no longer has one, the window asks before it evaluates the
expression again. The answer of an `:atom_*` tool that was typed in Explore is only text on screen, so the engine is
asked for it once more when it is saved. An engine from an older release cannot give the whole result or the graph of a
query, and the window says so.

## Code, patches and Markdown

Code is coloured in the language of the file and drawn with indent guides. The lines of the findings and of the steps
of a path are marked, and marked again beside the scroll bar, where a click goes to the line. Long lines scroll
sideways, or wrap after `w` or "Wrap long lines" of the palette. Cmd or Ctrl with plus, minus and 0 makes code text
larger, smaller and as it was. A selection can reach over many lines and is copied as it is in the file. A patch has
the line numbers of the old and the new file, and marks what changed inside a line.

Answers, explanations and tool calls are drawn as Markdown: prose in a column of about 76 characters, tables and code
as wide as there is room, each block of code with its language and a button that copies it, and Mermaid blocks as
diagrams. A diagram that cannot be drawn is shown as its source. A list of records that a tool returns is drawn as a
table, other data as coloured JSON. No picture or other file is fetched.

## Themes

The theme button of the sidebar, "Choose a theme" of the View menu and the palette open the list of
themes. The window takes each theme that the arrows move to, Enter keeps it and Escape goes back. The list can be
searched and narrowed to light or dark themes. `System`, `Light` and `Dark` are the themes of the window itself, and
`System` is the usual one.

The other themes are [Ghostty](https://ghostty.org/docs/features/theme) themes: files with `background`, `foreground`,
`palette` and a few more lines. They are read from `~/.config/ghostty/themes` (or below `XDG_CONFIG_HOME`), from
`~/.config/chennai/themes`, and from an installed Ghostty. Eight are built in: Catppuccin Latte and Mocha, Dracula,
Nord, One Half Light, Rose Pine and Rose Pine Dawn, and Solarized Light, whose licences are in the notices of a
release. "As Ghostty" follows the `theme` of the Ghostty config, a light and a dark one included, and the colours that
the config sets itself. Where a colour of a theme cannot be read on its background, the window uses one that can.

`--theme` takes `light`, `dark`, `system`, `ghostty` or the name of a theme. What was chosen in the window, or with
`--theme`, is kept in `gui.json` and counts. Until then the window follows `theme` in
[config.toml](configuration.md#config-file), which the terminal interface uses too; `auto`, `no-color` and `16-color`
there mean `System`. Below the list the window says when two severities of a theme are hard to tell apart.

## Keys

`?` lists all keys. Cmd+K, or Ctrl+K on Linux and Windows, searches views, commands, findings and files. `/` goes to the filter of a
section. Cmd+Option with 1 to 7 on macOS, or Alt on Linux and Windows, goes to a section; Cmd or Ctrl with a number goes to
a project.

## Effects

The window behind a dialog or the command palette is softly blurred, as is what is behind a menu. Scrolling areas fade
at an edge where more follows, a section and an opened block fade in, and a small light turns beside what runs. None of
this delays a key or a click, and a window in which nothing changes draws no frames. Blur, fades and the added motion
are off when the system asks for reduced motion or reduced transparency, and when there is no graphics processor that
can blur.

## What it keeps

The theme (and whether it was chosen), the size of code text, whether long lines wrap, the size of the window and the section are kept in
`~/.config/chennai/gui.json`, the list of projects in `~/.config/chennai/sessions.json`, and the tabs of each project in
`~/.config/chennai/tabs.json`. Decisions go to the
same file in the project as those of `chennai triage`. The program contacts nothing by itself. The analyzers and the model
that you configure do what they do for the terminal interface.
