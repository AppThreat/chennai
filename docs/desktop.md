# The desktop interface

The desktop interface is upcoming. It is for use on your own machine and for people who like to try things early: it is
not signed and it is not in the npm package.

`chennai gui [path]` opens a project in a window. It shows the same analysis, findings and decisions as the terminal
interface, but more of them at once, and everything can be clicked, selected and copied. The lesson
[use the desktop interface](lessons/desktop.md) walks through it.

![A finding with its path and its code](images/desktop-findings.png)

## Installation

When a release has an archive `chennai-gui-<platform>`, unpack it into the folder that holds `chennai` and
`chennai-engine`, or put `chennai-gui` on PATH. The npm package and the container image do not have it. `NOTICES.txt` in the archive
lists the licences of what is built into the program.

- **macOS:** the archive holds `chennai.app`. It is not signed, so macOS blocks a copy that was downloaded with a browser
  until you allow it under Privacy & Security in the System Settings.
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
model too if it has none. `chennai gui` says by name when an option has no meaning in a window.

A folder that is itself named `gui` is opened with `chennai ./gui`.

`chennai-gui` can also be started by itself and takes the same options as `chennai gui`; `chennai-gui --help` lists them. Without a
path it shows recent projects and a button to open a folder.

## Several projects

`chennai gui` can hold several projects at once. They are listed at the top of the sidebar with their name, what each
is doing in words, and a mark when one has something new or needs an answer. Open one more with "Open another", with
Cmd+O (Ctrl+O on Linux and Windows) or by dropping a folder on the window. Cmd or Ctrl with 1 to 9 goes to a project,
and Ctrl+Tab and Ctrl+Shift+Tab to the next and the one before. Each project keeps its section, its choice, its filters,
where it was scrolled to and what was typed but not sent. A question of a project that is not on screen waits there.
Closing a project that is doing something asks first, and closing the window ends everything that runs for all of them.

The same folder is one project: opening it again goes to it. The list of recent projects is the one of the terminal
interface, and the first page offers to open again those that were open when either was last left.

![The workflows of one project beside the list of several projects](images/desktop-projects.png)

## Tabs

Agent, Explore and Files each have a strip of tabs, and every project has its own. Cmd+T (Ctrl+T on Linux and Windows)
or the `+` of the strip opens a tab, and Cmd or Ctrl with W, the cross of a tab or a click with the middle button closes
one. When there is nothing to close, Cmd+W closes the window on macOS as before. Cmd or Ctrl with Shift and `[` or `]`,
or with Page Up and Page Down, goes to the tab before and after. Tabs can be dragged into another order, and a strip
with many of them scrolls. Each tab keeps where it was scrolled to, what was chosen and filtered, and what was typed but
not sent.

Each tab of Agent is a conversation of its own, and several are answered at the same time. The mark of a tab shows with its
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

Cmd or Ctrl and the comma open the settings page, as do the File menu and the command palette, also while no project
is open. It shows and changes what `~/.config/chennai/config.toml` says about how much happens at once, whether
conversations are kept, and the provider, model and effort ([configuration](configuration.md)), and it has the theme
of the window. Each line says when a change applies: conversations and workflows at once and keeping conversations
apply at once, model calls and analyzers at once after chennai is started again, and provider, model and effort to
projects and workflows that are started afterwards. Where a command-line option or an environment variable wins over
the file, the line says which. A key of a model is never shown or written: the page names the variable that it comes
from and says whether it is set.

The file is read each time the page is opened. A change keeps its comments, its order and the keys that the page does
not show, and is written to another file that then takes its place. A file that chennai cannot read is left as it is,
with what is wrong with it on the page. "Open the file" opens it in the editor of `VISUAL` or `EDITOR` when that one
has a window of its own, and otherwise in what the system opens a text file with.

## What it shows

### Overview

Overview has the open findings by severity and kind, the files with the most of them, what was left out or not
assessed with the reason, and what did the analysis. A click on a number lists those findings.

### Findings

Findings has the list, the path of the chosen finding and the whole file with all steps of the path marked. The list can be
filtered by words and severity and grouped. Several findings can be ticked and accepted, dismissed or postponed
together, and undone together. Other tabs explain the finding and show its evidence. Ticked findings can also be
compared side by side (`v`, up to four) and patched at once (`p`), which asks first because each patch is a run of a model. The list says which languages are still being looked
at or were not analyzed, and marks what an audit found and the rules did not.

### Files

Files is the tree of the project with the number and worst severity of the findings in each folder and file. What git
ignores and the folders of dependencies are not listed.

### Explore

Explore runs the commands and views of the REPL. Tables can be filtered (`word` or `column:word`), sorted, resized and
copied as CSV. Data flows are shown as steps beside the code. Back and forward return to earlier results.

![A data flow with its steps marked in the code](images/desktop-flows.png)

### Components

Components lists the software bill of materials with licences, package URLs, the vulnerabilities that the BOM names and the
places in the code that use a component. The places are matched by package name, so an empty list does not
show that a component is unused.

### Workflows

Workflows runs longer work beside the window: a scan, an audit with an objective and a token budget, patches for
the ticked or chosen findings, a question for several agents and an SBOM. Running, queued, finished and earlier runs are
listed with their stages on a timeline, time, tokens and result. A run can be stopped, removed from the queue or run
again, and its log, result and folder opened. A run is `partial` when its report names something that it did not cover,
and "What was not covered" shows that part of the report. A patch is shown as a diff file by file, to copy and apply
yourself: the window changes no code. What is copied is the patch as it was written; the window says when it holds
characters that are not seen, or when it cannot be copied. Audits, patches and questions need the key of a model. The runs are those of the
`chennai` program, which has to be beside `chennai-gui` or on PATH. How many run at once is set in the `[limits]` table
of `~/.config/chennai/config.toml`, as for the terminal interface. There are no desktop notifications.

### Agent

Agent answers questions about the code while you watch. Tool calls can be opened, a `file:line` in an answer opens the
code, and a web link shows its full address and asks first. The keys of the model come from the environment, as for the
terminal interface. The window never asks for a key.

## Keys

`?` lists all keys. Cmd+K, or Ctrl+K on Linux and Windows, searches views, commands, findings and files. `/` goes to the filter of a
section. Cmd+Option with 1 to 7 on macOS, or Alt on Linux and Windows, goes to a section; Cmd or Ctrl with a number goes to
a project.

## What it keeps

The theme, the size of the window and the section are kept in `~/.config/chennai/gui.json`, the list of projects in
`~/.config/chennai/sessions.json`, and the tabs of each project in `~/.config/chennai/tabs.json`. Decisions go to the
same file in the project as those of `chennai triage`. The program contacts nothing by itself. The analyzers and the model
that you configure do what they do for the terminal interface.
