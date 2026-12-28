# Ghostty, Rex and tmux

chennai can open itself, and your editor, in [Ghostty](https://ghostty.org/), Rex or [tmux](https://github.com/tmux/tmux/wiki). This page says how to choose one, what each choice does, and what to do when a terminal does not open.

## Choosing

One setting decides, for the terminal interface and the desktop interface:

| Where | Form |
| --- | --- |
| Option | `--terminal ghostty` |
| Environment variable | `CHENNAI_TERMINAL=ghostty` |
| Config file `~/.config/chennai/config.toml` | `terminal = "ghostty"` |

The option comes before the variable, which comes before the file. Without any of them the value is `auto`. A value other than `auto`, `ghostty`, `rex`, `tmux` and `off` is an error that names these: chennai stops with status 2 when it comes from the option or the variable. In the config file it is reported and `auto` counts. The desktop interface refuses a wrong `--terminal` when it starts, and reports a wrong `CHENNAI_TERMINAL` when it would open a terminal.

## Setting it up

```bash
chennai setup terminal              # detect and choose
chennai setup terminal rex          # write this value
chennai setup terminal --list       # what is there, and the setting that counts
chennai setup terminal --dry-run    # say what would be written, and write nothing
```

Without a value it chooses the terminal that you run it in, or else the only installed one. When several are installed and you run it in none of them, it asks, and without a terminal to ask in it prints the choices and writes nothing. `--list` shows each terminal with its version, whether it is installed, whether chennai runs in it now, the setting that counts and where that comes from.

The command writes `terminal` into the config file and keeps the comments, the order and the other keys. A plain `chennai setup` does the same detection at its end and asks once, unless the key is already set or no terminal was found. That question offers tmux only when you run it inside tmux.

## In the terminal interface

| Value | What happens |
| --- | --- |
| `auto` | The interface stays in the terminal in which you started it |
| `ghostty` or `rex` | `chennai [path]` opens in that terminal unless it already runs in it. Inside it, an editor that draws in a terminal opens in a split at the right, and the interface stays usable |
| `tmux` | `chennai [path]` opens in a tmux session of its own, which your terminal shows at once. Inside tmux it stays in its pane, and an editor that draws in a terminal opens in a split at the right |
| `off` | No terminal is opened. The interface runs where you started it |

Only the interactive interface moves. chennai stays where it is for `--ask`, for every subcommand, and when input or output is not a terminal. Over SSH (when `SSH_CONNECTION` or `SSH_TTY` is set) it does not open Ghostty or Rex, whose window you would not see, and tmux works as it does locally. When the terminal that you chose cannot be used, chennai says why in one line and runs the interface where it is.

## Interfaces that run

`chennai sessions` lists the terminal interfaces of yours that run in tmux and Rex: a number, the project (with `+1` and so on when it has more projects open), the terminal, since when it runs, the findings that are not set aside, what it works on, and whether somebody looks at it. Interfaces in other terminals, Ghostty among them, are not listed. A dash stands for what is not known. The numbers count from the oldest interface and can change when one ends.

All projects that chennai knows, running or not, are listed by [`chennai projects`](terminal.md#all-projects).

```bash
chennai sessions                  # the list
chennai sessions --json           # the same for a program
chennai sessions open             # ask which one, when run in a terminal
chennai sessions open 2           # by number
chennai sessions open shop        # by project folder or its name
```

For tmux, `open` switches the client when you are in the same tmux server, and attaches otherwise. For Rex it focuses the pane, shows its session in the Rex app and brings the app forward on macOS.

Starting chennai on a project that is open in a Rex pane focuses that pane instead of starting a second interface, as it does for tmux. This happens when `--terminal rex` is chosen, or with `auto` inside Rex, on a terminal and not over SSH.

Each interface writes a small record into `~/.config/chennai/running`, which only you can read, and removes it when it ends. The record of an interface that was killed is removed the next time the list is read. No project name or path is given to tmux or Rex for this beyond the name of the tmux session.

`chennai session`, without the `s`, is a different command: it shows and removes [the files that chennai keeps for a project](project-files.md#cleaning-up-chennai-session).

## A workspace

`chennai workspace [path]` opens chennai at the left (60 percent of the width), your editor at the right in the folder of the project, and a shell below the editor (30 percent of the height).

| Where | What it opens |
| --- | --- |
| tmux | A window of its own inside tmux, and else a session of its own |
| Rex | A tab |
| Ghostty on macOS | A window with splits |

It uses the terminal that you run it in, or the one that `--terminal` or the `terminal` setting names, and says so when it can use none. The editor is the one of `VISUAL` or `EDITOR`. One with a window of its own opens in that window, and no editor pane is made. The shell and the editor get your environment, and not a key that you gave chennai with `--api-key`. `--theme`, `--work-dir`, `--engine`, `--sandbox`, `--effort`, `--system-prompt`, `--no-thinking`, `--no-conversations`, `--orchestrate` and the model options go to the chennai pane. When chennai has the project open already, the command names the `chennai sessions open` that goes there.

## A pane for the agent

In tmux, Rex or Ghostty, Ctrl+T and then `v`, `:agent-pane`, or "agent pane" in the command palette opens the transcript of the agent in a split, which follows it as it answers: text, tools and thinking. The first pane keeps the keyboard, so you can go through the findings meanwhile. The pane shows the conversation of the project that is shown.

The pane only reads. In it, `q` or Esc closes it, the arrows, `j` and `k`, Page Up, Page Down and the wheel scroll, `g` and `G` go to the beginning and the end, and `t` shows the thinking in full. Closing it does not stop the agent, and it closes when chennai ends.

The transcript reaches the pane through a file that only you can read, in a temporary folder of the run, with secrets taken out as in kept conversations. A text that is still arriving is shown up to its last space. The file is removed when the pane or chennai ends.

## In the desktop interface

| Value | What happens |
| --- | --- |
| `auto` | The window uses the terminal from which it was started when that is Ghostty or Rex, and else an installed one, Ghostty before Rex. tmux is only used when it is chosen |
| `ghostty` or `rex` | The window uses that terminal |
| `tmux` | A new window in the tmux session that you used last. When no terminal shows tmux, a session is made and the window says how to attach to it |
| `off` | No terminal is opened, and an editor that draws in a terminal is refused |

The window uses the terminal for two things. An editor that draws in a terminal, such as Vim, opens in it, in the folder of the project. "Open in the terminal interface", in the File menu and in the command palette, starts `chennai` there on the project that is shown. Each opens a window of its own in Ghostty, or a tab in Rex. When there is no terminal to use, the window says why and what to do. An editor with a window of its own, such as VS Code, opens as it does without this setting.

The terminal interface that the window starts is given the `--source` and `--reports-dir` of the command line when they belong to the project on screen, and the `--work-dir`, `--engine`, `--terminal`, `--sandbox`, `--effort` and `--system-prompt` of the window. The provider, model, base URL and `--api-key` of the window go to it in its environment, so that no key is on a command line. `chennai` is looked for beside the window and then on `PATH`.

The engine locks an analysis that it has open, so the two interfaces cannot share the atom. The window therefore gives the terminal interface a copy, in a folder below `terminal` in the reports folder, which is removed when the terminal interface ends. The terminal interface works on that copy and does not analyze the code again. The window does that. Findings, decisions and conversations are kept in the project as usual.

The settings page has a Terminal row with Auto, Ghostty, Rex, tmux and Off, which shows what the config file says. It also says what was found, which terminal is used, and whether an option or a variable wins over the file. A change applies at once.

`chennai gui --terminal NAME` passes the choice to the window. A window that was started from the Finder takes `CHENNAI_TERMINAL` from your login shell when it has none.

## Ghostty

On macOS, chennai looks for `Ghostty.app` in `/Applications` and `~/Applications` and needs Ghostty 1.3 or newer, which it drives with AppleScript.

The first time, macOS asks whether the program that runs chennai may control Ghostty. chennai waits up to a minute for your answer. If you decline, allow it later in System Settings, under Privacy & Security, Automation. `macos-applescript = false` in the Ghostty config also keeps chennai from opening anything.

A split is made beside the terminal in which the terminal interface runs. When that terminal cannot be found, a new window opens.

## Rex

chennai looks for the `rex` program in the folder that `REX_BIN_DIR` names, then on `PATH` outside of the project, then inside `Rex.app` in `/Applications` and `~/Applications`.

Inside Rex, a split opens to the right of the pane in which chennai runs. Otherwise chennai opens a new tab in a session of the running Rex app, or a new session, and brings the app forward on macOS. It never ends a session or restarts Rex.

## tmux

The session is named after the project, such as `chennai-shop`, with a number behind it when the name is taken. Detach from it with the keys of tmux (`Ctrl+B`, then `d`), and chennai goes on working. Starting chennai on the same project again brings you back to it, with the options that it was first started with. This needs tmux 3.2 or newer. The session ends when you quit chennai, unless you opened other windows in it.

```bash
chennai --terminal tmux ~/work/shop    # start, or come back
tmux attach -t chennai-shop            # the same without chennai
```

This also keeps a scan alive on another machine: when the SSH connection drops, connect again and run the same command. An editor opens in a new window of the session when the pane has no room for a split.

When chennai is the first to start the tmux server, that server gets your environment without the variables whose names end like those of a secret, such as `ANTHROPIC_API_KEY`, because it would keep them for every later pane. chennai itself still gets them. The same holds for Rex, and for Ghostty on Linux.

chennai looks for `tmux` on `PATH` outside of the project, and then in `/opt/homebrew/bin` and `/usr/local/bin` on macOS and in `/usr/bin`, `/usr/local/bin` and `~/.local/bin` on Linux.

## Linux and Windows

On Linux, `ghostty` has to be on `PATH`. Ghostty has no command to make a split there, so everything opens in a new window. `rex` is looked for in `REX_BIN_DIR`, on `PATH`, and in `/usr/bin`, `/usr/local/bin` and `~/.local/bin`.

chennai opens no other terminal on Windows, and says so.

## Links on file places

In a terminal that understands `OSC 8` links, the places of files are links: in the findings list and the path of a finding, in the titles above code, in data flows and the details of a row, on the files that the agent's tools read, on the folder of a run in the workflows page, and in what `chennai scan`, `chennai triage` and `chennai diff` print to a terminal. Only files inside the project, and the folders that chennai made for its runs, become links. A symbolic link that leads out of the project is not one.

A link is a `file://` address with the name of the machine. On Windows it has no name, because Windows Terminal opens no file of a named machine. When `VISUAL`, or else `EDITOR`, is `code`, `code-insiders`, `cursor`, `windsurf`, `zed` or `idea`, the link has the URL scheme of that editor and the line, so that the editor opens at it. Sublime Text registers no scheme of its own, so `subl` gets a `file://` link. Over SSH the link is always a `file://` link with the name of the remote machine, which most terminals do not open.

While chennai has the mouse, a plain click goes to chennai. These keys open a link instead:

| Terminal | Open a link in the terminal interface | In the output of a command |
| --- | --- | --- |
| Ghostty | `Shift+Cmd` and click on macOS, `Shift+Ctrl` and click on Linux | `Cmd` or `Ctrl` and click |
| Rex | As Ghostty, whose engine it uses | `Cmd` and click |
| iTerm2 | `Cmd` and click | `Cmd` and click |
| WezTerm and kitty | `Shift` and click | Click, or `Shift` and click |
| Windows Terminal and terminals of VTE | `Shift+Ctrl` and click | `Ctrl` and click |

Links are written to Ghostty, Rex, iTerm2, WezTerm, kitty, Windows Terminal, terminals of VTE 0.50 or newer and tmux 3.4 or newer, and to no other terminal. tmux passes them on only to a terminal that it knows to have the `hyperlinks` feature. `links = "off"` in the config file turns them off.

## Progress, window title and tmux status

While a workflow, a scan or an analysis runs, chennai shows a progress bar in Ghostty 1.2 or newer, Windows Terminal and ConEmu, and in tmux 3.7 or newer, which passes it on to a terminal that can show it. The bar has a percentage when the work knows how many parts it has, such as the stages of an audit or the parts of a project with several languages, and otherwise only shows that work goes on. After a failure it is in the error state until you press a key. It is taken away when the work ends and when chennai ends, also after a panic or a signal. `chennai scan` and `chennai audit` show the same bar in Ghostty, Windows Terminal, ConEmu and tmux 3.7. The sequence is `OSC 9;4`. Other terminals show `OSC 9` as a notification, so they never get it.

The window title says `chennai: shop, 3 findings`, or what runs, such as `chennai: shop, audit 40%`. The title from before is restored when chennai ends, in terminals that keep a stack of titles. Others, such as Ghostty, go back to their default title.

In tmux, chennai keeps the option `@chennai_status` of its pane with a short text such as `shop 2 high, scan 40%`. A session that chennai made (`chennai-shop`) shows it at the right of its status line, unless that session already has a `status-right` of its own. Your other sessions and your global options are never changed. To show it in your own sessions, add this line to `~/.tmux.conf`:

```tmux
set -ag status-right " #{@chennai_status}"
```

The text changes at most once a second. In tmux older than 3.7 the progress bar needs `set -g allow-passthrough on`, and a terminal behind tmux that names itself as Ghostty 1.2 or newer, or Windows Terminal.

`progress = "off"` in the config file turns off the bar, the title and the status of tmux.

## How the program is handed over

A program that opens in a new pane needs the environment that chennai has, which can hold an API key. None of it is put on a command line, where other users of the machine could read it. chennai writes the program, its arguments, its folder and its environment into a file that only you can read, in a new folder of your own, and starts `chennai terminal-run` with the name of that file in the terminal. That removes the file and the folder before it starts the program. chennai waits up to 10 seconds for the file to disappear, and otherwise removes it and reports an error.

The program gets the environment of chennai without the variables that describe a terminal, such as `TERM`, `COLORTERM`, `TERM_PROGRAM`, `PWD` and those of tmux, Ghostty and Rex. It takes those from the terminal that it runs in.

When the program ends with an error, the pane stays open with the message until you press Enter. Otherwise the pane closes with the program. If Ghostty on macOS cannot be told to close it, it shows its own message and waits for a key.

## When it does not open

| What you see | What to do |
| --- | --- |
| The terminal is not found | `chennai setup terminal --list` shows what chennai detects. For Rex, set `REX_BIN_DIR`. For Ghostty on Linux, put `ghostty` on `PATH` |
| macOS did not allow it (error -1743) | Allow it in System Settings, Privacy & Security, Automation |
| Ghostty answers with an error | Check that it is 1.3 or newer and that `macos-applescript` is not `false` |
| The program did not start in time | Try again. If it happens again, check that the terminal runs programs at all |
| chennai stays in the terminal where you started it | With `auto` that is how it works. With another value, see which runs never move, above |

`--terminal off` runs chennai without opening any terminal.
