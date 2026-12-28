# Ghostty and Rex

chennai can open itself, and your editor, in [Ghostty](https://ghostty.org/) or Rex. This page says how to choose one, what each choice does, and what to do when a terminal does not open.

## Choosing

One setting decides, for the terminal interface and the desktop interface:

| Where | Form |
| --- | --- |
| Option | `--terminal ghostty` |
| Environment variable | `CHENNAI_TERMINAL=ghostty` |
| Config file `~/.config/chennai/config.toml` | `terminal = "ghostty"` |

The option comes before the variable, which comes before the file. Without any of them the value is `auto`. A value other than `auto`, `ghostty`, `rex` and `off` is an error that names these four: chennai stops with status 2 when it comes from the option or the variable. In the config file it is reported and `auto` counts. The desktop interface refuses a wrong `--terminal` when it starts, and reports a wrong `CHENNAI_TERMINAL` when it would open a terminal.

## Setting it up

```bash
chennai setup terminal              # detect and choose
chennai setup terminal rex          # write this value
chennai setup terminal --list       # what is there, and the setting that counts
chennai setup terminal --dry-run    # say what would be written, and write nothing
```

Without a value it chooses the terminal that you run it in, or else the only installed one. When both are installed and you run it in neither, it asks, and without a terminal to ask in it prints the choices and writes nothing. `--list` shows each terminal with its version, whether it is installed, whether chennai runs in it now, the setting that counts and where that comes from.

The command writes `terminal` into the config file and keeps the comments, the order and the other keys. A plain `chennai setup` does the same detection at its end and asks once, unless the key is already set or no terminal was found.

## In the terminal interface

| Value | What happens |
| --- | --- |
| `auto` | The interface stays in the terminal in which you started it |
| `ghostty` or `rex` | `chennai [path]` opens in that terminal unless it already runs in it. Inside it, an editor that draws in a terminal opens in a split at the right, and the interface stays usable |
| `off` | No terminal is opened. The interface runs where you started it |

Only the interactive interface moves. chennai stays where it is for `--ask`, for every subcommand, when input or output is not a terminal, and over SSH (when `SSH_CONNECTION` or `SSH_TTY` is set). When the terminal that you chose cannot be used, chennai says why in one line and runs the interface where it is.

## In the desktop interface

| Value | What happens |
| --- | --- |
| `auto` | The window uses the terminal from which it was started when that is Ghostty or Rex, and else an installed one, Ghostty before Rex |
| `ghostty` or `rex` | The window uses that terminal |
| `off` | No terminal is opened, and an editor that draws in a terminal is refused |

The window uses the terminal for two things. An editor that draws in a terminal, such as Vim, opens in it, in the folder of the project. "Open in the terminal interface", in the File menu and in the command palette, starts `chennai` there on the project that is shown. Each opens a window of its own in Ghostty, or a tab in Rex. When there is no terminal to use, the window says why and what to do. An editor with a window of its own, such as VS Code, opens as it does without this setting.

The terminal interface that the window starts is given the `--source` and `--reports-dir` of the command line when they belong to the project on screen, and the `--work-dir`, `--engine`, `--terminal`, `--sandbox`, `--effort` and `--system-prompt` of the window. The provider, model, base URL and `--api-key` of the window go to it in its environment, so that no key is on a command line. `chennai` is looked for beside the window and then on `PATH`.

The engine locks an analysis that it has open, so the two interfaces cannot share the atom. The window therefore gives the terminal interface a copy, in a folder below `terminal` in the reports folder, which is removed when the terminal interface ends. The terminal interface works on that copy and does not analyze the code again. The window does that. Findings, decisions and conversations are kept in the project as usual.

The settings page has a Terminal row with Auto, Ghostty, Rex and Off, which shows what the config file says. It also says what was found, which terminal is used, and whether an option or a variable wins over the file. A change applies at once.

`chennai gui --terminal NAME` passes the choice to the window. A window that was started from the Finder takes `CHENNAI_TERMINAL` from your login shell when it has none.

## Ghostty

On macOS, chennai looks for `Ghostty.app` in `/Applications` and `~/Applications` and needs Ghostty 1.3 or newer, which it drives with AppleScript.

The first time, macOS asks whether the program that runs chennai may control Ghostty. chennai waits up to a minute for your answer. If you decline, allow it later in System Settings, under Privacy & Security, Automation. `macos-applescript = false` in the Ghostty config also keeps chennai from opening anything.

A split is made beside the terminal in which the terminal interface runs. When that terminal cannot be found, a new window opens.

## Rex

chennai looks for the `rex` program in the folder that `REX_BIN_DIR` names, then on `PATH` outside of the project, then inside `Rex.app` in `/Applications` and `~/Applications`.

Inside Rex, a split opens to the right of the pane in which chennai runs. Otherwise chennai opens a new tab in a session of the running Rex app, or a new session, and brings the app forward on macOS. It never ends a session or restarts Rex.

## Linux and Windows

On Linux, `ghostty` has to be on `PATH`. Ghostty has no command to make a split there, so everything opens in a new window. `rex` is looked for in `REX_BIN_DIR`, on `PATH`, and in `/usr/bin`, `/usr/local/bin` and `~/.local/bin`.

Windows has neither, and chennai says so.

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
