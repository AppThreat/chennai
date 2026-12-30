# Lesson 2: several projects and a first workflow

You will open two projects in one terminal, move between them, run work beside the interface and read its result.
You need the `shop` folder of [lesson 1](../first-finding.md). No model is needed.

## Make a second project

```bash
mkdir worker
cat > worker/worker.py <<'END'
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/thumbnail", methods=["POST"])
def thumbnail():
    subprocess.run("convert " + request.form["file"] + " small.png", shell=True)
    return ""
END
```

## Open both

From the folder that holds `shop` and `worker`:

```bash
chennai shop worker
```

A strip at the top has a chip for each project, with its number and name. `!` marks one that asks a question, a turning
spinner one that is working, and `✗` one where something failed. What the other project is doing is written after its
chip:

```
 chennai   1 ○ shop   2 ! worker  asks a question
```

Ctrl+T is the key that leads everything about several projects. It shows the list of the keys that may follow.

## Answer the question

Press Ctrl+T and then `2`. The second project has no analysis yet, so it asks before it makes one:

```
... is not analyzed yet.

An atom is a file with a map of the code: ...
1. cdxgen lists the packages that the project uses.
2. atom reads the source code.

Make the atom now?
```

Press `y`. When the analysis and the rules are done, the screen has one finding. Press Ctrl+T and `t` for
the list of projects, with their paths and finding counts. Enter goes to one, Esc leaves the list, and Ctrl+T twice
goes back to the project before.

## Run work beside the interface

Go to `shop` with Ctrl+T `1`. Press Ctrl+T `s` to start a scan and Ctrl+T `b` to make an SBOM. Both run while you
keep reading findings. Then press Ctrl+T `j` for the workflows page:

```
   #   kind     project  state       time found  tokens
 ✓ #1  scan     shop     done          1s     6       -
 ✓ #2  bom      shop     done          3s     0       -
```

Beside the list, or below it on a narrow terminal, are the stages of the chosen run, the folder it wrote to under
`.chen/chennai-reports/runs/` and the end of its log. Press `l` to read the whole log, Esc to return, and Enter to open
the result. `x` stops a run, `r` starts it again and Delete removes it.

![Three projects in the strip at the top and the workflows page](../images/terminal-workflows.svg)

## Runs that need a model

Ctrl+T `a` asks for an objective of an audit. Leave it empty for a full audit, or write `--budget 500000` before the
words to limit the tokens. Without the key of a model the run does not start, and the status line says so:

```
there is no key of a model; set ANTHROPIC_API_KEY or OPENAI_API_KEY...
```

The REPL takes the same runs as commands, for example `:run audit --budget 500000 command injection` or `:run scan`.

## Close and come back

Ctrl+T `w` closes the project on screen. Leave with `q`, pressed twice. Start `chennai` again with no path:

```
Open when chennai was last left:
  1  .../shop
  2  .../worker
Enter opens the current folder. Numbers such as 1 2 open those instead, a all of them, q leaves:
```

## What to notice

A question in one project waits there and does not stop the others. A workflow writes into a folder of its own and
never changes your code. How many engines, analyzers, model calls and workflows run at once is set in the
[`[limits]` table](../terminal.md#limits).

## What to try next

Open a third project with Ctrl+T `o`. Then [review a change](review-a-change.md), or
[use the desktop interface](desktop.md), which keeps the same list of projects.
