# Lesson 8: let a model look for more

The rules find paths. A model can look for what no rule covers, such as a missing permission check, try to disprove
what was found, and write a fix that is checked on a copy. You need the `shop` folder of
[lesson 1](../first-finding.md) and the key of a model. A run sends parts of your code to the provider of the model
and costs tokens.

## Set the key and a limit

```bash
export ANTHROPIC_API_KEY=...
chennai scan
```

For another provider set `OPENAI_API_KEY`, `CHENNAI_BASE_URL` and `CHENNAI_MODEL`
([configuration](../configuration.md)). `--token-budget` is a hard limit for an audit, 2,000,000 by default.

## Audit

```bash
chennai audit . --token-budget 200000
```

chennai prints what it does, in an order that the code sets. It starts with the findings of the rules, which cost
nothing:

```
[audit] 6 finding(s) after the rules of `chennai scan`.
```

Then one line starts and one ends each stage: recon, sink-hunter, taint-prover, auth-boundary, bypass-hunter,
supply-chain and reporter. A stage that has nothing to look at is skipped. The refuter comes last and prints for each finding
whether it was upheld, refuted or not assessed. At the end a table shows tokens, turns, findings and time per role,
and the reports are in `.chen/chennai-reports`.

What the stages say and which findings they add differs from run to run and from model to model, so this lesson does
not show any.

## Read the report

Open `.chen/chennai-reports/report.md`. Check three things:

- the Coverage section, which names stages that failed, were cut off by the budget or were refused. Such a run counts
  as incomplete;
- the state of each proof. Only `proven` means that the analyzer reproduced the claim
  ([states](../audit.md#findings-and-their-proofs));
- the findings the refuter rejected, with its reasons. The refuter is a model too, so chennai checks what it says.
  Those it could verify are only in `report.detailed.md`. The others stay in the report with the words "not verified",
  and you decide about them ([grounds](../audit.md#checking-the-findings)).

If a run stopped, `--resume` skips the stages that were completed:

```bash
chennai audit . --resume
```

## Ask for a patch

Take the id of the shell command finding from `chennai triage`:

```bash
chennai patch F-97a4 . --max-patches 1 --test-command "python3 -c 'import ast,pathlib; ast.parse(pathlib.Path(\"helpers.py\").read_text())'"
```

The test command runs code of the project with a shell, so give only one you would run yourself. chennai copies the
project, checks that the analyzer shows the weakness and that the test passes, asks for a fix, applies it to a copy,
analyzes that copy and asks a second agent to find a reason against it. Each patch ends as `verified`, `reviewed`,
`rejected` or `not reviewed`, and is written with `patches.md` to `.chen/chennai-reports/patches/<finding>/`.

Nothing in your project changes. Read the patch, then apply it from the project folder with `git apply`.

## What to notice

`verified` means that the analyzer no longer finds the path and the second agent found nothing against the patch. It
does not mean that the program still behaves as before; your tests and your reading do that.

## What to try next

`--objective "Audit for command injection"` narrows an audit, `--since main` looks only at a change, and
`chennai threat-model init` writes a draft of what the project defends against ([audits](../audit.md)). In the
terminal interface, Ctrl+T `a` runs the same audit beside your work.
