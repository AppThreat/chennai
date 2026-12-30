# Deciding about findings

## `chennai triage`

Decide about the findings of the last scan or audit. Without a command it lists them with their ids.

```bash
chennai triage
chennai triage dismiss F-38e2 --reason "the name comes from our own table"
chennai triage postpone F-5579 --until 2027-03-31
chennai triage accept F-6fb3
```

The command works on the project in the current directory and on the report of its last run. `--path` names another
project, and `--report` names another saved `report.json`.

The list has the asserted findings, so those that only a pattern suspects, which are `matched` with low
confidence, are not in it. `report.detailed.md` shows them with their ids.

Reports leave out findings that are dismissed or postponed and say how many there are. `--fail-on` does not
count them, and the refuter of an audit does not spend tokens on them. An accepted finding stays, with the
decision beside it. `clear` takes a decision back.

A decision is about the code that you looked at. It ends, and the finding is back, when a statement on the path
changes or input arrives from another place. A change elsewhere, such as in a check that is not on the path,
does not end it. Decisions are kept in `.chen/triage.json` with a seal made from a key in your home directory,
so a project cannot dismiss its own findings, and the file does not work for another user.

A data flow can be dismissed in [the desktop](desktop.md#explore) and [the terminal](terminal.md#output-panel)
interface. When it starts and ends where a finding does, it belongs to that finding: dismissing it dismisses the finding,
and with it every other flow of the finding, which the question for the reason says. Any other flow gets a decision of
its own in the same file. That decision ends when the code of one of its steps changes, and stays when lines only move.
Reports and `chennai triage` list findings, so they do not show it. A model never dismisses a flow.

To start with a project that has many findings, record them as known and look only at new ones:

```bash
chennai triage baseline
```

A baseline leaves out findings that the refuter of an audit refuted on a ground that chennai could not
[verify](audit.md#checking-the-findings), and says how many there are. Accept or dismiss them yourself.

`chennai triage baseline --output baseline.json` writes them to a file for other machines, which `scan` and
`audit` read with `--baseline baseline.json`. Whoever can edit that file can hide findings, so in CI take it from
the target branch and not from the pull request.

The SARIF export contains the findings that are set aside, each with its reason under `suppressions`. GitHub's
documentation of code scanning does not list that property, so the [GitHub Action](lessons/review-a-change.md#in-a-pull-request) removes
them before it uploads the file.

The terminal and desktop interfaces record the same decisions; see [the terminal interface](terminal.md#findings).
