# From the installation to a first finding

This page takes a project from nothing to a finding that somebody has decided about. It needs no model, no key
and no account. The code stays on your machine.

## Install

```bash
npm install -g @appthreat/chennai
chennai setup
```

`chennai setup` installs atom, which analyzes Java, JavaScript, TypeScript, Python, PHP and C. The analyzers for
Go, Rust, Kotlin and .NET come with a script of this repository:

```bash
bash scripts/setup.sh --no-blint
```

The container image `ghcr.io/appthreat/chennai` has all of them.

`chennai doctor my-project` says whether something is still missing for the languages of your project, and how to
install it.

## Scan

```bash
cd my-project
chennai scan
```

The first scan analyzes the project, which takes seconds for a small one and minutes for a large one. The next
one uses the same analysis until a file changes. A finding looks like this:

```
## F-5579083a6b89bab7: Untrusted input reaches a shell command

**Severity:** High | **Confidence:** Plausible | **CWE:** CWE-78

- **Source:** `app/views.py:19` (framework-input)
- **Sink:** `app/views.py:21` (shell-exec)
```

It says that a path exists from input to a dangerous call. Nobody has looked at it yet, and it can be harmless.
The section Coverage at the end says what was not looked at and which paths were left out, with the reason.

If nothing is found, look at `chennai surface`. It shows where input enters and which calls it reaches. When it
lists no function, chennai does not know the framework of the project, and a `[[source]]` in
[a rule file](../README.md#rules-of-your-own) can name the calls that return input.

## Understand and decide

```bash
chennai explain F-5579
```

This tells the path in words, with the usual fix. To read all findings in a browser, with the code beside each
path, run `chennai scan --export html` and open `.chen/chennai-reports/report.html`. Two questions are left for you: can someone you do not trust
reach the first place, and is the value checked somewhere that the path does not show? Then record the answer:

```bash
chennai triage accept F-5579
```

```bash
chennai triage dismiss F-5579 --reason "the host comes from our own table"
```

A dismissed finding stays away until the code on its path changes.

Start `chennai` in the project to look at the same findings in the terminal interface, with the code beside the
path, or `chennai gui` for [the same in a window](desktop.md).

## In a pull request

This workflow scans what a pull request changes and shows the findings in its files. On the main branch it scans
everything, so that code scanning knows which findings are old.

```yaml
name: chennai
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: AppThreat/chennai@v2.0.0
        with:
          fail-on: high
```

The Action exists from version 2.0.0 on. A private repository also needs the permission `actions: read`, and code
scanning has to be available for it; without it, set `upload: false` and read the summary of the job. Pull
requests from forks get no permission to upload, so their findings are only in the summary.

| Input | Default | What it does |
| --- | --- | --- |
| `path` | `.` | The project to scan |
| `changed-only` | `true` | In a pull request, look only at what it changes |
| `fail-on` | | Fail on findings that are at least this severe |
| `min-severity` | | Leave less severe findings out |
| `baseline` | | A file of known findings |
| `rules` | | A file with rules of your own |
| `upload` | `true` | Send the findings to code scanning |
| `version` | `2` | The version of chennai to install |
| `executable` | | Use this chennai, and install nothing |

The outputs `sarif`, `report` and `findings` name the two files and the number of findings.

For a project with many old findings, record them once and commit the file:

```bash
chennai triage baseline --output .github/chennai-baseline.json
```

Then add `baseline: .github/chennai-baseline.json`. In a pull request the Action reads this file, the rule file and
the threat model from the target branch, because a pull request could hide its own findings with them.

## Go on

[`chennai audit`](../README.md#deterministic-audits-chennai-audit) lets a model look for weaknesses that no rule
covers, such as a missing permission check, and review the findings of the scan. That needs a key and costs
tokens.
