# Lesson 4: review a change before you merge it

A project with old findings needs a way to judge only what is new. You will add a weakness on a branch, find it with
`--since`, set the old findings aside with a baseline, fix it and set up the same check in GitHub. You need the
`shop` folder of [lesson 1](../first-finding.md), committed on `main`.

## Record what is already there

```bash
chennai scan
chennai triage baseline --output baseline.json
git add baseline.json
git commit -m "Record known findings"
```

```
6 finding(s) are in baseline.json.
```

## Make a change on a branch

```bash
git switch -c archive
cat > archive.py <<'END'
import subprocess

from flask import Blueprint, request

pages = Blueprint("pages", __name__)


@pages.route("/archive")
def archive():
    folder = request.args.get("folder")
    return subprocess.check_output("tar -czf backup.tgz " + folder, shell=True)
END
git add archive.py
git commit -m "Add the archive page"
```

## Look only at the change

```bash
chennai scan . --since main --fail-on high --export sarif
```

```
Limited to the change since `main` (1 files).

## F-e517e680b9c19a00: Untrusted input reaches a shell command

**Severity:** High | **Confidence:** Plausible | **CWE:** CWE-78

- **Source:** `archive.py`:10 (framework-input)
- **Sink:** `archive.py`:11 (shell-exec)

_6 finding(s) not asserted and hidden (6 outside the change). See report.detailed.md and report.json._
```

The exit status is 1 because of `--fail-on high`, and `report.sarif` is in `.chen/chennai-reports`. The baseline
does the same without Git history and reports only the new finding:

```bash
chennai scan . --baseline baseline.json --fail-on high
```

```
_6 finding(s) not asserted and hidden (6 in the baseline). See report.detailed.md and report.json._
```

## Fix it and check again

Change the last line of `archive.py` to:

```python
    return subprocess.check_output(["tar", "-czf", "backup.tgz", "--", folder])
```

```bash
chennai scan . --since main --fail-on high
```

```
No findings to show at these settings.
```

The exit status is 0. Coverage says that code the change does not touch was not looked at. If a new finding is
real and cannot be fixed now, `chennai triage postpone <id> --until <date>` leaves it out until that date.

## Ask your coding agent

A [connected coding agent](../agents.md) does the same scan when you ask it to review your branch against `main`. It
also reads the code around each finding and looks for what no rule covers, such as a check that was removed.

## Let chennai write the remarks

`chennai review` puts what the rules and a model find in the change into a few short remarks, and can post them on the
pull request when you have read them. `chennai review pr` takes the pull request of your branch. The page
[Reviewing pull requests and commits](../review.md) describes it.

## In a pull request

This workflow scans what a pull request changes and shows the findings on its files. On the main branch it scans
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
          baseline: baseline.json
```

The Action exists from version 2.0.0 on. A private repository also needs the permission `actions: read`, and code
scanning has to be available for it; without it, set `upload: false` and read the summary of the job. Pull requests
from forks get no permission to upload, so their findings are only in the summary. In a pull request the Action
reads the baseline, the rule file and the threat model from the target branch, because a pull request could hide its
own findings with them.

<details>
<summary>Inputs and outputs of the Action</summary>

| Input | Default | What it does |
| --- | --- | --- |
| `path` | `.` | The project to scan |
| `changed-only` | `true` | In a pull request, look only at what it changes |
| `fail-on` | | Fail on findings that are at least this severe |
| `min-severity` | | Leave less severe findings out |
| `baseline` | | A file of known findings |
| `rules` | | A file with rules of your own |
| `upload` | `true` | Send the findings to code scanning |
| `fuzz` | `false` | Also [fuzz](../fuzzing.md) the targets that are in the repository. This executes code of the project |
| `fuzz-seconds` | `120` | The seconds of inputs for all fuzz targets together |
| `fuzz-image` | | The image to build and fuzz in, instead of an official one for the language |
| `version` | `2` | The version of chennai to install |
| `executable` | | Use this chennai, and install nothing |

The outputs `sarif`, `report` and `findings` name the two files and the number of findings.
</details>

## What to notice

`--since` counts a finding when its source, its sink or a step of its path is in a function that the change touches.
Uncommitted and new files are part of the change. Keep the baseline on the target branch: whoever can edit it can
hide findings.

## What to try next

Keep two reports and compare them with `chennai diff old.json new.json --fail-on new` ([reports](../reports.md)). An [audit of a change](../audit.md#auditing-a-change) lets a model look at the same diff.
