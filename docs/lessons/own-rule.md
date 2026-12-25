# Lesson 3: write a rule and test it

The sample shop writes the name of a user into its audit log as it arrives. No built-in rule knows that this log
matters. You will write a rule for it, test the rule against samples and scan with it. You need the `shop` folder of
[lesson 1](../first-finding.md).

## Look at the code

`app.py` calls `audit.write("login of " + request.form["name"])`, and `audit.py` passes the line to `log.info`. A
value with a line break can make a second, false line in the log.

## Write the rule

```bash
mkdir rules samples
cat > rules/team.toml <<'END'
[[rule]]
id = "log-forging"
cwe = "CWE-117"
severity = "medium"
reaches = "the audit log"
sink = [{ calls = ["info"], arguments = [1] }]
checks = ["one_line"]
remediation = "Take line breaks out of the value."
END
```

`sink` names the dangerous call and which argument counts, and `checks` names a function that makes a value safe.

## Write samples

Mark each line that the rule has to find with a comment `scan: <id>`. Lines without a mark must not be found.

```bash
cat > samples/app.py <<'END'
import logging

from flask import Flask, request

app = Flask(__name__)
log = logging.getLogger("audit")


def one_line(value):
    return value.replace("\n", " ").replace("\r", " ")


@app.route("/bad")
def bad():
    log.info("login of " + request.args.get("name"))  # scan: log-forging
    return ""


@app.route("/good")
def good():
    log.info("login of " + one_line(request.args.get("name")))
    return ""
END
chennai test-rules samples --rules rules/team.toml
```

```
1 of 1 marks found
```

The exit status is 0. Progress of the analysis is printed on stderr.

## See it fail

Change `checks = ["one_line"]` to `checks = []` and test again. The repaired function is now reported too:

```
unmarked log-forging app.py:21
1 of 1 marks found
```

The exit status is 1. Put the check back. If the rule names a call that is not there, for example
`calls = ["debug"]`, the output is `missed   log-forging app.py:15` and `0 of 1 marks found`.

## Scan with the rule

```bash
chennai scan . --rules rules/team.toml
```

```
## F-009c91522ea135c4: Untrusted input reaches the audit log

**Severity:** Medium | **Confidence:** Plausible | **CWE:** CWE-117

- **Source:** `app.py`:39 (framework-input)
- **Sink:** `audit.py`:7 (\*)
- **Witness:** app.py:39 `request.form["name"]` -> audit.py:7 `log.info(line)` (6 steps)
- **Fix:** Take line breaks out of the value.
```

The Coverage section states that the rules of `team.toml`, with the hash of the file, were used beside the built-in
ones.

## What to notice

A sink given by `calls` alone matches calls to code outside the project, such as `log.info`. In the Python sample, a
rule that named the project's own function `audit.write` found nothing, so name the library call where the value
ends up. A rule file in the project at `.chennai/rules.toml` is used only when `--rules` names it, because a project
could hide findings with it. Rules in `~/.config/chennai/rules.toml` are always used.

## What to try next

`chennai scan --list-rules` prints the built-in rules with their CWE and analyzers, and `disable = ["debug-server"]`
switches one off. The full format, with `[[call]]`, `[[source]]` and `[[validator]]`, is in
[rules of your own](../scan.md#rules-of-your-own).
