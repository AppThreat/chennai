# Lesson 1: from the installation to a first finding

You will install chennai, scan a small web shop that has weaknesses on purpose, understand one finding and record a
decision about it. No model, key or account is needed, and the code stays on your machine. The other lessons use the
same project.

## Install

```bash
npm install -g @appthreat/chennai
chennai setup
```

`chennai setup` installs atom, which analyzes Java, JavaScript, TypeScript, Python, PHP and C. There are
[other ways to install](install.md), and the container image `ghcr.io/appthreat/chennai` has every analyzer.

## Copy the sample project

The sample is four Python files in [`docs/lessons/sample`](lessons/sample). Copy them and make a Git repository of
them, which a later lesson needs. Do not run or deploy the sample.

```bash
git clone https://github.com/AppThreat/chennai
cp -R chennai/docs/lessons/sample shop
cd shop
git init -b main
git add .
git commit -m start
```

## Check what a scan needs

```bash
chennai doctor .
```

```
Python, 4 file(s): ready, with atom

Tools
  engine  found      ...
  atom    4.0.13     ...
  cdxgen  13.12.0    ...
```

When something is missing, `doctor` says what and how to install it.

## Scan

```bash
chennai scan
```

The report has six findings. One of them is this:

```
## F-97a45935c684594c: Untrusted input reaches a shell command

**Severity:** High | **Confidence:** Plausible | **CWE:** CWE-78

- **Source:** `app.py`:18 (framework-input)
- **Sink:** `helpers.py`:6 (shell-exec)
- **Proof:** proven: a path connects the claimed source and sink
- **Witness:** app.py:18 `request.args` -> helpers.py:6 `subprocess.check_output(command, shell = True)` (11 steps)
- **Review:** not reviewed (no refuter ran)
- **Fix:** Start the program directly with a list of arguments instead of a shell command line, ...
```

At the end, under Coverage, the report says what it did not assess. Here it names two calls in `helpers.py:10`
that input reaches and that it did not report, with the reason for each.

## Understand it

The start of an id is enough:

```bash
chennai explain F-97a4
```

```
How the value gets there
  1. app.py:18  input enters
       return helpers.ping(request.args.get("host"))
     It is sent by whoever calls the program, for example in a request.
  2. helpers.py:4  it is passed on
       def ping(host):
  3. helpers.py:5  it is put into a text
       command = "ping -c 1 " + host
  4. helpers.py:6  the dangerous call
       return subprocess.check_output(command, shell=True)
```

It goes on with why the call is dangerous, how it is usually fixed, with an example, and what is left for you to
check. To read all findings in a browser, with the code beside each path, run `chennai scan --export html` and open
`.chen/chennai-reports/report.html`.

## Decide

A finding says that a path exists, not that someone can use it. Ask whether a person you do not trust can reach the
first place, and whether the value is checked at a place the path does not show. Then record the answer:

```bash
chennai triage accept F-97a4
chennai triage dismiss F-3e8b --reason "the digest only names cache entries"
chennai triage
```

```
F-1699a4bdda716479  High     Untrusted input reaches the text of an SQL statement  store.py:8  [open]
F-3e8be906904b9d97  High     A password is hashed with a fast algorithm  store.py:12  [dismissed: the digest only names cache entries]
F-97a45935c684594c  High     Untrusted input reaches a shell command  helpers.py:6  [accepted]
...
```

Run `chennai scan` again. The accepted finding now says `Decision: accepted`, and the dismissed one is gone:
`1 finding(s) not asserted and hidden (1 dismissed)`.

## What to notice

The first scan analyzed the project, and the next one used the same analysis, because no file had changed. A
dismissal ends when a statement on the path changes or input arrives from another place, so it cannot hide new code.
The decisions are in `.chen/triage.json`; `.chen` is ignored by Git.

If a scan of your own project finds nothing, run `chennai surface`. It shows where input enters and which calls it
reaches. When it lists no function, chennai does not know the framework, and a `[[source]]` in
[a rule file](scan.md#rules-of-your-own) can name the calls that return input.

## What to try next

Run `chennai` in the folder to see the same findings in the [terminal interface](terminal.md), then go on with:

- [Several projects and a first workflow](lessons/projects-and-workflows.md)
- [Write a rule and test it](lessons/own-rule.md)
- [Review a change before you merge it](lessons/review-a-change.md)
