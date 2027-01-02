# Audits with a model

An audit lets a model look for what fixed rules cannot see, such as a missing permission check, and review what the rules found. It needs the key of a model (see [configuration](configuration.md)) and costs tokens. There are two forms: `chennai audit` runs a fixed pipeline, and `--orchestrate` lets a coordinator decide. The lesson [let a model look for more](lessons/audit.md) walks through a run.

## `chennai audit`

[`--orchestrate`](#orchestrated-audits) lets the coordinating model decide which roles to start, in what order and how
often. That suits open exploration, but the shape of the run and its token cost vary. `chennai audit`
runs the same specialist roles in a fixed order that the code sets, so a run is easy to repeat and
to script in CI:

```
recon → sink-hunter → taint-prover → auth-boundary → bypass-hunter → supply-chain → reporter → refuter
```

```bash
chennai audit ./app --json --objective "Audit for command injection and path traversal"
```

`chennai audit` takes several options of `chennai scan` too: `--rules FILE` adds rules of your own, `--baseline FILE`
leaves out the findings that the file lists, `--min-severity` leaves lower severities out of the Markdown reports and
the exports, `--export` also writes `html`, `sarif`, `vdr` or `advisory` files, and `--schema v1` prints the `--json`
document in the old shape.

The rules of [`chennai scan`](scan.md) run first and cost no tokens. The roles get their findings and the paths that
the rules left out, and look for what fixed rules cannot see. The refuter reviews those findings like any other.

Some paths pass a check or a change by the project's own code, such as a filter or a test of a host, which a fixed
rule cannot judge. The scan keeps these as a work queue, with the line of the sink and of the check, and
`bypass-hunter` decides for each one from the code whether input gets past the check. The stage is skipped at no
cost when the queue is empty. The JSON document lists the queue as `checked_paths`. It states no verdict: a path on
it may be safe.

The audit works on every supported target. For Rust, Go, Kotlin and .NET it runs the analyzer of that
language first, and it fails when the analyzer does, because no finding could be proven without one.
A binary, APK or IPA needs a blint report next to it or in the reports directory. All other
languages need a `.atom` file.

Each stage runs as an isolated sub-agent that shares one findings pool, working note, and token
ledger with the others (as with `--orchestrate`), and `reporter` runs at the end of the
pipeline because it records what the others left out. The order of the stages and the limit on cost are fixed; what the model writes in each stage is not.

The audit enforces its token budget, 2,000,000 by default, in which input read from the cache counts
a tenth. Every stage keeps a share that earlier stages cannot use, and a stage at its limit gets one
last turn to record its results. A stage that was cut off, refused by the model or failed is named in
the report, and the run counts as incomplete. When every stage failed or was refused, the command
exits with status 1.

A data flow proves injection-like weaknesses only. A missing authentication check or a weak algorithm
that sits on a proven path is still reported as not assessed by the analyzer. Ctrl-C stops the audit in
order: the reports are written for what was done, and `--resume` goes on from there.

## Evidence from BOMs

An audit also uses what BOM tools record about the project. With [cdxgen](sbom.md)
installed it makes an SBOM with the cryptography of the project and a list of its AI models, services
and agent files, and runs the rules of `cdx-audit` on them. This makes no network requests for rules
and starts no package manager. `--evidence PATH` uses saved BOMs or a dep-scan scan directory instead,
and can be repeated.

A record is a lead and not a finding. The role that gets it reads the code first, and the finding cites
the record id (`E-...`). Three roles join the pipeline when there is something for them to look at:
`crypto` for rules about cryptography that matched, `services-ai` for AI components, and `host` for
records of a host or an image. `supply-chain` works from the leads and does not report vulnerabilities
from the model's memory; when the package rules ran and none matched, it is skipped at no cost.

The move to post-quantum cryptography has its own section in the reports, and is `post_quantum` in the
JSON document. Its items are not vulnerabilities and have no severity. The class, the replacement and
the next step come from cdxgen and dep-scan. Key fingerprints, serial numbers and key material are
removed when a BOM is read.

A saved BOM can be audited without a project, for example one of a host (`obom`), of hardware (`hbom`)
or of an image. Chennai reads the file and collects nothing from a live system.

```bash
chennai audit ./app --evidence ./depscan-reports
chennai audit ./obom.cdx.json
```

## Auditing a change

```bash
chennai audit . --since origin/main
```

With `--since REVISION` an audit looks only at what changed: everything between the merge base with that
revision and the files on disk, uncommitted and new files included. One role, `change-reviewer`, gets the
diff instead of the whole pipeline, and the reporter and the refuter follow it. A finding counts when its
source, its sink or a step of its proof is in a function that the change touches. The others are set
aside in `report.json` with the scope `outside_change`. When nothing changed, no model is called. An atom
or a report that is older than the change is made again in the reports directory.

Such a run says nothing about the rest of the project, and its Coverage section states that. To compare
it with a saved full audit use `chennai diff`, which counts findings outside the change as not seen.

## Findings in dependencies

A finding that starts and ends in a dependency stored in the project (`node_modules`, `site-packages`,
`third_party`, `Pods`, or a `vendor` directory that a package manager filled) is not asserted. The report
lists it under "In dependencies", because the fix is an update or a report to that other project. A flow
from the project's own code into a dependency is still a finding of the project.

## Audit options

- `--pipeline recon,sink-hunter,reporter` overrides the default sequence (names must be discovered
  roles; `reporter` should stay last or you get a warning).
- `--skip-missing-roles` drops unknown role names with a warning instead of erroring.
- `--resume` skips stages that already completed in a prior run and restores findings/notes
  from `.chen/agent-state/`, so interrupted or truncated audits can pick up where they left off.
  Stage progress is saved incrementally after each completed stage.
  State that chennai did not write for the same user is ignored with a warning. In a container, set
  `CHENNAI_STATE_KEY_FILE` to a file on a volume to resume in a later container.
- `--include-low-value` also shows the findings that are not asserted in `report.md`.
  `report.json` always includes all findings.
- `--json` prints the [JSON document](reports.md#json-output) on stdout.
- `--refute-jobs N` sets how many findings the refuter reviews at the same time (4 by default).
- `--no-refute` skips the refuter, and `--reproduce` adds the reproducer (see below).
- `--role-model role=model` and `--role-effort role=effort` set the model and effort of one role.
  Both can be repeated.

The recon stage records candidate dangerous sink call sites in the Process Note's `candidate_sinks`
field (structured as `"file:line sink_api"`), and sink-hunter starts from that list instead of
re-discovering sinks from scratch.

The [reports](reports.md), the working note, and the reconciling run profile
(`.chen/agent-state/profile.json`) are written just as with `--orchestrate`.

## Checking the findings

Refuter. After the pipeline, each asserted finding goes to a new conversation that tries to
disprove it. The refuter gets the claim and the analyzer's proof, but not the title, the notes or
anything else the finder wrote. It has read-only tools, and the analyzed project cannot replace its
prompt. A refutation needs a ground from a fixed list, and every file and line it cites has to exist.
When the refuter gives no valid answer, the finding is marked as not assessed.

The refuter is a model too and can be wrong, so chennai then checks the ground in code. Only a verified
refutation dismisses the finding: it is no longer asserted, and stays in `report.json` and
`report.detailed.md` with the reason. With an unverified refutation the finding stays as it was, with
its severity and confidence. It is in every report with a note, `--fail-on` counts it, and
`chennai triage baseline` leaves it out, so that a person decides about it. `review.check` in
`report.json` has the `state`, `verified` or `unverified`, and the reason.

| Ground          | Verified when |
| --------------- | ------------- |
| `sanitized`     | Every value that reaches the sink passes a check that limits it to known values, such as a look into a fixed list, or is bound as a parameter of an SQL statement. A length check or a function with a safe name is not enough. The program may also make every value itself. |
| `authorized`    | The claim is that an access check is missing (CWE-862, CWE-306 or CWE-425), and every route that leads to the code refuses callers without a right, such as a role, before the code runs. A check that only asks for a login is not enough. For any other weakness this ground stays unverified: an administrator may open a page, and may still not run commands on the host through it. |
| `dead_code`     | No route, entry point or call leads to the function, others cannot call it, and no other line of the project names it. Hidden files, installed packages and files that are no text are searched too, but not the history of git or what is inside compressed archives. |
| `test_code`     | The build tool keeps the file for tests, such as `_test.go`, or it is in a folder of tests or examples and every chain of callers begins there. |
| `duplicate`     | The citation is the sink of another listed finding with the same weakness. |
| `trusted_input`, `out_of_scope` | Only a rule of the threat model says so (see below). The word of the refuter is never enough. |

`sanitized`, `authorized` and `dead_code`, and `test_code` in most languages, need an atom. A project
that chennai reads with golem, rusi, kosi, dosai or blint alone has none, so there these refutations stay
unverified and the reason says what could not be checked. The same holds when the engine fails, stops at a limit or
cannot tell where a value comes from. A resumed audit checks earlier
refutations again, those of threat model rules included, and a refutation
in the report of an earlier chennai, which made no such check, counts as unverified.

Threat model. `chennai threat-model init ./app` writes a draft of `.chennai/threat-model.md` from
what the analyzer reports, without a model, and never overwrites a file. Edit it to say what the
project defends against. An existing `.oss-scanner/threat_model.md` is read when there is no such file.

```yaml
---
untrusted_sources: [framework-input]
trusted_sources: [env-source]
exclude: ["tests/**"]
severity:
  cwe: { command-injection: Critical, CWE-79: Medium }
  entry_points: { cli-source: Medium, "admin/**": Low }
---
Describe in prose what an attacker can and cannot do.
```

Rules refute findings from trusted sources or excluded files. `severity.cwe` sets the severity of a
kind of weakness and `severity.entry_points` caps it. The report names the threat model it used. When
you audit a project you do not trust, read its threat model first, since it can hide findings.

Reproducer. With `--reproduce`, the model writes a test for each asserted finding and chennai runs
it in docker or podman, never outside a container. The container has no network, no capabilities and
none of your environment, the source is mounted read-only, and memory, processes and time are
limited. Only official images that are already present are used, unless `--reproduce-image` names one.
`--reproduce-timeout` sets the seconds one test may run (120 by default).

A finding is `reproduced` when what the runs show fits one of three methods, and chennai alone
compares the runs. Each run is a new container with a new random marker, two at most at a time.

| Method | Used when | Runs and what each has to print |
|---|---|---|
| `marker` | nothing stands between the input and the sink | the test: the marker; with the sink's file emptied: none |
| `bypass` | a check stands on the path | the plain attack input: none; the same input with the check replaced: the marker; the bypass input on the code as it is: the marker; the bypass input with the sink's file emptied: none |
| `access` | an owner, role or login check is missing, or a rule can be broken | the rightful user and the attacker: the marker; the attacker on a route that does check: none; the attack with the sink's file emptied: none. For a broken rule: an honest use: none; the attack: the marker; the attack with the file emptied: none |

A run that takes too long, is killed or cannot start makes the result `error`, so it never counts as
an input that was stopped. The same holds for the plain input, the honest use and the route that does
check when the test did not print `$CHENNAI_DONE` as its last thing: a test that broke off would look
like a refusal otherwise. The reason of a result names the expectation that failed. For a bypass the
model names the lines of the check and what replaces them; chennai compares the lines with the file,
mounts the changed copy over it for one run and leaves the project as it is.

A test that calls a handler directly leaves out the middleware that the program runs before it, and a
middleware can overwrite the value that the attack changes. With an atom, chennai looks up the route
of an access proof and refuses a test that names neither an access check that stands before the
handler nor a reason for leaving it out. The reasons are kept in `route.json`. When no route is
found, the result says that nothing was compared.

No method shows that the claimed weakness printed the marker. A test can be written to notice which
case it is in, the replacement of a check is the model's, and the reference case is one only because
the test says so. Read the test, which is kept under `reproducers/` in the reports directory together
with the inputs and `check.json`. A finding that was not reproduced can still be real.

Another agent can have the same proofs through [the MCP server](agents.md) when you start it with
`--allow-exploits` (`chennai setup agents --allow-exploits` writes that into the agents' settings).
It then offers `prove_finding`, `prove_bypass` and `prove_access` for findings that the session recorded. They use an
official image that is present, or the one that `--exploit-image` names, and pull nothing.

## Orchestrated audits

For a broad audit, `--orchestrate` runs the agent as a coordinator that dispatches focused
sub-agents instead of doing everything in one long conversation. Each sub-agent has a
single job and a minimal toolset:

- recon: maps entrypoints, frameworks, untrusted-input tags, and candidate sinks.
- sink-hunter: locates dangerous sink call sites and proves reachability.
- taint-prover: proves end-to-end source to sink data-flow paths.
- auth-boundary: compares the routes and their protections, and looks for missing and wrong access checks.
- bypass-hunter: works backwards from sinks whose paths have a check, and says whether input gets past it.
- change-reviewer: reviews a change instead of the whole project.
- supply-chain: reviews dependencies for known-vulnerable or suspicious usage.
- crypto: reviews the use of cryptography.
- services-ai: reviews the services and AI models that the project uses.
- host: reviews the host and container setup.
- reporter: records the findings that no other role has recorded yet and writes the summary.

Each sub-agent runs in its own isolated conversation and returns only a short summary to the
coordinator, so the coordinator's context stays small even across a large audit. The sub-agents
share one findings pool and one working note, so results and ruled-out leads accumulate without
duplicated effort. The role prompts live in `tui/agents/roles/`; drop a file with the same name
under `~/.config/chennai/agents/roles/` to override a role for your own workflow. A role file can
name a `model:` and an `effort:` in its front matter. A file with a new name adds a role that the
coordinator can choose, except for `refuter` and `reproducer`, which check the findings after the
pipeline of `chennai audit`. A role file inside the analyzed project (`.chen/agents/roles/`) can
neither choose a model nor raise the effort.

```bash
chennai app.atom --source ./app --orchestrate \
  --ask "Audit for command injection and path traversal"
```

Cost and time are shown. Each sub-agent is timed and its token use measured. During the
run you see a compact per-sub-agent line (`[profile] sink-hunter: 18.2k tok · 12 turns · 1m40s |
run total: …`), and at the end a per-role table with a reconciling total, written to
`.chen/agent-state/profile.json`.

Budgets: Every sub-agent has a per-role turn budget (a role can be cut off and re-spawned
with a narrower objective; its progress persists in the shared note). The whole run also has two
advisory budgets, `--turn-budget` and `--token-budget`, that give a warning to the
coordinator once exceeded but never block a spawn. The single hard stop is `--max-subagents`
(default 8), which guarantees the run terminates.

Set budgets too tight and you can starve the run: the reporter sub-agent, which writes
confirmed weaknesses into the findings report, usually runs last, so an over-aggressive
`--turn-budget` or a small `--max-subagents` may exhaust the allowance on recon and taint-proving
and leave the reporter too little room to record anything. If a run ends with an empty findings
report despite the coordinator describing vulnerabilities, raise these limits (the defaults are
tuned for a full audit) or spawn the reporter earlier.

## Findings and their proofs

When the AI agent identifies a security weakness it records it with the `report_finding` tool: a
title, severity, confidence and CWE, a source and a sink location, and what proves them. With an
atom open that is `proof_expr`, a chen data-flow expression. With another analyzer it is
`proof_ref`, a slice or evidence id from its report, or nothing, in which case the analyzer
searches its report for the claim.

The proof is checked when the finding is submitted. A path only counts when it starts at the
claimed source and ends at the claimed sink, within two lines.

| State          | Meaning                                                   | Confidence      | Asserted             |
| -------------- | --------------------------------------------------------- | --------------- | -------------------- |
| `proven`       | The analyzer reproduced the claim                         | as claimed      | yes                  |
| `matched`      | A pattern of a rule of chennai fits the code              | at most Plausible | unless Low         |
| `mismatch`     | It returned paths or records, none matching the claim     | Low             | no                   |
| `refuted`      | It ran to completion and found nothing                    | Low             | no                   |
| `error`        | It failed, so nothing is known; the proof can be retried  | at most Plausible | unless Low         |
| `not_assessed` | Nothing checked the claim, or not every path was searched | at most Plausible | unless Low         |

`matched` comes only from the rules of [`chennai scan`](scan.md), never from `report_finding`.
`refuted` says what the analyzer found, not that the code is safe, and `error` and `not_assessed`
never mean that a path is unreachable. An atom check reads at most 1000 paths of an expression.
An expression runs once per session when its answer is complete; errors are not remembered.

Findings are merged when they have the same fingerprint, or the same CWE family at the same source
and sink lines. The fingerprint is built from the CWE family, the sink's file, and the
code at the source and the sink, so it does not change when lines are inserted above or a title is
reworded. The record with the better proof is kept.

In headless mode (`--ask`) the findings are written to `report.md` and `report.json` in the reports
directory. `report.md` shows the asserted findings with their state and the two ends of the
witness path, and counts the others. `report.json` holds every finding. A summary line with token
use and finding counts is printed when the run finishes.

## Session working memory

During a single analysis the agent keeps a working note (its confirmed findings, ruled-out
leads, open questions, discovered entry points and planned next steps), updated through the
`process_note` tool.

- The note is shown to the model again whenever it changes, so the model sees its own progress and
  avoids re-investigating a lead it has already dismissed.
- A conversation is only ever added to, never edited. One that grows too large for the model is
  replaced by a new one that opens with your request, a summary of the work and the recorded
  findings. `compaction_tokens` in the config file sets the size at which that happens.
- The working note and findings are saved under `<source_root>/.chen/agent-state/`, each run in `runs/<id>`
  and the findings of all runs in `findings.json` (local only
  and git-ignored), so an interrupted session can resume where it left off.

## Patches

```bash
chennai patch F-89064c1a984ea133 ./app
chennai patch F-89064c1a ./app --test-command "npm test"
```

`chennai patch` writes up to three different fixes for one finding of a saved `report.json`. It works on
copies in a temporary directory and changes nothing in the project. One agent writes the fixes. Code
then applies each to a copy and analyzes that copy again, and a second agent, which is not told what the
first one thought, looks for a reason against it. The patches go to `patches/<finding>/` in the reports
directory, with `patches.md` and `patches.json`. Nothing is committed or pushed. `patches.json` is
sealed with your key and names a digest of each patch and of the files it was made for, so the
[preview of the terminal interface](terminal.md#fixes) can tell a patch of yours from one that came with a
project, and a file that has changed since. Press `F` on a finding to see its patches.

Each patch has one of these states:

- `verified`: the analyzer no longer finds the path, and the reviewer found nothing against the patch.
- `reviewed`: the reviewer found nothing against it and named the line that stops the attack, but the
  analyzer cannot confirm it. Data flow does not see that a value was checked before it was used, so a
  correct check leaves the path in place.
- `rejected`: the patch does not parse, removes a function or the operation itself, gives the dangerous
  call another name, adds a new path to a dangerous call, breaks the tests, or the reviewer found a
  reason against it. The reason is stated.
- `not reviewed`: no second agent gave an answer, for example because the run was stopped.

`--max-patches` (1 to 3, default 3) limits the number of patches and `--token-budget` (default 400000) what
they may cost, `--report` names another saved report, and the model options of `chennai audit` work here
too. The project's own tests run only with `--test-command`, with a shell and outside a container, because they
run code of the project, for at most `--test-timeout` seconds (600 by default). Keys of the model provider are not passed on to them. When the project has a file
`.chennai/patch-guidelines.md`, the first agent follows it for style and method. The command exits with
status 1 when no patch is verified or reviewed. Read every patch before you use it.

For a result of [fuzzing](fuzzing.md#fixing), `--allow-fuzz` tries each patch in a container with the input that failed,
all earlier inputs, a new run of a minute and the regression test that the patch brings. Without the option none of
this runs, and the patch is only reviewed.
