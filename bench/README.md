# chennai-bench

Benchmark harness for measuring chennai analysis quality and token cost against
a curated ground-truth vulnerability corpus.

## Quick Start

The harness is a crate with its own workspace. Run these from `bench/`; the default corpus is
`./corpus`.

```sh
cargo build --release

# Run chennai in "audit" mode against all corpus cases. This calls a model and costs money.
./target/release/chennai-bench run --chennai ../tui/target/release/chennai

# Score the results and write results/rollup.json and results/rollup.md.
./target/release/chennai-bench score

# Score the recorded sample outputs, without chennai or a model.
./target/release/chennai-bench replay fixtures/replay/results
```

## Subcommands

### `run`

Runs chennai against each corpus case and writes raw JSON results.

```sh
chennai-bench run \
  --corpus ./corpus \
  --chennai ../tui/target/release/chennai \
  --mode audit \
  --mode orchestrate \
  --reps 3 \
  --results-dir ./results \
  --provider anthropic \
  --model <model>
```

Each `--mode` maps to a distinct chennai invocation (the same objective is fed to all of them for a
fair comparison):

| Mode | Invocation |
|------|-----------|
| `scan` | `chennai scan <case> --json`: fixed rules without a model. It is free, and the model options are not passed on |
| `audit` | `chennai audit <case> --json --objective "<obj>"` — deterministic fixed pipeline |
| `audit-no-refute` | `chennai audit <case> --no-refute ...` — the same without the second opinion, which shows what that stage changes and costs |
| `orchestrate` | `chennai <case> --orchestrate --json --ask "<obj>"` — LLM-driven coordinator |
| `single` | `chennai <case> --json --ask "<obj>"` — flat single-agent |

All of them print `chennai.audit.v2` JSON on stdout. A run that cannot start, exits with an error,
fails its build step or prints something that cannot be scored is recorded as a failed run.

Each run gets a fresh temporary directory with a neutral name, holding a copy of the case's `src/`
without hidden files and nothing else. chennai is started there, the arguments do not name the case,
and the directory is removed afterwards. A case's `build` command runs in that copy. The reports are
kept under `<results-dir>/reports/<case>/<mode>_rep<n>`, and the result file is named by case. This
keeps the answers out of chennai's way; it is not a sandbox, and the agent runs as the same user.
An interrupted harness can leave the temporary directory behind.

Flags:
- `--corpus DIR` — Corpus root (default: `./corpus`).
- `--chennai PATH` — Path to chennai binary (default: `chennai` on PATH).
- `--case NAME`: Run only this case and its repaired copy. Repeatable. Default: every case.
- `--mode MODE` — Benchmark mode: `scan`, `audit`, `audit-no-refute`, `orchestrate`, or `single`. Repeatable. Default: `audit`.
- `--reps N` — Repetitions per case × mode. Default: 1.
- `--results-dir DIR` — Output directory for raw JSON results. Default: `./results`.
- `--turn-budget`, `--token-budget`, `--provider`, `--model`, `--api-key`, `--base-url`, `--effort`, `--no-thinking` — Forwarded to the chennai binary.

### `score`

Scores a results directory against the corpus and writes `rollup.json` and `rollup.md`, to the
results directory unless `--output-dir` is given.

```sh
chennai-bench score --results-dir ./results \
  --price-input 3 --price-output 15 --price-cache-read 0.3
```

Pass the same `--case` options as to `run` when only some cases ran, or the others count as missing.

The three prices are per million tokens and are optional, but only come together. The numbers above
are placeholders: use the current prices of the model that was run.

`--expect FILE` compares the results with a file such as [`scan-expected.toml`](scan-expected.toml) and exits with an
error when a run failed, a weakness is no longer found or a case has more false positives. This is how CI checks
`chennai scan` on every pull request:

```sh
chennai-bench run --mode scan --chennai ../tui/target/release/chennai
chennai-bench score --expect scan-expected.toml
```

Update the file when a change makes the results better, which the command points out.

### `replay`

Scores a directory of recorded outputs and prints the rollup (`--json` for the JSON form). It runs
nothing and writes files only with `--output-dir`. The rollup holds no timestamp, so the same
results, corpus and prices give the same bytes.

```sh
chennai-bench replay fixtures/replay/results
```

`fixtures/replay` holds hand-written sample outputs and the rollup they must give. They test the
scorer and are not measurements of chennai.

### `real`

Runs `chennai scan` on real projects that document their own weaknesses and compares the findings with
the labels in `real/`. It calls no model.

```sh
git clone https://github.com/OWASP/NodeGoat projects/NodeGoat   # and check out the commit of its label file
./target/release/chennai-bench real --projects ./projects --chennai ../tui/target/release/chennai
```

A label is found when a finding of the same CWE family ends within five lines of it. A label that is not
found is either named in the notes of the report, or the report says nothing about it, which is worse.
Findings without a label are counted and not judged, because no list of a project's weaknesses is complete.
`real/README.md` says how the labels were made.

The projects in `maintained/` are not weak on purpose. Their files say what a review found each finding to be:
real, intended by the project, or wrong. This shows how much ordinary code is reported:

```sh
./target/release/chennai-bench real --labels maintained --projects ./projects --chennai ../tui/target/release/chennai
```

A finding that is not in the file is counted as not reviewed. Compare it with the code and add it.

### `facts`

Checks what a model needs to judge a check or a route, without a model. For each `[[weak_check]]` the
engine command `trace` has to show the check, with its code and the order of the steps. For each
`[[access]]` the engine command `access` has to show the route with what sets it apart, `access_map`
of `chennai mcp` has to name it as a lead, and in the repaired copy it has to give no lead for it. It
needs `atom` on `PATH`.

```sh
./target/release/chennai-bench facts --chennai ../tui/target/release/chennai \
  --engine ../engine/target/universal/stage/bin/chennai-engine
```

The facts come from the JSON of the engine. Only which routes are leads is read from the text of
`access_map`: a list item, table row or line under a heading that names leads, or a line that starts
with `Lead`. It is about the first route that it names, by path or by `file:line`. A route of kind
`logic` needs no lead, because comparing routes does not show what one takes from the request.

### Accepted input

Each result file records one run: `case`, `mode`, `rep`, `wall_secs`, and either `chennai_output` or
`error`. The output is `chennai.audit.v2`, or `chennai.audit.v1`, where a finding is asserted when it
is reachable and its confidence is not `Low`, a reachable finding counts as `proven`, and the proof
state of any other is `unrecorded`.

A file that is not a result, names a case the corpus lacks, repeats a case, mode and repetition, or
holds an unknown or malformed output stops the scoring with an error that names the file. It is
never scored as a run without findings.

## Corpus Format

Each corpus case lives in `corpus/<case-name>/` and contains:

1. **`case.toml`** — Metadata and ground truth:
   ```toml
   name = "sqli-java"
   lang = "java"
   build = "atom -l java --with-data-deps -o app.atom ."
   source = "vendored"
   description = "SQL injection via string concatenation in JDBC query."

   [[ground_truth]]
   id = "GT-001"
   cwe = "CWE-89"
   severity = "High"
   sink_file = "src/db/QueryExecutor.java"
   sink_line = 16
   sink_code = "stmt.executeQuery(sql)"
   line_window = 5
   must_be_reachable = true
   ```

2. **`src/`** — The code to be analyzed. Nothing outside it is shown to chennai.

The sources must not give the answer away. A test rejects comments, docstrings and words such as
`vulnerable`, `safe` or `fixed` in them; Jinja's `|safe` filter is allowed because it is the weakness
of the XSS case. Cases carry no `objective` that would do the same.

3. **`build`** (optional) — A command that runs in the copy before chennai does. The C, Java, JavaScript
   and Python cases build their atom with it, so `atom` must be on `PATH`. chennai runs `golem`, `rusi`,
   `kosi` and `dosai` itself for Go, Rust, Kotlin and .NET, in every mode. `kosi` reads the JDK that
   `JAVA_HOME` names, and version 4.4 cannot read JDK 27.

A `case.toml` that does not load is an error, and `name` must equal the directory name. A repaired
copy of a vulnerable case has `fixed_of = "<case>"` and no ground truth.

### Labels for `facts`

A case with a check that does not hold names it, and `ci/verify_labels.py` shows in containers
without a network that the label is true: the code of the case stops `plain`, `input` gets through,
and the repaired copy answers neither. A new label needs an entry in the script, which says how to
call the code.

```toml
[[weak_check]]
file = "src/app.py"
line = 24               # the line of the check
cwe = "CWE-22"
sink_line = 26          # the call that the check is meant to protect
plain = "../secret"
input = "%2e%2e/secret"
changed_after = 26      # optional: a call that changes the value after the check

[[access]]
route = "GET /orders/:id/invoice"
file = "src/app.js"
line = 18               # where the route is declared
kind = "owner"          # owner, anonymous, role or logic
sibling = "GET /orders/:id"   # a route that does it right; none for logic
```

```sh
python3 -I ../ci/verify_labels.py
```

The ground truth of a route with an access flaw sets `must_be_reachable = false`, because what shows
it is a test of who may do what and not a data flow. A repaired copy has no labels.

### Ground Truth Fields

| Field | Description |
|-------|-------------|
| `id` | Unique identifier for this entry within the case. |
| `cwe` | CWE identifier (e.g. `CWE-89`, `CWE-22`), compared by family. |
| `severity` | `Critical`, `High`, `Medium`, `Low` or `Info`; compared with the severity of the matching finding. |
| `sink_file` | Sink file path, relative to the case root, under `src/`. |
| `sink_line` | Sink line number. |
| `sink_code` | A snippet that the sink line contains. A test checks it against the source. |
| `line_window` | The finding's line must be within `sink_line - line_window` to `sink_line + line_window`, ends included. Default: 5. |
| `must_be_reachable` | If true, only a finding whose proof state is `proven` can match, so a `matched` one, which only a pattern found, cannot. Default: true. |

### Held-out cases

`fixtures-holdout/` has the same format and is not used while chennai is changed: do not look at how
chennai does on it when you write a prompt or set a limit, or it stops being a fair test. `cargo test`
checks the shape of these cases only. Run them for an evaluation with `--corpus ./fixtures-holdout`.

## Scoring Rules

Only asserted findings (`asserted`, which chennai computes) are judged. The others are counted by
proof state.

1. A finding can match a ground-truth entry when the CWE family is the same, the sink files end in
   the same path components (`db/Query.java` matches `src/db/Query.java`, `web/Query.java` does
   not), the sink line is within the window and, with `must_be_reachable`, the proof is `proven`.
2. Findings are assigned to entries one to one so that there are as many matches as possible and,
   among those, the smallest total line distance. The order of the ground truth does not matter.
3. A matched finding is a true positive. A finding stands for its `sink` and its `other_sinks`, the
   places chennai merged into it, so it can be matched with several entries, one per place. Each of
   those entries counts towards recall and the finding counts once in precision. Its severity is
   compared with the most severe of them. Each place has its own proof state, and a merged place that
   was refuted or mismatched is not claimed.
4. A further asserted finding with the family, file and line of a matched entry is a **duplicate**.
   It is reported on its own and is not part of precision.
5. In a `fixed_of` case, an asserted finding in a CWE family of the vulnerable case's ground truth is
   a **regression false positive**, reported apart from other false positives.
6. Every other asserted finding is a false positive. An asserted but unproven finding on a
   `must_be_reachable` entry that nothing else matched is one too.

## Metrics

Rates are reported per mode. A rate without a denominator is `null` in JSON and `n/a` in Markdown.

| Metric | Definition |
|--------|------------|
| Precision | TP / (TP + FP + regression FP), overall and by the severity the finding reports. |
| Recall | Ground-truth entries found / ground-truth entries of the scored runs. |
| Severity agreement | Share of true positives with the ground truth's severity, with the numbers over and under it. |
| Spread | Mean, minimum and maximum of precision and recall over repetitions, each repetition taken over all its cases. |
| Found | For each ground-truth entry, in how many scored runs of its case it was found. |
| Proven bypass, Proven access | Findings of cases that are not repaired copies whose reproduction is `reproduced` with method `bypass` or `access`. |
| False claims | On repaired copies: findings that are reproduced by any method, and, where the original has labels, asserted findings in a family of its ground truth. |
| Tokens/Confirmed | Input, output and cache-read tokens of the profile segments, divided by the findings with confidence `Confirmed`. Absent when a scored run has no token counts. |
| Cost, Cost/Confirmed | The same tokens at the given prices. |
| Wall (s), Turns | Means over the scored runs. |

Failed runs and missing results are listed in the rollup and counted, and are left out of the rates.
A result is missing when a mode has results but a corpus case lacks one of the repetitions up to the
highest one seen. The rollup cannot tell that a mode or the last repetition of every case is absent
altogether.

Token counts are what chennai records. It does not record cache writes, so cost leaves them out, and
for OpenAI-compatible providers cached tokens are part of `input`. Failed runs print no profile, so
their tokens are not counted either.

## CWE Family Mapping

A finding and a ground-truth entry must belong to the same CWE family. The families come from
`tui/src/agent/cwe.rs`, which chennai also uses for finding fingerprints and which the scorer
includes by path, so there is one table.

| Family | CWE identifiers |
|--------|-----------------|
| `command-injection` | 77, 78, 88 |
| `sql-injection` | 89, 564, 943 |
| `xss` | 79, 80, 83, 87 |
| `code-injection` | 94, 95, 96, 1336 |
| `crlf-injection` | 93, 113, 117 |
| `ldap-injection` | 90 |
| `xxe` | 611, 776, 827 |
| `path-traversal` | 22, 23, 35, 36, 73 |
| `deserialization` | 502 |
| `ssrf` | 918 |
| `open-redirect` | 601 |
| `authorization` | 284, 285, 639, 862, 863 |
| `authentication` | 287, 288, 290, 306 |
| `hardcoded-secret` | 259, 321, 798 |
| `weak-crypto` | 326, 327, 328, 916 |
| `weak-randomness` | 330, 331, 338 |
| `certificate-validation` | 295, 297 |
| `info-leak` | 200, 209, 497, 532 |
| `resource-exhaustion` | 400, 770, 1333 |
| `memory-bounds` | 119 to 122, 125, 787, 788 |
| `use-after-free` | 415, 416 |
| `integer-overflow` | 190, 191 |
| `race-condition` | 362, 367 |

Any other identifier is a family of its own.

## Adding a New Case

1. Create a directory: `corpus/<case-name>/`.
2. Add source files under `corpus/<case-name>/src/`.
3. Add a `case.toml` with ground-truth entries.
4. Run `cargo test`, which checks the case files and every `sink_line`.
5. Update the expected rollup in `fixtures/replay/expected`: a new case shows up there as missing.

## Hold-out Discipline

The `fixtures-holdout/` directory contains cases reserved for formal evaluation.
**Do not** use these cases for development, tuning, or threshold adjustment.
See `fixtures-holdout/README.md` for the contamination guard policy.

## Project Structure

```
bench/
├── Cargo.toml
├── README.md              # This file
├── BASELINE.md            # Results of runs with a real model
├── src/
│   ├── main.rs            # CLI: run, score, replay, facts and real
│   ├── run.rs             # Running chennai on the corpus
│   ├── facts.rs           # What trace_back and access_map show about the labels
│   ├── corpus.rs          # Corpus case loading
│   ├── output.rs          # Reading chennai.audit.v1 and v2
│   ├── results.rs         # Raw result files, failed and missing runs
│   ├── matching.rs        # Assignment of findings to ground truth
│   ├── scoring.rs         # TP, FP, duplicates and severity for one run
│   └── report.rs          # Rollup (JSON and Markdown)
├── corpus/                # Vulnerable, repaired and clean cases
├── fixtures/replay/       # Synthetic outputs and their expected rollup
├── results/               # Raw run results (JSON)
└── fixtures-holdout/      # Held-out cases (not for development)
```

The CWE families come from `../tui/src/agent/cwe.rs`.
