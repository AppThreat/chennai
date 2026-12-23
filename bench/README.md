# chennai-bench

Benchmark harness for measuring chennai analysis quality and token cost against
a curated ground-truth vulnerability corpus.

## Quick Start

```sh
# Build the harness (from workspace root).
cargo build -p chennai-bench

# Run chennai in "audit" mode against all corpus cases.
chennai-bench run --chennai ./target/release/chennai

# Score the results and emit a rollup.
chennai-bench score --results-dir ./bench/results
```

## Subcommands

### `run`

Runs chennai against each corpus case and writes raw JSON results.

```sh
chennai-bench run \
  --corpus ./bench/corpus \
  --chennai ./target/release/chennai \
  --mode audit \
  --mode orchestrate \
  --reps 3 \
  --results-dir ./bench/results \
  --provider anthropic \
  --model claude-sonnet-4-20250514
```

Each `--mode` maps to a distinct chennai invocation (the same objective is fed to all three for a
fair comparison):

| Mode | Invocation |
|------|-----------|
| `audit` | `chennai audit <case> --json --objective "<obj>"` — deterministic fixed pipeline |
| `orchestrate` | `chennai <case> --orchestrate --json --ask "<obj>"` — LLM-driven coordinator |
| `single` | `chennai <case> --json --ask "<obj>"` — flat single-agent |

All three emit the `chennai.audit.v1` schema on stdout; token/turn totals are read from
`profile.totals` in that JSON.

Flags:
- `--corpus DIR` — Corpus root (default: `./corpus`).
- `--chennai PATH` — Path to chennai binary (default: `chennai` on PATH).
- `--mode MODE` — Benchmark mode: `audit`, `orchestrate`, or `single`. Repeatable. Default: `audit`.
- `--reps N` — Repetitions per case × mode. Default: 1.
- `--results-dir DIR` — Output directory for raw JSON results. Default: `./results`.
- `--turn-budget`, `--token-budget`, `--provider`, `--model`, `--api-key`, `--base-url`, `--effort`, `--no-thinking` — Forwarded to the chennai binary.

### `score`

Aggregates raw results against ground truth and emits `rollup.json` + `rollup.md`.

```sh
chennai-bench score --results-dir ./bench/results
```

## Corpus Format

Each corpus case lives in `corpus/<case-name>/` and contains:

1. **`case.toml`** — Metadata and ground truth:
   ```toml
   name = "sqli-java"
   lang = "java"
   source = "vendored"
   description = "SQL injection via string concatenation in JDBC query."

   [[ground_truth]]
   id = "GT-001"
   cwe = "CWE-89"
   severity = "High"
   sink_file = "src/db/QueryExecutor.java"
   sink_line = 20
   sink_code = "stmt.executeQuery(sql)"
   line_window = 5
   must_be_reachable = true
   ```

2. **Source files** — The actual code to be analyzed (under `src/` or any structure).

3. **`build`** (optional) — A build recipe to generate the atom file before analysis.

A `case.toml` that does not load is an error, and `name` must equal the directory name. A repaired
copy of a vulnerable case has `fixed_of = "<case>"` and no ground truth.

### Ground Truth Fields

| Field | Description |
|-------|-------------|
| `id` | Unique identifier for this GT entry. |
| `cwe` | CWE identifier (e.g. `CWE-89`, `CWE-22`). Matched via CWE-family grouping. |
| `severity` | Severity level for documentation. |
| `sink_file` | Sink file path (relative to case root). Matched by basename. |
| `sink_line` | Sink line number. |
| `sink_code` | A snippet that the sink line contains. A test checks it against the source. |
| `line_window` | Half-open window: finding must be within `[line - window, line + window]`. Default: 5. |
| `must_be_reachable` | If true, the finding must be confirmed/reachable to count as a TP. Default: true. |

## Metrics

| Metric | Definition |
|--------|-----------|
| **Recall** | TP / GT total — fraction of ground-truth vulnerabilities found. |
| **FP Rate** | FP / reported findings — fraction of reported findings that are false positives. |
| **Tokens/Confirmed** | Total tokens consumed / number of confirmed findings. |
| **Wall Clock** | Mean elapsed seconds per case. |
| **Turns** | Mean LLM turns per case. |

### Scoring Rules

1. A finding is a **True Positive (TP)** for a ground-truth entry iff:
   - CWE family matches (coarse mapping — see the CWE family mapping below).
   - Sink file matches (basename comparison).
   - Sink line is within `line_window` of the ground-truth sink line.
   - If `must_be_reachable`, the finding must be marked confirmed/reachable.
2. Each finding satisfies at most one GT entry (greedy nearest-line tie-break).
3. Unmatched reported findings → **False Positives (FP)**.
4. Unmatched ground truth → **False Negatives (FN)**.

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
2. Add source files under the directory.
3. Add a `case.toml` with ground-truth entries.
4. Run: `chennai-bench run --chennai ./target/release/chennai --mode audit --reps 1`
5. Run: `chennai-bench score`

## Hold-out Discipline

The `fixtures-holdout/` directory contains cases reserved for formal evaluation.
**Do not** use these cases for development, tuning, or threshold adjustment.
See `fixtures-holdout/README.md` for the contamination guard policy.

## Project Structure

```
bench/
├── Cargo.toml
├── README.md              # This file
├── BASELINE.md            # Placeholder for funded run results
├── src/
│   ├── main.rs            # CLI: run / score subcommands
│   ├── corpus.rs          # Corpus case loading
│   ├── scoring.rs         # Deterministic TP/FP/FN scoring
│   └── report.rs          # Rollup generation (JSON + Markdown)
├── corpus/                # Curated benchmark cases with ground truth
│   ├── sqli-java/
│   ├── path-traversal-go/
│   ├── xss-python/
│   ├── cmdi-node/
│   └── clean-rust/
├── results/               # Raw run results (JSON)
└── fixtures-holdout/      # Held-out cases (not for development)
```
