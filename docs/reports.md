# Reports and exports

## The files of a run

Every run with a reports directory writes these files, also when there are no findings:

- `report.md`: the short report, with asserted findings only unless `--include-low-value` is given.
- `report.detailed.md`: every step of each proof, how to repeat the check, the review, the
  reproduction, and the findings that were rejected.
- `report.json`: the same document that `--json` prints, always with all findings.

Each has a coverage section that says which stages ran and what was not assessed. A report without
findings covers only that. Known secret formats are replaced with `***redacted***`, but check a report
before you share it.

`--export html` adds `report.html`, one page to read in a browser or to pass on. It starts with what to do first,
shows each finding with its path beside the code, and ends with what was not assessed. The page loads nothing and
has no script. It contains lines of your code, and a line with what looks like a secret is left out.

`--export sarif,vdr,advisory` adds a SARIF 2.1.0 file for code scanning, a CycloneDX 1.6 vulnerability
disclosure report, and a draft advisory for each confirmed finding. Chennai sends none of them
anywhere. `--min-severity medium` leaves lower severities out of the Markdown reports and exports.

```bash
chennai report .chen/chennai-reports/report.json --format sarif -o report.sarif
```

`chennai report` renders a saved `report.json` again without a model, as `short`, `detailed`, `html`, `sarif`,
`vdr` or `advisory`. It prints the result, or writes it to the file that `-o` or `--output` names. For `html` it takes the code from the project that the report is in, or from `--source DIR`.
Code that has changed since the scan is not shown, and the code in the report takes its place.

```bash
chennai diff old/report.json new/report.json --fail-on new
```

`chennai diff` matches findings by fingerprint. With `--fail-on new` it exits with status 1 when a
finding is newly asserted. It never calls a missing finding fixed, because a model can overlook what it
found before: the finding is "no longer reported" when the new run was complete and had the same
stages, and "not seen" otherwise.

## Proof states

Each finding has a proof with a state. `proven` means that an analyzer showed the claim, as a data-flow path or
as a record in its report. `matched` means that a rule of chennai fits the code at that place
by a pattern or by a name, such as `password`: it is never written as proven, verified or reachable. `refuted`, `mismatch`,
`error` and `not_assessed` are described in [findings and their proofs](audit.md#findings-and-their-proofs).

A result of [fuzzing](fuzzing.md#reading-a-result) has the origin `fuzz` and a proof of the kind `execution`. Its `proven`
means that the program failed on one input in three new processes, and not that an attacker can send that input. Both
values were added to `chennai.audit.v2` and the fingerprints did not change.

`matched` is a value that was added to `chennai.audit.v2`, in the `state` of a proof and of another sink and in
`totals.by_state`. A program that reads the document has to accept it. A `report.json` or recorded finding of
an earlier chennai, which called such a match `proven`, is read as `matched`. Its fingerprint stays, so
decisions about it are kept.

## JSON output

`--json` works with `chennai audit`, `chennai scan` and with `--ask`, with or without `--orchestrate`. Stdout
carries one `chennai.audit.v2` document and all progress goes to stderr. The document is described
by [`schema/chennai.audit.v2.schema.json`](schema/chennai.audit.v2.schema.json).

```bash
chennai ./app --ask "Audit for SQL injection" --json > result.json
```

Its main keys are `mode` (`audit`, `scan`, `orchestrate` or `single`), `analyzers`, `findings` (a flat
list, each with `asserted`, `fingerprint` and a `proof` carrying `state`, `reason` and the
`witness` path, and where they ran a `review` (whose `check` says if the ground of a refutation is [verified](audit.md#checking-the-findings)), `reproduction` (with its `method` and `runs`) and `rating`), `groups` (findings with
one cause), `coverage`, `checked_paths` (paths with a check or change by the project's own code, left out when there is none), `evidence` and `post_quantum` (see [evidence from BOMs](audit.md#evidence-from-boms)), `totals` (with a count per proof state), `stages` and `profile`. Read `asserted`
to decide which findings to act on.

`--schema v1` prints the previous `chennai.audit.v1` shape, where `proof.verified` and
`reachable` are true only for proven findings, so they are false for a `matched` one. It will be removed after one release.
