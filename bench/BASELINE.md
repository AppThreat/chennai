# Benchmark baseline

Results of runs with a real model. Each entry names the commit, the model and the cases, because numbers
from different cases or models cannot be compared. To add one, run `chennai-bench run` and
`chennai-bench score`, and copy the tables of `rollup.md`.

| Date | Commit | Model | Mode | Cases | Precision | Recall |
|------|--------|-------|------|-------|-----------|--------|
| 2026-12-23 | `021638c` | GLM-5.3-Flash, effort low | audit | 3 pairs, 1 repetition | 30.0% | 100.0% (3 of 3) |
| 2026-12-23 | the commit that adds `chennai scan` | none | scan | all 21, 1 repetition | 100.0% | 90.0% (9 of 10) |

## 2026-12-28: atom 4.0.14 and chen 4.0.20

Without a model. "Before" is chennai at `b591862` with atom 4.0.13 and chen 4.0.16; "now" is this change with atom
4.0.14 and chen 4.0.20, on macOS with Apple silicon. The corpus of 43 cases gave the same verdicts both times
(precision 93.3%, recall 70.0%), and its mean wall time for a case fell from 5.5 s to 1.8 s. The three Rust cases
did not run, before or now, because the temporary home directory had no Rust toolchain.

Seconds are those of a first and a second `chennai scan` of the same checkout, on a machine that was doing other
work, so small differences mean nothing.

| Project | Findings before | Findings | Seconds before | Seconds now |
|---|--:|--:|--:|--:|
| NodeGoat | 43 | 43 | 18.9, 19.6 | 18.5, 20.3 |
| DVWA | 78 | 82 | 32.7, 18.7 | 9.1, 17.2 |
| pygoat | 85 | 85 | 39.5, 27.0 | 15.1, 7.9 |
| VAmPI | 3 | 3 | 9.2, 9.8 | 3.8, 4.1 |
| java-sec-code | 57 | 57 | 16.2, 13.2 | 6.0, 5.9 |
| juice-shop | 43 | 43 | 39.2, 41.4 | 37.5, 34.1 |
| Damn_Vulnerable_C_Program | 184 | 184 | 9.0, 9.4 | 12.4, 9.9 |
| hiredis | 17 | 17 | 14.2, 14.8 | 14.8, 15.4 |
| spring-petclinic | 0 | 0 | 6.4, 6.2 | 2.6, 2.7 |
| kanboard | 2 | 5 | 58.5, 60.8 | 80.9, 76.6 |

`chennai-bench real` over DVWA, Damn_Vulnerable_C_Program, NodeGoat, VAmPI, java-sec-code, juice-shop and pygoat
found 273 of 439 labels before and 274 now (the new one is in DVWA), with 204 findings without a label before and
207 now.

The new findings in DVWA are two uses of AES in ECB mode, and two reports of path traversal that are wrong
(`instructions.php`, where input only chooses an entry of a fixed table, and an `unlink` of a temporary file). Those of
kanboard are two places that switch certificate checks off when a setting says so, and one report of path traversal
on the path of an uploaded file.

## 2026-12-24: templates, Android, .NET and checks in other functions

`chennai-bench real` for the projects of the two entries below, with atom 4.0.13, chen 4.0.16, cdxgen-plugins-bin
4.7.2 and cdxgen 13.12.0. "Before" are the rules of those entries. Projects whose numbers did not change are left out.

| Project | Labels | Found before | Found | Repaired code reported before | Now | Without a label before | Now |
|---|--:|--:|--:|--:|--:|--:|--:|
| dvcsharp-api | 6 | 2 | 6 | 0 | 0 | 4 | 4 |
| DVWA | 103 | 47 | 47 | 2 | 0 | 24 | 24 |
| InsecureShop | 10 | 2 | 10 | 0 | 0 | 0 | 9 |
| NodeGoat | 33 | 10 | 29 | 0 | 0 | 4 | 11 |
| pygoat | 49 | 37 | 41 | 0 | 0 | 33 | 33 |
| WebGoat | 58 | 26 | 29 | 1 | 0 | 19 | 19 |
| All twelve | 559 | 298 | 336 | 9 | 6 | 227 | 243 |

| Maintained project | Findings before | Findings | Real | Intended | Wrong |
|---|--:|--:|--:|--:|--:|
| flask-admin | 5 | 0 | 0 | 0 | 0 |
| healthchecks | 0 | 2 | 0 | 2 | 0 |
| hiredis | 19 | 15 | 0 | 1 | 14 |
| linkding | 7 | 6 | 0 | 1 | 5 |
| All ten | 47 | 39 | 0 | 17 | 22 |

The rules were written while looking at these projects, so the numbers say that known gaps were closed and not
what to expect elsewhere. Of the 26 labels that the templates added, 8 are about stored data and have low
confidence. On two projects that were not used for the labels the Android and .NET rules did worse: 6 of 14
findings in SimplCommerce were right, and 7 of 8 in Feeder. The 14 calls that are now left out because of a
check in another place were each compared with the code, and the check holds in all of them.

Several of these scans say that they are not complete, for example because a file is too large or a template
could not be connected with the code. What such a scan does not report is not known to be safe.

## 2026-12-24: ten maintained projects without a model

`chennai-bench real --labels maintained` with atom 4.0.12, chen 4.0.15 and golem of cdxgen-plugins-bin 4.7.1. AI
agents compared every finding with the code; `maintained/` has the verdicts and the reasons. "Before" is the number
of findings with the rules of the previous entry.

| Project | Before | Findings | Real | Intended | Wrong |
|---|--:|--:|--:|--:|--:|
| flask-admin | 53 | 5 | 0 | 0 | 5 |
| healthchecks | 37 | 0 | 0 | 0 | 0 |
| hiredis | 92 | 20 | 0 | 1 | 19 |
| kanboard | 5 | 2 | 0 | 1 | 1 |
| kutt | 14 | 2 | 0 | 2 | 0 |
| linkding | 10 | 7 | 0 | 1 | 6 |
| miniflux | 9 | 7 | 0 | 5 | 2 |
| miniserve | 0 | 0 | 0 | 0 | 0 |
| spring-petclinic | 2 | 0 | 0 | 0 | 0 |
| uptime-kuma | 5 | 5 | 0 | 5 | 0 |
| All | 227 | 48 | 0 | 15 | 33 |

None of the findings is a weakness that should be repaired, so in code like this a finding is a place to look at and
no more. The rules were changed after looking at these projects, so the second number is too good for code
that nobody has looked at. The wrong findings that are left are mostly lengths and pointers in C that are checked
in the line above or in the caller, and names of files that the program makes itself.

The labels of the entry below were measured again with these rules: the same 298 of 559 were found, with
227 findings without a label.

## 2026-12-24: twelve real projects without a model

`chennai-bench real` with the labels in `real/`, atom 4.0.12, chen 4.0.15 and the current golem, kosi, rusi
and dosai. "Found before" is the same measurement without the rules for calls that atom has no tag for,
for document databases, for XML parsers of Java, for keys in the code, and for TLS and unsafe code.

| Project | Labels | Found before | Found | Named | Not mentioned | Repaired code reported | Without a label |
|---|--:|--:|--:|--:|--:|--:|--:|
| crAPI | 37 | 14 | 21 | 2 | 14 | 0 | 13 |
| Damn_Vulnerable_C_Program | 156 | 97 | 97 | 0 | 59 | 1 | 93 |
| dvcsharp-api | 6 | 1 | 2 | 0 | 4 | 0 | 4 |
| DVWA | 103 | 25 | 47 | 6 | 50 | 2 | 24 |
| govwa | 9 | 1 | 1 | 1 | 7 | 0 | 0 |
| InsecureShop | 10 | 1 | 2 | 0 | 8 | 0 | 0 |
| java-sec-code | 66 | 13 | 39 | 1 | 26 | 5 | 9 |
| juice-shop | 30 | 7 | 15 | 3 | 12 | 0 | 27 |
| NodeGoat | 33 | 4 | 10 | 0 | 23 | 0 | 4 |
| pygoat | 49 | 11 | 37 | 3 | 9 | 0 | 33 |
| VAmPI | 2 | 0 | 1 | 0 | 1 | 0 | 1 |
| WebGoat | 58 | 13 | 26 | 9 | 23 | 1 | 21 |
| All | 559 | 187 | 298 | 25 | 236 | 9 | 229 |

These rules were written after looking at what the first measurement missed, so the second number says how
well the known gaps were closed and not how many weaknesses chennai finds in another project. The labels
that are left are mostly templates of pages, which no analyzer reads, input that passes through a session or
a database, and the Android and C# calls that kosi and dosai do not list. The repaired code that is
reported is guarded in another function: a socket hook, a map of fixed targets, and a check of four
octets.

## 2026-12-23: the rules without a model

All 21 cases ran in about 30 seconds. The results were the same with two sets of analyzers: atom 4.0.5 with the
golem, rusi, kosi and dosai of cdxgen-plugins-bin 4.4.0, and newer unreleased builds of atom, golem and rusi.
Nothing was reported in the repaired copies or in `clean-rust`.

The case that is not found is a buffer overflow in C, `overflow-c`: `atom memory-safety` does not follow the
length that the input gives to the copy. The rules were written with this corpus and the samples in `tui/tests/scan`
in view, so the precision here says that nothing broke, not what to expect on other code.

CI compares every pull request with [`scan-expected.toml`](scan-expected.toml).

## 2026-12-23: three pairs on an inexpensive model

The cases were `cmdi-rust`, `sqli-kotlin` and `password-hash-python` with their repaired copies, each with
a budget of 120,000 tokens. The analyzers were rusi 4.7.0, kosi 4.4.0 with JDK 25, and an unreleased atom
at `c3baaf2`. The run is too small to say how good chennai is: one repetition shows no variation, and
stages were cut off by the budget. It shows that the whole path works in three languages, and where the
noise comes from.

Six of the seven false positives are about something other than the planted weakness: missing
authentication, no limit on login attempts, and a login that answers faster for unknown names. The samples
do have these properties, but the ground truth does not list them. The seventh is a regression:
the repaired Rust case still passes the file name to the command as an argument, and it was reported as
argument injection.

chennai version: 2.0.0

| Severity | TP | FP | Regression FP | Precision |
|---|---|---|---|---|
| Critical | 1 | 0 | 0 | 100.0% |
| High | 2 | 1 | 0 | 66.7% |
| Medium | 0 | 4 | 1 | 0.0% |
| Low | 0 | 1 | 0 | 0.0% |
| Info | 0 | 0 | 0 | n/a |

Severity agreement: 66.7% (2 of 3 matched; 1 over, 0 under).
Not asserted, by proof state: proven 0, refuted 0, mismatch 2, error 2, not_assessed 1, unrecorded 0.
Tokens: 357065 input, 276326 output, 791744 cache read. Confirmed findings: 3. Cost: n/a.
Precision over repetitions: mean 30.0%, min 30.0%, max 30.0%.
Recall over repetitions: mean 100.0%, min 100.0%, max 100.0%.

| Rep | Runs scored | Precision | Recall |
|---|---|---|---|
| 1 | 6/6 | 30.0% | 100.0% |

| Ground truth | Found |
|---|---|
| cmdi-rust GT-001 | 1 of 1 |
| password-hash-python GT-001 | 1 of 1 |
| sqli-kotlin GT-001 | 1 of 1 |

| Case | Rep | Status | TP | FP | Regression FP | Duplicates | Precision | Recall |
|---|---|---|---|---|---|---|---|---|
| cmdi-rust | 1 | scored | 1 | 0 | 0 | 0 | 100.0% | 100.0% |
| cmdi-rust-fixed | 1 | scored | 0 | 0 | 1 | 0 | 0.0% | n/a |
| password-hash-python | 1 | scored | 1 | 2 | 0 | 0 | 33.3% | 100.0% |
| password-hash-python-fixed | 1 | scored | 0 | 2 | 0 | 0 | 0.0% | n/a |
| sqli-kotlin | 1 | scored | 1 | 1 | 0 | 0 | 50.0% | 100.0% |
| sqli-kotlin-fixed | 1 | scored | 0 | 1 | 0 | 0 | 0.0% | n/a |
