# Benchmark Rollup

| Mode | Runs scored | Failed | Missing | TP | FP | Regression FP | Duplicates | Found | Precision | Recall | Proven bypass | Proven access | False claims | Tokens/Confirmed | Cost/Confirmed | Wall (s) | Turns |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| audit | 9/18 | 1 | 8 | 5 | 3 | 1 | 1 | 5/6 | 55.6% | 83.3% | 0 | 0 | 0 | 4320 | n/a | 31.7 | 4.9 |

## audit

chennai version: 0.0.0-synthetic

| Severity | TP | FP | Regression FP | Precision |
|---|---|---|---|---|
| Critical | 1 | 0 | 0 | 100.0% |
| High | 2 | 2 | 0 | 50.0% |
| Medium | 1 | 0 | 1 | 50.0% |
| Low | 1 | 1 | 0 | 50.0% |
| Info | 0 | 0 | 0 | n/a |

Reproduced: 0 by a bypass of a check, 0 by a test of access. Claims of either kind on repaired cases: 0.

Severity agreement: 60.0% (3 of 5 matched; 1 over, 1 under).
Not asserted, by proof state: proven 0, matched 0, refuted 1, mismatch 1, error 0, not_assessed 1, unrecorded 0.
Tokens: 16000 input, 1600 output, 4000 cache read. Confirmed findings: 5. Cost: n/a.
Precision over repetitions: mean 50.0%, min 33.3%, max 66.7%.
Recall over repetitions: mean 75.0%, min 50.0%, max 100.0%.

| Rep | Runs scored | Precision | Recall |
|---|---|---|---|
| 1 | 7/9 | 66.7% | 100.0% |
| 2 | 2/9 | 33.3% | 50.0% |

| Ground truth | Found |
|---|---|
| cmdi-node GT-001 | 1 of 1 |
| path-traversal-go GT-001 | 1 of 1 |
| sqli-java GT-001 | 1 of 2 |
| xss-python GT-001 | 2 of 2 |

| Case | Rep | Status | TP | FP | Regression FP | Duplicates | Precision | Recall |
|---|---|---|---|---|---|---|---|---|
| clean-rust | 1 | scored | 0 | 0 | 0 | 0 | n/a | n/a |
| clean-rust | 2 | missing | - | - | - | - | - | - |
| cmdi-node | 1 | scored | 1 | 0 | 0 | 1 | 100.0% | 100.0% |
| cmdi-node | 2 | failed: exit code 1 | - | - | - | - | - | - |
| cmdi-node-fixed | 1 | scored | 0 | 0 | 1 | 0 | 0.0% | n/a |
| cmdi-node-fixed | 2 | missing | - | - | - | - | - | - |
| path-traversal-go | 1 | scored | 1 | 1 | 0 | 0 | 50.0% | 100.0% |
| path-traversal-go | 2 | missing | - | - | - | - | - | - |
| path-traversal-go-fixed | 1 | missing | - | - | - | - | - | - |
| path-traversal-go-fixed | 2 | missing | - | - | - | - | - | - |
| sqli-java | 1 | scored | 1 | 0 | 0 | 0 | 100.0% | 100.0% |
| sqli-java | 2 | scored | 0 | 1 | 0 | 0 | 0.0% | 0.0% |
| sqli-java-fixed | 1 | scored | 0 | 0 | 0 | 0 | n/a | n/a |
| sqli-java-fixed | 2 | missing | - | - | - | - | - | - |
| xss-python | 1 | scored | 1 | 0 | 0 | 0 | 100.0% | 100.0% |
| xss-python | 2 | scored | 1 | 1 | 0 | 0 | 50.0% | 100.0% |
| xss-python-fixed | 1 | missing | - | - | - | - | - | - |
| xss-python-fixed | 2 | missing | - | - | - | - | - | - |
