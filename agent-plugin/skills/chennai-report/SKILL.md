---
name: chennai-report
description: "Turns the results of a chennai audit into a report: a summary for a reader, a SARIF or VDR file, an advisory draft, or a comparison of two audits. Use when the user has findings in the session or a chennai report.json and asks to write up, export, share or compare them."
---

# Report findings

The rules in [reference/safety.md](../../reference/safety.md) apply.

- Findings of this session: `get_report` gives the text in the wanted format. Write a file only when the person asks for one, and where they ask for it.
- A saved audit is `.chen/chennai-reports/report.json` in the project. Render it again without a model:

  ```bash
  chennai report /path/to/report.json --format short
  chennai report /path/to/report.json --format sarif --output /path/to/report.sarif
  chennai report /path/to/report.json --format advisory --output /path/to/drafts/
  ```

- Two audits: `chennai diff old/report.json new/report.json`. A finding that is gone from the new report was not found again. It is fixed only when the code changed at its place.

Write for a maintainer with little time. For each finding: what an attacker can do, what they need first, the path as `file:line` steps, the proof state in the words of the report, and the fix. Put unproven claims in their own section, and keep the list of what was not assessed. Do not raise a severity, and do not leave out that a review refuted something.

The items of the "Post-quantum transition" section are not vulnerabilities. Do not count them as findings.
