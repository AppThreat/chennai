---
name: chennai-refute
description: "Takes a second, skeptical look at security findings that chennai recorded and tries to disprove each one from the code: a sanitizer, a permission check, dead code, test code, a duplicate. Use when the user asks to verify, double-check or weed out false positives in chennai findings, or before a report goes out."
---

# Try to disprove findings

Read [../../reference/safety.md](../../reference/safety.md) first and follow its rules.

An agent that did not make the finding should do this. In Claude Code, start the `finding-refuter` agent once for each finding, with the finding id only. Elsewhere, work through these steps yourself, and tell the person that the same agent found and reviewed the weakness.

1. `get_findings` lists what was recorded, and with an id it gives the bare claim. Start from the claim, not from the title.
2. Read the code at the source, the sink and each step between them. Look at who calls it and what the callers check.
3. Record the answer with `review_finding`:
   - `refuted`, with a ground and the file and line of the code that shows it. A name such as `sanitize` is not evidence, so read what the function does. Chennai checks the ground itself. When its answer says "not verified", the finding stays in the report: tell the person why, and leave the decision to them.
   - `upheld`, when you looked and found nothing against it.
   - `not_assessed`, when the code does not settle it.

An exported function of a library is called by its users, so it is not dead code. Findings from a saved `report.json` are not in the session: report them again with `report_finding` first.
