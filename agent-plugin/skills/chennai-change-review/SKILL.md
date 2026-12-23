---
name: chennai-change-review
description: "Reviews a diff, a branch or a pull request for the security effect of the change: checks that were removed, new entry points, new flows to dangerous calls, weakened defaults and new dependencies. Use when the user asks whether a change is safe to merge or what risk it adds. To compare two saved audits use chennai-report."
---

# Review the security of a change

Read [../../reference/safety.md](../../reference/safety.md) first and follow its rules. [../../reference/tools.md](../../reference/tools.md) lists the tools.

1. Get the change with `git diff` against the merge base. Read the description last, so that it does not steer you.
2. Sort the files by effect: entry points, authentication, parsing, cryptography, queries, build and release files, dependencies, and the rest.
3. Read what was removed first. A deleted condition, a caught exception, a renamed permission or a looser pattern is easy to miss and often matters more than new code.
4. For each changed function, ask `callgraph` who calls it. A changed return value, error or default can break a caller that is not in the diff.
5. For each new dangerous call or entry point, ask `flows` and `guards`. The analysis describes the code it was made from: when it is older than the change, ask before you run `chennai analyze` again.
6. Look for a mismatch between the stated purpose and the change: a formatting change that touches a release script, a test file that is binary, a new host name.
7. Call `report_finding` for weaknesses that the change adds or makes worse. List those that were there before apart from them.

When the user wants a report file or a check for CI, suggest `chennai audit . --since <base>`. It is a separate run that calls a model with the user's own key, so ask before you start it. It audits only the functions that the change touches.

End with a decision a reviewer can use: what blocks the merge, what should be followed up, and which changed files you did not look at.
