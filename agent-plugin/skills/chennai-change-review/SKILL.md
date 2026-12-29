---
name: chennai-change-review
description: "Reviews a diff, a branch or a pull request for the security effect of the change: checks that were removed, new entry points, new flows to dangerous calls, weakened defaults and new dependencies. Use when the user asks for a security review of a pull request, a branch or uncommitted work, whether a change is safe to merge, or what risk it adds. To compare two saved audits use chennai-report."
---

# Review the security of a change

Read [../../reference/safety.md](../../reference/safety.md) first and follow its rules. [../../reference/tools.md](../../reference/tools.md) lists the tools.

1. Find the base: the one that the user names, or the target branch of the pull request (`gh pr view --json baseRefName`), or `origin/HEAD`. The code of the change has to be checked out, because the analysis reads the files on disk. When it is not, ask before you switch branches, or use a separate `git worktree`. Get the change with `git diff` against the merge base. Read the description last, so that it does not steer you.
2. Have the rules look at the change. Call the `scan` tool with the base as `since` when the server offers it. Otherwise run the command below in a shell, after you asked, because it writes `.chen/` into the project. It needs no model and no key. Then call `open_project`.

   ```bash
   chennai scan . --since origin/main
   ```

   Read the code of each finding before you repeat it, and keep its state: proven or matched. An empty result means that the rules found nothing, so go on with the steps below.
3. Sort the files by effect: entry points, authentication, parsing, cryptography, queries, build and release files, dependencies, and the rest.
4. Read what was removed first. A deleted condition, a caught exception, a renamed permission or a looser pattern is easy to miss and often matters more than new code.
5. For each changed function, ask `callgraph` who calls it. A changed return value, error or default can break a caller that is not in the diff.
6. For each new dangerous call or entry point, ask `flows` and `guards`.
7. Look for a mismatch between the stated purpose and the change: a formatting change that touches a release script, a test file that is binary, a new host name.
8. Call `report_finding` for further weaknesses that the change adds or makes worse. List those that were there before apart from them.

For a check of every pull request, suggest the GitHub Action `AppThreat/chennai`, which runs the same scan. `chennai audit . --since <base>` is a separate run that calls a model with the user's own key, so start it only when the user asks for it. So is `chennai review <number>`, which writes a few remarks on lines and columns and posts them only with `--post`. Do not post the review on the pull request without a yes.

End with a decision a reviewer can use: what blocks the merge, what should be followed up, and which changed files you did not look at.
