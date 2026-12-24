---
name: chennai-session
description: "Shows and removes what chennai keeps for a project (atoms, caches, reports, audit state, decisions) with a preview first, and explains a report that the sandbox marked as incomplete. Use when the user asks to clean up after chennai, free disk space, archive or delete its results, turn on its sandbox, or asks why a report is incomplete."
---

# Clean up, and the sandbox

Read [../../reference/safety.md](../../reference/safety.md) first and follow its rules. [../../reference/tools.md](../../reference/tools.md) lists the tools and commands.

## Cleaning up

1. See what there is with the `session` tool or `chennai session list`.
2. Choose the smallest action that does what was asked. `clear` removes what the next run makes again. `archive` packs reports, state, decisions and notes into a file outside the project and then removes reports and state. `delete` removes them without a copy.
3. Run it with `--dry-run` and show what goes and what stays. Before `archive` or `delete`, wait for a clear yes. `delete` needs `--yes` without a terminal; add it only after that yes.
4. Report what the command said, including each file that it kept and why. Do not remove a kept file by other means.

## The sandbox

The person turns it on with `--sandbox auto` or `--sandbox require`. `chennai doctor` says which safer-exec it found, what the machine can enforce and what runs without it. It needs safer-exec newer than 1.4.4, named by `SAFER_EXEC_CMD` when it is not on PATH. Windows has no sandbox yet.

A report that says it is incomplete because the sandbox refused a tool may be missing findings. Say that, with the tool and the refusal from the report's coverage. Then offer the choices: keep the result as incomplete, or, if the person asks for it, scan without the sandbox. Before any new scan, `chennai session clear` removes the kept analysis, because it would be used again and the new report would not say that it is incomplete.
