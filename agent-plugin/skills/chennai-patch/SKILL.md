---
name: chennai-patch
description: "Fixes one weakness that chennai proved, with the smallest change that removes the cause, a test, and a check that the path is gone. Runs only when the user asks for a fix, because it edits project files."
disable-model-invocation: true
---

# Fix a proven finding

Read [../../reference/safety.md](../../reference/safety.md) first and follow its rules.

1. Take one finding that is proven and was not refuted. For anything else, use chennai-prove first.
2. Find the cause. Fix the place that every path goes through, and look for the same mistake nearby with `callsites`. Prefer what the project already uses, such as its own query builder or escaping function.
3. Show the person the change you intend and why, and edit after a yes. Change nothing that the fix does not need.
4. Add a test that fails without the fix. Ask before you run the project's tests: they run project code.
5. Check that the path is gone. The old analysis still describes the old code, so it has to be made again: with the person's consent, move the old analysis files aside, run `chennai analyze`, open the project and report the same claim. The answer should be "refuted". A fix that validates the value can leave the flow in place; then say that the flow remains and which check stops it.
6. For a finding of a fuzz run, the small input becomes the test. Run the target again with the fix, when the person allows it: every run tries the inputs that failed before, and says which do not fail any more.
7. Give the change to the `patch-reviewer` agent, with the finding id and the diff.

`chennai patch <finding id> <project> --allow-fuzz` is for a finding of a fuzz run: it tries the fix with the input, with all earlier ones and with a short new run.

`chennai patch <finding id> <project>` is the standalone form: it writes and checks patch files without editing the project, with its own model and key. Start it only when the person asks for it.

Do not commit, push or publish unless the person asks for it. Describe a security fix in public only as far as the person wants.
