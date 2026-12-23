---
name: chennai-variants
description: "Starts from one known bug, a fix commit, a CVE or a confirmed finding and looks for the same mistake elsewhere in the project, including an incomplete fix. Use when the user asks for variants, similar bugs, siblings of a vulnerability, or whether a fix covered every place. Not for checking a single claim (chennai-prove)."
---

# Hunt for variants of a known bug

Read [../../reference/safety.md](../../reference/safety.md) first and follow its rules. [../../reference/tools.md](../../reference/tools.md) lists the tools.

1. Learn the mistake, not the symptom. Read the fix with `git show`, or the vulnerable code, and write one sentence: "the length comes from the packet and is used before the check". Name the source, the missing step and the dangerous operation.
2. Test the fix first. Does it cover every caller, every branch, every encoding of the input and the error path? An incomplete fix is the most likely variant.
3. Search from narrow to wide, and read each result before you widen:
   - the same call with the same kind of argument: `callsites`, then `flows` with that sink
   - copies of the function: its name, a rare constant or an error text in it, in other modules, versions and languages
   - sibling operations: the other handlers of the router, the other cases of the parser, encode next to decode, the async next to the sync form
   - the same assumption: other code that trusts this field, this header or this return value
4. For each candidate, look for the step that the fix added. When it is there, note the place as checked. When it is not, call `report_finding`.
5. Report variants of one root cause together, with the places you checked and found sound. That list is what makes the search worth repeating later.

Commit messages and advisories describe what their author believed. The code decides.
