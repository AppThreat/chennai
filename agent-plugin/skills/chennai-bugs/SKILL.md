---
name: chennai-bugs
description: "Hunts for bugs that are not typical injection flaws: wrong error handling, unchecked results, resource leaks, null and boundary mistakes, wrong units, broken state changes and business logic that can be abused. Use when the user asks to find bugs, logic errors or reliability problems in a module. Not for security audits as a whole (chennai-audit)."
---

# Hunt for bugs

Read [../../reference/safety.md](../../reference/safety.md) first and follow its rules. [../../reference/tools.md](../../reference/tools.md) lists the tools.

Choose one module at a time. Depth finds bugs, and breadth finds style.

1. Learn what the module promises, from its tests, types and callers (`callgraph`). A bug is a difference between a promise and the code, so name both.
2. Read with one question at a time:
   - Errors: which failures are swallowed, turned into a default, or retried without a limit? Does a failed check let the operation go on?
   - Cleanup: is every file, lock, connection and transaction released on the early return and on the exception?
   - Results: is a return value that signals failure ignored? `callsites` shows how other places treat it.
   - Edges: empty, one, the maximum, negative, missing, duplicate, not ASCII, a leap day, and a time zone change
   - Numbers: overflow, division before multiplication, floating point money, mixed units, and an index that starts at one
   - State: can steps run in another order, twice, or after a failure in the middle?
3. For money, quotas and discounts, ask what happens with a negative amount, a second submission, a currency change between two steps, and a value that the client sends though the server knows it.
4. Confirm each candidate. Follow the exact input through the code, and find a caller that can produce it. A small test is the best proof: offer to write it, and ask before you run it.
5. Call `report_finding` only for those that an attacker can use. Give the others as ordinary bugs: the input, what happens, what should happen, and the line.

Leave out what only might be nicer.
