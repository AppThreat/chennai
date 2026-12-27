---
name: chennai-bypass
description: "Decides whether the checks on a path to a dangerous call hold: a filter, a block list, a replacement, a pattern, a host or path check, or escaping that input has to get past. Use when the user asks whether a check, validation or sanitizer can be bypassed, or why a flow with a check on it was left out of a scan."
---

# Get past the check, or show that it holds

Read [../../reference/safety.md](../../reference/safety.md) first and follow its rules. [../../reference/tools.md](../../reference/tools.md) lists the tools.

A path with a check on it is neither safe nor vulnerable until someone has read the check. This works backwards from the dangerous call and needs an atom; with another analyzer, take the path from `flows` and read each step.

1. Find the places. The scan lists paths that it left out because a check is used on the value first, and its JSON report lists their sinks and checks. Otherwise start from the sink that the user names.
2. Call `trace_back` with the file and line of the sink. It lists the checks and changes from the sink back to the source, with the code of the project's own functions, the quote context at the sink, and where a value is changed after its check.
3. Read each check for what it does, not for its name. Ask in particular:
   - does a replacement run once, so that `....//` survives it
   - does a block list leave something out: a newline, a backtick, another case or encoding
   - is a pattern anchored at both ends
   - is a host suffix checked without a leading dot, or a path or URL prefix checked before it is normalized
   - is the value decoded or changed after the check
   - is quote escaping used where the value stands outside quotes
   - can the value be an array or an object that passes a check meant for a string
4. For every check, give either the input that passes it, with the lines that show why, or the reason that it holds. A check that is right is a result too. A path is open only when one input passes all of its checks together.
5. When an input gets through, call `report_finding` with `sink_call` (atom) or `proof_ref`, and say in `remediation` what would make the check right. The answer shows that the flow exists. It does not show that the input passes the check, so say that this rests on reading.

A test that runs the project's code against a live system is out of bounds. When the server offers `prove_bypass`, use it on the recorded finding: it runs the plain input and your bypass input through the project's own code in a container, and [../../reference/proofs.md](../../reference/proofs.md) says how to write the test. Otherwise propose a local test when reading cannot settle it, and ask before you run anything.
