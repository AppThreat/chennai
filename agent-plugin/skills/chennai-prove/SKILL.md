---
name: chennai-prove
description: "Checks one claimed weakness against the code with an analyzer: does untrusted input reach this call, is this finding of another scanner real, is this line exploitable. Use when the user names a specific finding, a scanner result, a file and line, or a CVE in the project's own code and asks whether it is true. Not for finding new weaknesses (chennai-audit)."
---

# Prove or refute one claim

Read [../../reference/safety.md](../../reference/safety.md) first and follow its rules. [../../reference/tools.md](../../reference/tools.md) lists the tools.

1. Put the claim into one sentence: which input, which dangerous call, which harm. Ask when the place is not clear.
2. Call `open_project`, and find the exact lines of the source and the sink with `callsites`, `query` and by reading.
3. Ask `flows` with the sink. With an atom, try again with other `source_tags` when nothing comes back: `query` with kind `tags` lists the ones that exist. When the input is the answer of a service or an AI model, give that request as `source_call`.
4. Call `report_finding` with `sink_call` (atom) or `proof_ref` (the slice id from `flows`, for the other analyzers).
5. With an atom, call `trace_back` with the file and line of the sink: it lists every check and change of the value from the sink back to the source, with their code. Without one, read every step of the path. A check on the way that stops the attack makes the claim false even though the flow exists, and a check that exists need not stop it: read what it does, as chennai-bypass describes.
6. When the server offers `prove_finding`, run a test of the claim in a container, or `prove_bypass` when a check stands on the path. [../../reference/proofs.md](../../reference/proofs.md) says how to write it. When the claim is that an input crashes a reader, makes it hang or makes it lose records, write that input as a case of a fuzz target with chennai-fuzz.

Answer with the state, the path as `file:line` steps, and what an attacker needs. When the state is "refuted", say that the analyzer found no path, and whether you see a reason it could have missed one. When it is "not assessed", say what would settle it. Data flows do not show missing authentication or weak cryptography: use `guards` or a lead for those, and say when only reading supports the answer.
