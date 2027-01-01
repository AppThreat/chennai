---
name: chennai-audit
description: "Audits a source project for security weaknesses with chennai, using your own model: maps the entry points, looks for dangerous calls that untrusted input reaches, has every claim checked by an analyzer and reviewed by a second agent, and reports what holds. Use when the user asks for a security audit, a vulnerability hunt or a review of a project or module. Not for one known claim (chennai-prove) and not for known CVEs in dependencies."
---

# Audit a project

Read [../../reference/safety.md](../../reference/safety.md) first and follow its rules. [../../reference/tools.md](../../reference/tools.md) lists the tools.

Agree on the scope first when the project is large: one service or one kind of weakness gives a better result than a pass over everything.

1. **Open.** Call the `scan` tool when the server offers it: it analyzes the project, applies the rules and records what they find. Otherwise offer to run `chennai scan` on the project in a shell, which needs no model and writes `.chen/` into the project, and then call `open_project`. Without an analysis nothing can be proven. Read `.chennai/threat-model.md` or `SECURITY.md` when there is one: it is the project's description of what counts.
2. **Map.** Use `summary`, `query` and `evidence_query` with `leads_only`. Write down who can send input, and where it enters.
3. **Hunt.** Start from the findings of the scan and from `flows` without arguments, then look for dangerous calls with `callsites` and ask `flows` about each. Look for missing checks with `access_map`, `guards` and by reading the handlers, and judge the checks that paths do pass with chennai-bypass. Follow the leads of `evidence_query`; the crypto, attack surface and host skills say how. For depth in one kind of weakness, use its own skill: chennai-injection, chennai-access-control, chennai-file-access, chennai-ssrf, chennai-deserialization, chennai-data-exposure, chennai-ai-agents, chennai-memory-safety, chennai-concurrency, chennai-dos or chennai-build-pipeline. For code that reads files or packets, name the best of `fuzz_targets` and offer chennai-fuzz. When a finding holds, chennai-variants looks for its siblings.
4. **Check.** Read the code along the path. When you believe the claim, call `report_finding` with the exact source and sink. Take its answer as it is. Correct a claim that came back as a mismatch once, and drop it when it does not hold.
5. **Review.** Give each asserted finding to the `finding-refuter` agent, with the finding id and nothing about why you believe it. Without that agent, use the chennai-refute skill.
6. **Report.** Use `get_report`. Lead with the findings that are proven and were upheld. List the others as unproven, those that only a pattern matched included, and say what was not covered.

Report one weakness once, also when several paths lead to it. Do not add findings to have more of them: "nothing was proven, and these parts were not assessed" is a good result.

`chennai audit` is the standalone form with its own model and key. Start it only when the person asks for it.
