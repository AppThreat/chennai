---
name: chennai-explore
description: "Answers questions about how a program works from an analysis of its code: where a function is called, who can reach it, which endpoints exist, where untrusted input goes, and what a change would affect. Use for questions such as who calls a function or how a request travels, and for call graphs, data flows, entry points and blast radius in source projects. Not for finding vulnerabilities across a project (chennai-audit) or for compiled files (chennai-binary)."
---

# Explore a program

Read [../../reference/safety.md](../../reference/safety.md) first and follow its rules. [../../reference/tools.md](../../reference/tools.md) lists the tools.

1. Call `open_project` with the project's absolute path. If it says "Not analyzed", tell the person that `chennai analyze` makes the analysis and what it writes, and ask whether to run it. Then open the project again.
2. Choose the tool that answers the question directly:
   - "Where is X called?": `callsites`. A text search also finds comments and declarations.
   - "Who can reach X?" or "What breaks if X changes?": `callgraph`, one level at a time.
   - "Where does this input go?": `flows`, with `sink` when the question names one.
   - "What does the service expose?": `query` with kind `endpoints`, or kind `tags` with an atom.
3. Read the code at the places that matter before you explain them.

Answer with `file:line` references, and keep apart what the analysis shows and what you conclude from reading. A call that is made through reflection or a framework can be missing from a call graph, so "no callers found" is the most you can say.
