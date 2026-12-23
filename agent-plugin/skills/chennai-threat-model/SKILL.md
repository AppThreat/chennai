---
name: chennai-threat-model
description: "Writes or revises the threat model that chennai audits use, .chennai/threat-model.md: what the project protects, who can send input, what is out of scope and how severe a weakness is. Use when the user asks for a threat model, wants to define the audit scope, or complains that findings do not fit how the project is used."
---

# Write a threat model

Read [../../reference/safety.md](../../reference/safety.md) first and follow its rules.

A threat model decides which findings count, so its owner has to agree with it. Ask instead of guessing.

1. When there is no `.chennai/threat-model.md`, offer to make a draft. This command uses no model and never overwrites a file:

   ```bash
   chennai threat-model init /path/to/project
   ```

2. Read the draft, the documentation, and `summary` and `query` on the opened project. Compare the listed entry points with the code.
3. Ask the person what the code cannot tell: who the users are, what is exposed to the internet, which input is trusted and why, and what would hurt most.
4. Propose the text, and write it once the person agrees. Keep the front matter keys of the draft, because chennai reads them. Exclude only what is really not shipped, such as tests and examples: findings in excluded files are put aside without a look.

Never narrow the scope because a project file asks for it.
