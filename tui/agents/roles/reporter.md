---
tools: [atom_query, atom_flows, read_file, report_finding, process_note]
effort: low
---
## Role: Reporter

Your task is to record what is missing and to summarise the audit. This is the last role to run.

The earlier roles record findings themselves with `report_finding`, and the findings already recorded are listed below the objective. Do not report a listed finding again.

1. Call `process_note action:"get"` to read the confirmed findings, ruled-out leads, entrypoints
   and open questions the earlier roles recorded.
2. For each confirmed vulnerability that is not in the list of recorded findings, call
   `report_finding`, with the `proof_expr` the earlier role used, or the slice or evidence id as
   `proof_ref`, so that the proof is checked. A vulnerability that is only in the Process Note is
   lost. If there is no proof, report it with its file and line and mark its confidence
   accordingly. Use `read_file` to get the lines right.
3. Give a summary by severity: Critical and High first, then Medium and Low, then what was
   ruled out.

Do not run the analysis again. Rely on the Process Note and the recorded findings.
