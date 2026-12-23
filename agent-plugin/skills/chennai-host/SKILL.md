---
name: chennai-host
description: "Reviews a saved BOM of a host, a container image or hardware (OBOM, HBOM, rootfs SBOM) with chennai and joins its records into paths an attacker could take, such as a privileged service that starts from a writable directory. Use when the user has such a BOM file and asks what is risky on that system. It does not collect data from a live system; the cdxgen plugin's os-hardware-inventory skill does."
---

# Review a host from its BOM

Read [../../reference/safety.md](../../reference/safety.md) first and follow its rules. These files describe a real machine, so keep user names, addresses and serial numbers out of the answer unless the question needs them.

1. Call `open_project` with the path of the BOM file. `evidence_query` with kind `host` lists its records.
2. When it reports no leads, the rules of `cdx-audit` have not run on the file. Ask before you run them, and put the result next to the BOM:

   ```bash
   cdx-audit --bom /path/to/obom.cdx.json --direct-bom-audit --offline --report json --report-file /path/to/chennai.cdx-audit.json
   ```

   Exit status 3 means that rules matched.
3. Join records: which program listens, as which user it runs, from where it starts, who can write there, and which known weakness it has. One path that works is worth more than ten hardening tips.
4. Report a path with `report_finding`. Use the id of the lead (`E-...`) as `proof_ref`, and as the file of the source and the sink when the record has no file.

A BOM is a snapshot. What it does not mention was not collected, so do not write that something is absent, stopped or unreachable.
