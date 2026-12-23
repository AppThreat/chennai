---
name: chennai-pqc-readiness
description: "Finds where a program depends on RSA, Diffie-Hellman and elliptic curves, ranks what has to move to post-quantum cryptography first, and judges how hard the change is in the code. Use when the user asks about quantum readiness, harvest now decrypt later, crypto agility or where ML-KEM and ML-DSA would go. To apply the migration use the dep-scan plugin's depscan-pqc-migration skill."
---

# Assess post-quantum readiness in the code

Read [../../reference/safety.md](../../reference/safety.md) first and follow its rules. [../../reference/tools.md](../../reference/tools.md) lists the tools.

Nothing here is a vulnerability today, and `report_finding` refuses it. The result is a plan.

1. Call `open_project`, then `evidence_query` with kind `crypto`. The transition records name the algorithm, the place and the replacement. When nothing looked for cryptography, offer to run `chennai analyze`.
2. Add what a BOM can miss: `callsites` for key exchange, signature and certificate functions, algorithm names in configuration, and cryptography that sits in a proxy, a cloud service, an HSM or a protocol of a partner.
3. Rank by how long the data has to stay secret and not by algorithm:
   - first key establishment and public-key encryption of data that travels over networks others can record. It can be stored now and read later.
   - then signatures that must hold for many years and are hard to replace: firmware, root keys, archives
   - then short-lived signatures and login tokens
   Symmetric encryption with 256-bit keys and current hashes stay.
4. Judge the effort in the code for each place. Is the algorithm named once or in many places? `callgraph` shows how many callers depend on it. Do stored formats carry an algorithm identifier? Are there fixed buffer, column or packet sizes? ML-KEM and ML-DSA keys, ciphertexts and signatures are much larger than those of elliptic curves.
5. Check whether the runtime and the library versions in use offer the replacement. `bom_query` gives the versions. Prefer hybrid key establishment in TLS where the library has it, because that is often a version or configuration change.
6. For dates, NIST IR 8547 (final since October 2026) plans to deprecate these public-key algorithms after 2030 and to disallow them after 2035. Other regulators and contracts can be stricter, so ask which apply.

Answer with a table: place, use, how long the data matters, replacement, what blocks it, effort. List what could not be assessed. Do not suggest implementing an algorithm by hand.
