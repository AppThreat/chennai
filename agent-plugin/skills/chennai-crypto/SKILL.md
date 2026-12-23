---
name: chennai-crypto
description: "Reviews how a project uses cryptography with chennai: disabled certificate checks, weak password hashing, fixed keys or nonces, unauthenticated encryption, JWT mistakes, and what stands in the way of post-quantum cryptography. Use when the user asks about crypto misuse, TLS settings, a CBOM or quantum readiness of a project. To apply a post-quantum migration, use the dep-scan plugin's depscan-pqc-migration skill."
---

# Review cryptography

Read [../../reference/safety.md](../../reference/safety.md) first and follow its rules. This is the overview. For depth, continue with chennai-crypto-keys (keys, passwords, randomness), chennai-crypto-protocols (TLS, tokens, signatures), chennai-crypto-constructions (modes, nonces, custom schemes) or chennai-pqc-readiness.

1. Call `open_project`, then `evidence_query` with kind `crypto` and `leads_only`. When it says that nothing looked for cryptography, offer to run `chennai analyze`, which makes a CBOM with cdxgen.
2. For each lead, read the code and decide what the primitive is for. MD5 for a cache key is harmless; MD5 for a password or a signature is not.
3. Look for what no rule covers: a constant used as key, salt or nonce, encryption without authentication, a signature result that nobody checks, `alg` taken from the token, and predictable random numbers for secrets. `callsites` finds the calls.
4. Report real misuse with `report_finding` at the line of the call, and give the lead's id (`E-...`) as `proof_ref`.

RSA, ECDH and ECDSA are not weaknesses today. Records about the move to post-quantum cryptography have no severity, and `report_finding` refuses them. Present them on their own: key establishment first, because recorded traffic can be decrypted later, then signatures. Take the replacement from the record and not from memory. The dep-scan plugin plans and applies the migration, and the cdxgen plugin's `crypto-bom` skill makes a fuller CBOM.

Name keys and certificates by file, algorithm and subject only.
