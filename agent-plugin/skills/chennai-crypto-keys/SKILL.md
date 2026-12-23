---
name: chennai-crypto-keys
description: "Reviews the life of keys, passwords and random values in source code: generation, seeds, derivation, password hashing, storage, rotation, reuse and erasure. Use when the user asks about key management, hard-coded keys, password storage, weak randomness or how secrets are derived."
---

# Review keys, passwords and randomness

Read [../../reference/safety.md](../../reference/safety.md) first and follow its rules. [../../reference/tools.md](../../reference/tools.md) lists the tools.

1. Call `open_project`, then `evidence_query` with kind `crypto`. Add `callsites` for key generation, key loading, derivation, hashing and random functions.
2. For each key, fill in one line: what it protects, where it comes from, how long it is, where it is stored, who can read it, and how it is replaced. The empty cells are your leads.
3. Look for these mistakes:
   - a key, salt or seed that is a constant, a default value, or the same in every installation
   - a general random function for tokens, keys, reset codes or nonces, or a secure one that is seeded with the time
   - a password used directly as a key, or a fast hash in place of a password-based derivation
   - password storage with a plain or salted fast hash. Argon2id, scrypt, bcrypt and PBKDF2 are made for this. Compare their cost parameters with current OWASP guidance, and remember that bcrypt ignores what follows byte 72.
   - one key for two purposes, such as encryption and signing, or for all tenants
   - a fallback: when the key service fails, a built-in key is used
   - a random token that is cut short or reduced to a small alphabet
4. Ask what happens when the key leaks. Without a key identifier in the data and a way to read old data, there is no rotation.
5. Use `flows` to see whether a caller can choose the key or the algorithm.
6. Call `report_finding`, with a lead's id as `proof_ref` when there is one. A random function for a retry delay or a hash for a cache key is fine.

Never print a key or part of one. Name it by file, line and purpose.
