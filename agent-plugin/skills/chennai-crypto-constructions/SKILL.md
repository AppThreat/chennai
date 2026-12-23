---
name: chennai-crypto-constructions
description: "Reviews how primitives are combined: cipher modes, nonces, authentication, padding, comparison, home-made schemes, multi-party and signature protocols. Use when the user asks whether an encryption scheme, file format, custom protocol or cryptographic library code is sound. For everyday API misuse start with chennai-crypto."
---

# Review a cryptographic construction

Read [../../reference/safety.md](../../reference/safety.md) first and follow its rules. [../../reference/tools.md](../../reference/tools.md) lists the tools.

1. Write the scheme down before you judge it, one line per message or stored record: `nonce || AEAD(key, nonce, plaintext, associated data)`. Take it from the code and not from the documentation. State what it should guarantee, and against whom.
2. Check encryption:
   - Is it authenticated? ECB, CBC and CTR alone are not. When a MAC is added, it has to cover the nonce, the header and the ciphertext, and be checked before decryption.
   - Where does the nonce come from? For AES-GCM and ChaCha20-Poly1305, one repeated nonce under a key breaks the scheme. Look at counters that restart, are kept per process or are copied with a virtual machine, and at random 96-bit nonces for very many messages under one key.
   - What is in the associated data? A context that is not bound lets a ciphertext be moved to another record, user or version.
   - Is output released before the tag is checked, as with streaming? Can chunks be dropped, reordered or cut off?
3. Check hashing and signatures: length extension with `hash(secret || data)`, fields that are joined without lengths so that two inputs give one text, one key for two protocols, a random value in ECDSA that repeats or is biased, and points or keys that are not validated.
4. Check what an outsider can observe: errors that differ between padding and tag, comparison that stops early, branches or table lookups that depend on a secret, and compression before encryption.
5. Check versions and downgrade: can an attacker choose the old format?
6. Call `report_finding` for each concrete break, with the attack in steps: what the attacker has, does and learns. "Home-made" alone is a reason to look, and not a break.

Recommend a maintained library with a high-level interface before a repair of a custom scheme. Say plainly that this review does not replace one by a cryptographer, and what you could not judge.
