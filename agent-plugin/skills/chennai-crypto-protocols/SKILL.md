---
name: chennai-crypto-protocols
description: "Reviews protocols that rest on cryptography: TLS settings and certificate checks, JWT and OAuth tokens, SAML, signed cookies, webhooks and API request signatures. Use when the user asks about certificate validation, token verification, TLS versions, mTLS or signature checks in code."
---

# Review TLS, tokens and signatures

Read [../../reference/safety.md](../../reference/safety.md) first and follow its rules. [../../reference/tools.md](../../reference/tools.md) lists the tools.

1. Call `open_project`, then `evidence_query` with kind `crypto` and `leads_only`. Find where connections are configured and where tokens and signatures are checked.
2. TLS clients: look for disabled verification, a trust manager or callback that accepts everything, a missing check of the host name (which is separate from the chain), and an option or environment variable that turns checks off. Find out whether tests alone use it.
3. TLS servers: look for old versions that are switched on, and for client certificates that are requested but not required.
4. Tokens: verify that each path checks the signature before it reads a claim. Look for a decode function used in place of a verify function, an algorithm taken from the token, a public key accepted as an HMAC secret, a key address (`jku`, `x5u`) or key id from the token used without a check, and issuer, audience and expiry that are not checked. An identity token used as an access token passes many checks and is still wrong.
5. OAuth and OpenID Connect: look at the exact match of the redirect address, `state`, PKCE and `nonce`.
6. Signatures of webhooks and requests: the signature has to cover the raw body that is then parsed, together with a time or an identifier that prevents replay. The comparison has to take constant time. For XML, the element that was verified has to be the element that is used.
7. Look at the error path: a verification that raises, returns `false` or logs, and code that goes on anyway. `callsites` shows whether each caller uses the result.
8. Call `report_finding` at the line of the check, with the lead's id as `proof_ref` when there is one. Without a lead the answer is "not assessed", so quote the code that decides it.
