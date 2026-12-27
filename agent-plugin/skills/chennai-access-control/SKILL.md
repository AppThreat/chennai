---
name: chennai-access-control
description: "Hunts for missing or wrong authentication and authorization in source code: unprotected routes, object references without an ownership check, role checks on one path only, tenant isolation, password reset and session handling. Use when the user asks about access control, IDOR, BOLA, privilege escalation or multi-tenant isolation."
---

# Hunt for broken access control

Read [../../reference/safety.md](../../reference/safety.md) first and follow its rules. [../../reference/tools.md](../../reference/tools.md) lists the tools.

Data flows do not show a check that is absent. This work rests on comparing places that should be alike.

With an atom, call `access_map` first. It lists the routes with their protections and data operations, and leads with where similar routes differ. Its leads are places to read and not findings, and what it lists as not resolved is not unprotected. Then go through the steps below for the leads and for what the map does not know.

1. List all entry points: `query` with kind `endpoints`, or kind `tags` with an atom, and also queue consumers, scheduled jobs, websocket handlers, GraphQL resolvers and internal RPC.
2. Learn how the project does it right. Read two or three handlers that check well, and write down the pattern: middleware, annotation, or a call in the body.
3. Compare every handler with this pattern. `guards` on the operation that reads or changes data shows its conditions, and `trace_back` shows how a value from the request reaches it. The one that differs is the lead. Check these in particular:
   - an identifier from the request that goes to a lookup without the current user or tenant in the query
   - the read is protected and the update, export, bulk or older version of the route is not
   - middleware that depends on order, on the exact path or on the HTTP method
   - a role or owner taken from the request body, a header or an unverified token
   - checks that only the user interface makes
4. Follow the flows for login, password reset, invitation and change of e-mail address. Look for tokens that can be guessed, reused or swapped to another account, and for a step that can be skipped.
5. Before you report, look for a check in a base class, a decorator, a gateway configuration or a database policy.
6. Call `report_finding`. It answers "not assessed" for this kind of weakness, so say that the finding rests on reading, and give the handler that does it right next to the one that does not. When the server offers `prove_access`, use it on the recorded finding: it plays the rightful user and the attacker against the project's own handler in a container. [../../reference/proofs.md](../../reference/proofs.md) says how to write the test.
