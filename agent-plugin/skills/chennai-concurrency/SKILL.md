---
name: chennai-concurrency
description: "Hunts for race conditions and concurrency bugs: check-then-act, time-of-check to time-of-use, double spending, missing or inconsistent locks, deadlocks and shared state in async code. Use when the user asks about races, thread safety, TOCTOU, idempotency or intermittent failures."
---

# Hunt for race conditions

Read [../../reference/safety.md](../../reference/safety.md) first and follow its rules. [../../reference/tools.md](../../reference/tools.md) lists the tools.

1. Find what runs at the same time: request handlers, threads, goroutines, async tasks, workers, scheduled jobs, signal handlers, and more than one process or replica.
2. Find what they share: global and static variables, caches, singletons, files, database rows and external accounts. `callsites` on the writers, and `callgraph` upwards from them, show who gets there.
3. Look for these shapes:
   - read, decide, write without a lock, a transaction or a conditional update: balances, stock, coupons, one-time tokens, rate limits
   - a file that is checked by name and then opened by name
   - a lock taken in most places and forgotten in one, two locks taken in different orders, or a lock held over a network call
   - an `await` between a check and its use, which lets another task in though there is only one thread
   - a lock in memory for data that several processes share
   - a retry of an operation that is not idempotent
4. Write the interleaving as two columns, step by step. When you cannot write one, there is no finding.
5. Check the isolation level before you trust a transaction. The default of many databases allows two transactions to read the same old value.
6. Call `report_finding` when an attacker can trigger and win the race. It answers "not assessed", so the interleaving is the evidence. Give the fix as one atomic operation where the platform has it.

A race that a test did not show is not disproven.
