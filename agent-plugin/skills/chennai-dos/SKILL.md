---
name: chennai-dos
description: "Hunts for ways to exhaust a service with little input: slow regular expressions, unbounded loops, recursion, allocations, decompression bombs, expensive queries, missing timeouts and limits. Use when the user asks about denial of service, ReDoS, resource limits or how a service holds up against hostile input."
---

# Hunt for resource exhaustion

Read [../../reference/safety.md](../../reference/safety.md) first and follow its rules. [../../reference/tools.md](../../reference/tools.md) lists the tools.

1. List what an unauthenticated caller can reach, and start there.
2. Look for work that grows faster than the input:
   - regular expressions with nested or overlapping repetition, in an engine that backtracks. Go, Rust's `regex` and RE2 do not, so the pattern is harmless there.
   - loops, sorts and joins over lists that the caller sizes, and quadratic string building
   - recursion over nested JSON, XML, expressions or GraphQL queries
   - an allocation whose size is a number from the input
   - decompression, image and document decoding without a limit on the result
3. Look for limits that are missing: the size of the body, the page size, the number of files, timeouts on outbound calls, the size of queues and pools, and a cache whose key the caller chooses.
4. Look for one request that stops everyone: a blocking call in an event loop, a lock held during slow work, an exception that ends the process.
5. Use `flows` to show that input reaches the operation, and `guards` to look for a limit before it. Look for limits in the framework, the proxy and the configuration too.
6. Call `report_finding` with the cost in terms of the input: "a body of 50 KB takes quadratic time in this loop". Measure a pattern or a function alone and with a time limit, and only after asking. For a reader of files or packets, chennai-fuzz finds the input and measures the time and the memory in a container.

Never load a running service to prove it. Without an amplification, or behind a login that only operators have, this is a robustness note.
