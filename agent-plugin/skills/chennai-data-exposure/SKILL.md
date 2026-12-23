---
name: chennai-data-exposure
description: "Hunts for sensitive data that ends up in the wrong place: secrets in source and configuration, tokens and personal data in logs, errors, URLs, caches, analytics and API responses. Use when the user asks about hard-coded credentials, data leaks, logging of personal data or what a service reveals."
---

# Hunt for exposed data

Read [../../reference/safety.md](../../reference/safety.md) first and follow its rules. [../../reference/tools.md](../../reference/tools.md) lists the tools.

1. Name what is sensitive here: credentials, tokens, personal data, internal addresses. Use the threat model when there is one.
2. Look for secrets in source: constants assigned to names such as key, token or password, connection strings, private key headers, test configuration used in production, and files that should be ignored by git. Tell a placeholder from a real value by its use.
3. Go backwards from the places where data leaves: log calls, exception handlers, telemetry clients, response serializers, redirects and caches. `callsites` finds them, and `flows` with that sink shows what untrusted input gets there. For sensitive fields, follow the field by reading, since the analyzer does not know that it is sensitive.
4. Look for the common leaks: a whole request, user or configuration object written to a log, a stack trace in a response, a serializer that returns every column, a token in a query string, and an answer that tells an existing account from a missing one.
5. Check that a redaction step runs for every logger and also for exceptions.
6. Call `report_finding` with the file and line and the kind of data.

Never write a value that you find into the answer, a file or a tool call, not even in part. A secret that was committed has to be revoked by its owner; removing the line does not help. Say so, and do not try whether it works.
