---
name: chennai-injection
description: "Hunts for injection in source code: shell commands, SQL and NoSQL, templates, evaluated code, LDAP, XPath, HTTP headers and HTML, where untrusted input becomes part of a language that something interprets. Use when the user asks about command injection, SQL injection, XSS, template injection or unsafe eval across a project. For one reported line use chennai-prove."
---

# Hunt for injection

Read [../../reference/safety.md](../../reference/safety.md) first and follow its rules. [../../reference/tools.md](../../reference/tools.md) lists the tools.

1. Call `open_project`. Ask `flows` without arguments first: the analyzer's own list is the cheapest start.
2. Then go by interpreter. Find its calls with `callsites`, and ask `flows` about each one that can receive a built string:
   - shell: process calls that take one string or have a shell option. A list of arguments prevents a shell, but not an argument that begins with `-`.
   - SQL and NoSQL: raw queries, `ORDER BY` and table names (which cannot be bound), and query objects built from request JSON, where `{"$ne": null}` is an operator
   - templates and code: `eval`, expression languages, and templates compiled from input rather than filled with it
   - HTML: raw output helpers, `innerHTML`, `javascript:` addresses, and data placed inside a script block
   - headers, logs, LDAP, XPath: line breaks and filter characters
3. Decide by context. Escaping for HTML text does not help in an attribute, a script or an address. Binding a value does not help when the name of the column is input.
4. Look for second order: input that is stored now and used in a query or a command later. The analyzer sees two short flows and no connection, so follow the column or key by hand.
5. Call `report_finding` with the call as `sink_call`. Read the path for a cast to a number, an allow list or a fixed set of values, each of which ends the attack.

Say which interpreters the project uses and which of them you looked at.
