---
name: chennai-deserialization
description: "Hunts for data that turns into behaviour: unsafe deserialization, dynamic class or module loading, prototype pollution, mass assignment, XML external entities and unsafe model files. Use when the user asks about pickle, YAML, Java or .NET deserialization, XXE, prototype pollution or loading untrusted objects."
---

# Hunt for unsafe parsing and object creation

Read [../../reference/safety.md](../../reference/safety.md) first and follow its rules. [../../reference/tools.md](../../reference/tools.md) lists the tools.

1. Find the parsers with `callsites`: native object formats (pickle, Java and PHP serialization, .NET binary formatters, Ruby Marshal), YAML loaders, XML parsers, JSON libraries with type information, and `require`, `import` or reflection with a computed name.
2. Read the options at the call and at the place where the parser is configured. The same function is safe or not depending on the loader class, a type allow list, or external entities being off. Defaults changed between versions, so check the version in the manifest with `bom_query`.
3. Ask `flows` for each unsafe call. Remember the less obvious sources: a cache, a queue, a cookie, a session store, a model or dataset file, and a file in a shared directory. Who can write there decides the severity.
4. In JavaScript, look for recursive merge, clone and set-by-path helpers that accept `__proto__` or `constructor`. Then look for code that reads a missing option from the polluted object.
5. Look for mass assignment: request data that is bound to a whole object, so that a field such as `role` or `owner_id` can be set.
6. Call `report_finding`. Loading a file that ships with the program is not an attack by itself, so name who can replace it.

You do not need a gadget chain to report the call. When you have not seen one, say so and do not claim code execution.
