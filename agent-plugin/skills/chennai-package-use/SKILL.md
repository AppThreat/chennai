---
name: chennai-package-use
description: "Finds out where the project uses a third-party package, which of its members it calls, and whether untrusted input gets there. Use when the user asks if an advisory or CVE of a dependency matters to this code, where a library is used, or what an upgrade or removal of a package would touch. To find known vulnerabilities in dependencies use the dep-scan plugin."
---

# Find where a package is used

Read [../../reference/safety.md](../../reference/safety.md) first and follow its rules. [../../reference/tools.md](../../reference/tools.md) lists the tools.

1. Take the package and, for an advisory, the affected function and versions from the advisory itself. Do not fill in a function from memory: when the advisory names none, say so.
2. Get the installed version from `bom_query`.
3. Ask `package_uses` with the package name or purl. It lists every use with file, line and the member used. It needs an atom; in a Go, Rust, Kotlin or .NET project look for the package with `query` and `callsites`.
4. Compare the members with the affected function. A member that wraps it counts too, so check how the package calls it when the source is at hand.
5. For a use of the affected function, ask `flows` with that function as the sink, and `guards` for the conditions before it. Give a real path to `report_finding`.
6. When there is no use, say what that covers: code that atom could resolve to an import. Reflection, generated code, templates and other packages that call this one are not in the list, so "no use found" never becomes "not affected".

End with the package and version, the members in use with one place each, whether input reaches the affected one, and what an upgrade would touch.
