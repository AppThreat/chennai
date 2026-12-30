# Dependencies and the SBOM

## Software bill of materials

chennai integrates with [cdxgen](https://github.com/AppThreat/cdxgen) to automatically generate and load CycloneDX SBOMs for deeper dependency-aware analysis. When you invoke chennai with a source or reports directory, it first looks for any existing `.cdx.json` files. If none are found, it invokes cdxgen to create a BOM with the naming convention `sbom-<language>-<lifecycle>.cdx.json`.

## Installing cdxgen

```
npm install -g @cdxgen/cdxgen
```

cdxgen will be auto-detected in PATH. You can also set the `CDXGEN_CMD` environment variable to point to a custom location. Once installed, chennai will automatically generate BOMs on startup when a source directory is available.

## BOM commands

| Command       | Description                                                    |
| ------------- | -------------------------------------------------------------- |
| `bom`         | Display all BOM components as a searchable, sortable table     |
| `bom <query>` | Filter BOM components by name, type, version, PURL, or license |
| `bom tree`    | Show which component depends on which                           |
| `bom tree <query>` | Show the components that match with the ways that lead to them |
| `:depscan` | Show [what dep-scan found](#vulnerabilities-memory-safety-and-post-quantum-cryptography) |

The BOM data is also injected into AI agent prompts for security and code reviews, improving the LLM's understanding of third-party dependencies, their licenses, and known vulnerabilities.

## The dependency tree

`bom tree`, `t` on the list of components and the Tree switch in the Components section of the [desktop interface](desktop.md#components) show the `dependencies` of the SBOM as a tree. A component is unfolded in one place, nearest to the project, and marked "shown elsewhere" at the others. One that depends on something above it in the tree is marked "depends on itself, shown above". Components without a recorded relation stand apart at the end: the SBOM does not tell what brings them in.

For the chosen component the tree says whether the project depends on it directly or through others, and gives up to ten of the shortest ways to it, with what needs it and what it needs.

An SBOM can list components and record no dependencies, which happens where cdxgen finds neither a lock file nor installed packages. The tree then says so and names the command that records them. chennai runs cdxgen without letting it install anything. When you run it by hand it may install packages, and those can run scripts of their own.

## Vulnerabilities, memory safety and post-quantum cryptography

[dep-scan](https://github.com/owasp-dep-scan/dep-scan) 7 or later tells three things about a project: the known vulnerabilities of its packages and whether the code reaches them, places in native code that handle memory unsafely, and the cryptography that has to change for the post-quantum transition. chennai runs it when you ask for it, never by itself:

```
pip install owasp-depscan
```

Start it with "Scan with dep-scan" in the [desktop interface](desktop.md#components) or with `:depscan scan` in the [terminal interface](terminal.md#output-panel). It runs in the background, shows its step and the time, and can be stopped. A project has one such scan at a time, and closing the session ends it.

A scan uses the network to fetch the vulnerability database when there is none or it is older than two days. That can be several gigabytes. "Scan offline" and `:depscan offline` use the database that is there and say how old it is. The scan itself always runs without the network.

chennai gives dep-scan a copy of the SBOM that the project already has, and makes one with cdxgen when there is none. dep-scan starts in an empty folder, so that settings and decisions in the project do not apply. Memory safety needs atom, and the parsers of atom then read the project's code. [The sandbox](sandbox.md) wraps the scan when it is on.

The results are kept in `depscan/` of the reports folder once a scan has ended well. A scan that fails or is stopped leaves the earlier results as they were. The results say when they were made and with which database, and say so when the SBOM has changed since.

A part that dep-scan could not look at is "not assessed", with the reason and what to do about it. That is not the same as nothing found. A package without a version in the SBOM is not checked either, and is named.

## Where packages are used

`atom_package_uses` shows where the project uses its third-party packages, from the `callsites` slice of atom 4. Without arguments it lists the packages with their number of uses and the members used most; `package=` takes a module, a package name or a purl, and `file=` one file. The slice is made when it is first asked for, from a copy of the open atom, and is kept in the reports directory until the atom changes. The standard library is left out unless you add `include_builtins=true`.

The terminal interface shows the same in its `packages` view ([views](terminal.md#views)). The lesson [find out what a dependency does](lessons/dependencies.md) uses all of this.
