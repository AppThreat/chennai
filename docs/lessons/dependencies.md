# Lesson 6: find out what a dependency does

You will list the dependencies of the sample shop, see which parts of each the code calls, and keep a note about one.
You need the `shop` folder of [lesson 1](../first-finding.md). cdxgen is needed, which `chennai setup` installs.

## Analyze without opening the interface

```bash
cd shop
chennai analyze
```

```
Analyzer: atom.
BOM records: 2 crypto, 1 of them leads.
BOM records: 1 service, 0 of them leads.
Language of the atom: PYTHONSRC.
Uses of packages: 19.
```

A record of a BOM is a lead and not a finding: something for a person or an audit to read in the code.

## The bill of materials

Run `chennai`, press Tab until the status line starts with `[REPL]`, and enter:

```
bom
```

```
BOM Components (4)
  library              Flask     3.1.2   pkg:pypi/flask@3.1.2
  cryptographic-asset  MD5
  library              PyYAML    6.0.3
  library              requests  2.32.5
```

`bom flask` filters by name, type, version, package URL or licence. The file is in `.chen/chennai-reports`, named
like `sbom-py-build.cdx.json`.

## What the code does with them

```
:atom_package_uses
```

```
3 packages or modules, 19 uses.
- flask: 16 uses in 1 files: Flask.route (7), request.args.get (5), request.form (2), Flask (1), request.data (1)
- yaml: 2 uses: Loader (1), load (1)
- requests: 1 uses: get (1)
```

Ask about one of them:

```
:atom_package_uses package=requests
```

```
1 uses. Members: get (1).
- app.py:45 call requests get in app.preview
```

The word `packages` shows the same as a table, with the standard library in it, the number of uses and the first
file and line of each. `include_builtins=true` adds the standard library to the tool.

## Keep what you learned

```
:memory save yaml-loader -- app.py /settings reads the request body with yaml.Loader, which can create any object
:memory list
:memory show yaml-loader
```

Unless you [chose git notes](../memory.md), the fact is a Markdown file in `.chen/facts-memory`, sealed with a key in your home directory, so that a file that
came with a project is not believed. The agent reads these facts in later sessions. `:memory forget yaml-loader`
removes it.

## What to notice

An empty list of uses does not show that a package is unused, because uses are matched by name. The bill of
materials says what a project declares; the uses say what its code calls.

## What to try next

`chennai session list` shows everything chennai wrote in `.chen`, and `chennai session clear --dry-run` what would go
([project files](../project-files.md)). For a saved BOM of a host or an image, see
[evidence from BOMs](../audit.md#evidence-from-boms).
