# Lesson 7: use the desktop interface

The desktop interface is upcoming. It is for use on your own machine and for people who like to try things early: it
is not signed and it is not in the npm package. You will build it, open the sample shop and decide about a finding in
a window. You need the `shop` folder of [lesson 1](../first-finding.md) and Rust.

## Build it

```bash
git clone https://github.com/AppThreat/chennai
cd chennai
cargo build --release --manifest-path gui/Cargo.toml
```

The program is `gui/target/release/chennai-gui`. Put it on PATH or beside `chennai`. When a release has an archive
`chennai-gui-<platform>`, you can unpack that instead; see [installation](../desktop.md#installation).

```bash
chennai-gui --help
```

## Open the project

```bash
chennai gui shop
```

The sidebar lists the project and the sections. Under Findings the list is on the left, and the path and the code of
the chosen finding are on the right. Below the list, "Left out" says what was not assessed and why.

![The findings of the sample shop](../images/desktop-sample.png)

## Read and decide

Choose "A shell command" in the list. The steps of its path are above the file, and the same numbers are beside the
lines. The tabs "Explanation" and "Evidence" tell it in words and show what proves it.

Accept it with the button or `a`, dismiss with `x`, postpone with `z`. Tick several findings to decide about them
together, or press `v` to compare up to four side by side. These are the decisions of `chennai triage`, so run it in
the terminal and you see them there:

```bash
chennai triage
```

## Find your way

`?` lists all keys. Cmd+K, or Ctrl+K on Linux and Windows, searches views, commands, findings and files. `/` goes to
the filter of the section. Open a second project with Cmd+O or Ctrl+O, or drop its folder on the window.

## What to notice

The window contacts nothing by itself. It never asks for the key of a model: it takes it from the environment, as
the terminal interface does. Both keep one list of recent projects, so a project opened in one is offered by the
other.

## What to try next

Look at Components, then Workflows, where a scan or an SBOM runs beside the window. [The desktop
interface](../desktop.md) describes every section.
