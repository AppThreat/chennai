# Security

This page says what chennai protects against when it looks at a project that you do not trust, and what it
does not.

## What chennai trusts

You, your settings in `~/.config/chennai`, the key there that seals what chennai writes, chennai's own
files, and the programs that you installed: the analyzers, the engine, git, safer-exec and the toolchains.
chennai takes none of them from the analyzed project, also when `PATH` leads there; a variable such as
`ATOM_CMD` is your own choice and is followed. When the project is your home folder or holds it, the
programs in it are yours and are used.

The analyzed project is not trusted. That covers its code, names, comments, documentation, BOMs, agent files
and any `.chen` folder that came with it. Reports and analyses without chennai's seal are not taken for its
own. Some files of the project are read as settings on purpose: `.chennai/threat-model.md` can hide findings
(the report names the threat model it used), and `.chennai/config.toml` can ask for a stricter sandbox mode,
never a weaker one. Read the threat model of a project that you do not trust before you audit it.

## Running code of the project

chennai does not run the build scripts, tests or package managers of a project unless you ask:
`--allow-build` compiles Rust code, `patch --test-command` runs your test command on a copy, and
`--reproduce` runs a test that the model wrote, in a container without network, and `chennai mcp
--allow-exploits` does the same for tests that the client writes. `--allow-eval` lets an MCP client run any
code in the engine. Do not use these on a project that you do not trust, except `--reproduce` and
`--allow-exploits`, which keep their tests in the container.

chennai tells Go, Cargo and the analyzers to download nothing while they look at a project. That keeps an ordinary
project from causing requests. It does not hold back a tool that a project has taken over; the sandbox does.

## A hostile project without the sandbox

This is the default. The analyzers parse the project's files with your rights. A project that exploits a
fault in an analyzer, a parser or a toolchain can do what you can: read your keys, change your files and use
the network. A project can also try to mislead the model of an agent with text in its files; a claim then
still has to pass the analyzer's check, but what the model reads, it may repeat.

## A hostile project with the sandbox

With `--sandbox require`, or `auto` where `chennai doctor` shows the level `full`, a tool that the project
takes over has no network, cannot read your SSH keys, cloud credentials, the credential files of your package
managers or your other projects, does not get variables whose names mark them as keys, and cannot write
outside its output, the project's `.chen`, its temp folder and the few caches that
[docs/sandbox.md](docs/sandbox.md) lists.

It can still read the project and whole package caches, write wrong results, fill the disk or use the
processor, leave a process behind, and, for the tools that may, start other programs that it can read. The
model provider still receives what the agent reads. Under `auto` a program runs without the sandbox when the
sandbox cannot be had, which chennai says once; use `require` when that is not acceptable. On
Windows the sandbox does not hold atom, cdxgen or kosi, and does not limit which readable programs a tool in it
starts. The [limits](docs/sandbox.md#limits) are listed in full.

## Facts from other people

With `memory_store = "git-notes"`, facts about a project are kept in its git repository and can be fetched from a
remote. Anybody who can write to the remote can put facts there. chennai uses those that are signed with a key that
you trust, which is never decided by a project or by fetching. Facts of anybody else do not reach the agent of
chennai, whose git tools refuse objects of these notes, and are only printed when you ask for them. What a trusted
person wrote is given to the agent as a hint in a block of its own; it can still be wrong or mislead a model, like
any text.

Private facts are not sent by chennai, and are not encrypted in the repository. A plain `git push --mirror` sends
them. Whoever has your `state.key` can sign as you. A fork, or any repository that contains the first commits of a
project, passes for the same project. What was sent cannot be recalled. chennai does not fetch from or push to a
remote whose settings start a program. It talks to a remote from an empty repository that holds only the shared facts,
so a server cannot ask for other objects of yours. A state of the facts that lacks some that were there before is
refused until you accept it. [What is protected and what is not](docs/memory.md#what-is-protected) has
the full list.

## Removing files

`chennai session` never removes a file that it cannot tell as its own. It goes by the fixed names that
chennai and its analyzers give inside `.chen` and by a sealed list of the other files that a run made. A
file that appears in the reports folder inside `.chen` while a run works there counts as the run's. Files
that chennai does not know, that git tracks, that are hard-linked or read-only, or that belong to another
user are kept and named. A link in `.chen` is neither followed nor removed. A forged list is not used. Decisions and notes are
removed only with `--with-decisions`, and only those with a valid seal.

Archives of `chennai session archive` can hold source code and secrets found in it. Only their owner can
read them.
