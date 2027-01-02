# The sandbox

`--sandbox auto` or `--sandbox require` runs the programs that chennai starts inside
[safer-exec](https://github.com/cdxgen/safer-exec). This page says how to turn the sandbox on, what an incomplete
report looks like and what each program may do. The table in the code is `tui/src/shared/sandbox/profiles.rs`,
and the paths come from `grants.rs` beside it.

## Turning it on

The analyzers read code that you may not trust. chennai can run them, and most other programs that it
starts, in a sandbox made with [safer-exec](https://github.com/cdxgen/safer-exec): no network, and only the
files that the tool needs. chennai starts its engine, `safer-exec-rt`, directly, so the sandbox needs no Node.js
of its own. It is off unless you ask for it.

```bash
chennai scan ./app --sandbox auto
```

| Mode | What happens |
| --- | --- |
| `off` | the default: programs run with your rights |
| `auto` | programs run in the sandbox where the machine can do it, and chennai says which run without |
| `require` | a program runs in the full sandbox or not at all, and a command that analyzes stops before it starts |

`--sandbox` comes before `CHENNAI_SANDBOX`, which comes before `sandbox = "auto"` in
`~/.config/chennai/config.toml`. A project can set the same key in its `.chennai/config.toml`, and that only
makes the mode stricter, also than the command line.

The engine has to speak contract 2 of safer-exec, which `safer-exec-rt --describe` lists. `chennai setup`
installs it with npm, from the package of safer-exec for your system and processor. chennai looks for it in this
order, and never takes one that lies in the analyzed project, also through a link:

1. the file that `SAFER_EXEC_RT_CMD` names,
2. the package that `chennai setup` installed,
3. `safer-exec-rt` on `PATH`,
4. the package inside a global `@cdxgen/safer-exec`.

An engine without contract 2 is not used: `auto` runs the programs without a sandbox and says so, and `require`
does not start them. `SAFER_EXEC_CMD`, which named the command line of safer-exec, is no longer used.
`chennai doctor` shows the engine that is found, its version, its contract and the level of the machine.
macOS and Linux are supported, and so is Windows 11 in a terminal of a signed-in user, except for atom, cdxgen
and kosi: there `auto` runs them without a sandbox and says so, and `require` does not start them.
See [platforms](#platforms).

## A run that did not end as asked

For each program the engine writes a report that says how the program was isolated and how the run ended. The
status of a program and what it wrote count only when that report is complete. When the engine is killed,
refuses the run, applies less than the full sandbox where it was asked for, or writes something that chennai
cannot read, the step fails with an error that names the engine. The output of that run is removed, and the
report of the scan is incomplete. A program whose arguments, variables or paths are not UTF-8 cannot be
described to the engine and is not started, in `auto` as in `require`.

## Incomplete reports

A sandbox that is too tight could make an analyzer find less. When an analyzer was refused something, or
left out what it should have written, the report is headed "Security report (incomplete run)", and its
Coverage names the tool and what was refused:

```
The sandbox refused atom something, so what atom reports may be incomplete: reading /tmp/outside.py. `--sandbox off` runs it without.
```

Do not read such a report as a result. The exit status of `scan` does not change for it, unless an analyzer [failed outright](scan.md). The next scan
analyzes the project again.

## What every wrapped program gets

It has no network and no write access to places that start programs later, such as shell profiles. On macOS
it has no access to `/tmp` unless it is granted. It may read its own installation, that of its interpreter
and of the helpers of its profile, and what the run names. It may write what the run names and a temp
folder of its own. It can read its working directory, which is that temp folder when chennai would otherwise
pass on the temp folder of the machine. Node.js is granted to the tools that run on it, and to no other. Of the
environment it gets `PATH`, `HOME`, `TERM`, the locale and the few variables of
its profile, and never one whose name says that it holds a key, token or password. No program is looked up in
a folder of `PATH` that lies in the analyzed project.

## The profiles

"Listed" means itself, its interpreter, its helpers and its toolchains. "Readable" means any program that it
may read, which includes those of the system and of the project. An empty home is a new folder; toolchain
folders below your home are granted one by one.

| Profile | Reads | Writes | May start | Home | Refusals looked at |
| --- | --- | --- | --- | --- | --- |
| engine | the atom and source of the run, the JDK | the open atom | readable | empty | no |
| atom | the project, its SBOM, the JDK, Maven and Gradle libraries, Python packages | the project's `.chen` or what [takes its place](project-files.md#read-only-projects-and-work-folders), its own [cache](project-files.md), the output folder, Maven's lock folder | readable | empty | yes |
| cdxgen | the project, the JDK, Maven and Gradle libraries, Python and NuGet packages, .NET | the project's `.chen` or its stand-in, the output folder, Maven's lock folder | readable | empty | yes |
| cdx-audit | the BOMs that were gathered | the reports folder | listed | empty | yes |
| dep-scan | the project, the JDK, Python packages, the vulnerability database | a folder of its own in the temp folder, from which chennai takes the results | readable | empty | yes |
| golem | the project, the Go installation and module cache | the reports folder, a Go build cache of chennai's | readable | empty | yes |
| rusi | the project, the rustup toolchains, Cargo's programs, registry, git checkouts and settings without credentials | the reports folder, `Cargo.lock` of the project or a temp folder in place of it, Cargo's lock files | listed | empty | yes |
| rusi with `--allow-build` | the same as rusi | the same as rusi, and `target` or the build folder in place of it | readable | empty | yes |
| kosi | the project, the JDK, Maven and Gradle libraries | the reports folder, Maven's lock folder | listed | empty | yes |
| dosai | the project, .NET, NuGet packages | the reports folder | listed | empty | yes |
| blint | the binary | the output folder | listed | empty | yes |
| git | the repository, your git settings without the credentials file | nothing | readable | yours, only what is granted | no |
| rg | the source folder | nothing | nothing | empty | no |
| cargo | the folder, the Rust toolchains and Cargo's caches | Cargo's lock files | listed | empty | yes |
| rustup | the Rust toolchains | Cargo's lock files | listed | empty | no |
| parser | one file from its input, and the Rust toolchain when it is a program of rustup | nothing | listed | empty | no |
| tests (`patch --test-command`) | the copy of the project, the Go, Rust and Java toolchains, the Go and Cargo caches | the copy, Cargo's lock files | readable | empty | only when they fail |

Each row also writes the temp folder of its own run. For tests, the Go build cache is in that folder, so
that what the code of one project writes does not reach the analysis of another. What the tests were refused
is printed and does not mark a report.

## What is never wrapped

| Program | Why |
| --- | --- |
| `npm`, for `chennai setup` | it installs from the registry, which needs the network and write access to where programs are installed; it runs no script of a package |
| `depscan vdb download`, for a scan with the network | it fetches the vulnerability database when you start such a scan; it is not given the project and starts in an empty folder |
| `gh`, for `chennai review` | it needs the network and your login on GitHub, which no other program gets |
| docker or podman | access to its socket is access to the machine, and `reproduce` and `chennai fuzz` isolate their containers themselves: no network, no capabilities, nothing of your environment, a read-only file system and limits for memory, processes and time. A container of `chennai fuzz` writes only to its work folder ([the container](fuzzing.md#the-container)) |

chennai itself is not wrapped either: it reads the project and, for the agent, talks to the model provider.
It also runs safer-exec-rt, `go env` (to find the Go folders, when a profile needs them) and, to end programs,
the process tools of the system outside the sandbox.

## Platforms

| | macOS | Linux | Windows |
| --- | --- | --- | --- |
| Sandbox | yes | yes | yes, except atom, cdxgen and kosi |
| Refused files and hosts listed | yes | no | no |
| How a missing result is noticed | the list, the program's messages, checks of the results | the program's messages, checks of the results | the program's messages, checks of the results |

On macOS the list comes from Apple's `log show`, which costs about 0.6 s for each program whose refusals are
looked at. Linux does not list refused files, so chennai checks what the analyzers wrote: files that are
missing from an analysis, data-flow slices that cdxgen did not write, and error messages that show a
refusal. That is a weaker check than a list.

When a machine can enforce only part of a profile, `doctor` shows the level `reduced`. `auto` runs the
programs with what there is and says so, and `require` refuses. This is common in an ordinary container.
The level `full` needs user namespaces. Docker's own seccomp profile forbids them, so there a container needs
`--security-opt seccomp=unconfined`; `--cap-add SYS_ADMIN` alone is not enough. With `reduced`, a program
could still not read secrets, write outside its folders, use the network or signal chennai on a kernel of
version 6.12 or later. What it leaves in the background survives the run there. On an older kernel `reduced`
holds back less. Hosts with AppArmor, such as Ubuntu, were not tried.

On Windows the Rust compiler does not find the linker of Visual Studio in the sandbox, so the tests of a patch to
a Rust project fail there. `--sandbox off` runs them without.

The tests of a patch may use the loopback interface on Linux, where the sandbox has one of its own, and not on
macOS, where it would reach the services of the machine.

On Windows the sandbox needs Windows 11 with the BaseContainer API, which `safer-exec diagnostics` of the npm package `@cdxgen/safer-exec` shows, and
a terminal of a signed-in user. Over SSH or from a service, Windows cannot start Node.js, Java or git in a
container, and chennai reports that there is no sandbox. atom, cdxgen and kosi run without one, because Java
cannot resolve the path of a file there and would leave files out. `auto` says so, and `require` does not
start them, so `require` cannot analyze the languages of atom. A program in the sandbox may start any program
that it can read, also where the table says "listed", and that includes those of Windows. The tests of a patch
in Rust cannot link in the sandbox.

What `chennai session` removes and keeps, and the end of a scan by Ctrl-C and by `taskkill`, were tested on
Windows 11 for ARM64. Windows has no check of who owns a file yet.

Tests run a hostile program in place of each tool. It tries to read secrets, to write outside its folders, to
use the network and to reach chennai itself. `cargo test hostile -- --ignored` does this on macOS and
`cargo test --test sandbox_linux` on Linux, also in a container, both with `SAFER_EXEC_RT_CMD` set. Without it the
Linux tests say that they are skipped. On Windows the command is that of macOS, in a session with a desktop, and
it leaves out atom, cdxgen and kosi. What a profile allows on purpose is in the table above. A script stands in
for the engine in `cargo test --test sandbox_engine`, which needs no sandbox.

The tests also read the schema and the example reports of the contract, of which `tui/tests-data/contract` is a
copy. `python3 ci/check_contract.py <safer-exec checkout>` says whether the copy is still the same.

## Limits

The sandbox narrows what a tool can do. It does not make a hostile project safe.

- Whole package caches (Go modules, Cargo, Maven, Gradle, NuGet, Python) are readable, including code of
  your other projects that is in them.
- git follows a `.git` file that names a repository elsewhere only when that repository names the project as
  its worktree or submodule. With `git init --separate-git-dir` the history cannot be read.
- Tools marked "readable" may start any program they can read, also one that they wrote themselves.
- A process that a tool leaves behind can outlive the run, on macOS in particular one that starts a session
  of its own. It stays inside the sandbox.
- atom and cdxgen can write the whole `.chen` folder of the project. Reports, decisions and notes carry a
  seal made with a key that they cannot read, so a change to them is noticed; caches carry none.
- golem's build cache in chennai's cache folder is shared between projects.
- atom can write the cache of the analyzed project, which is in your cache folder, and no cache of another one. A tool
  that was taken over can leave a wrong entry there for the next run of the same project.
- What a tool reports is still the tool's word. A tool that was taken over can write a wrong result into its
  own output.
- With `--allow-build` the build scripts of a Rust project may write into its `target` folder and nowhere else in it.
  One that writes or generates code elsewhere, or that fetches something, makes the report incomplete.

## Cost

Starting a program in the sandbox adds little, but on macOS asking for the refusals adds about 0.6 s each.
Small projects take up to a few seconds longer: +55 to +122 % was measured on tiny samples. Over three noisy
runs of a scan that takes 36 to 45 s, the median was +0.3 % and the mean +14 %.
On Linux a sample took 4.3 s instead of 3.5 s, and chennai's own Rust code 4.1 s instead of 3.2 s (medians of
three runs). These times were measured when chennai started the Node.js command line of safer-exec, which
adds the start of Node.js to each program.
