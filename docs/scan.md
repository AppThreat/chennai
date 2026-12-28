# Scanning a project

`chennai scan` finds weaknesses with fixed rules and no model. This page describes it together with the commands around it: `doctor`, `analyze`, `surface` and `explain`. The [first finding](first-finding.md) lesson shows them on a small project.

## `chennai scan`

Finds weaknesses with a fixed set of rules. It needs no model, no key and no network, and the same code gives
the same report.

```bash
chennai scan ./app
chennai scan ./app ./api ./web     # one after the other, with a table at the end
```

With several paths each project is scanned on its own and writes its own reports. A project that cannot be scanned does not stop the others. The exit status is 1 when `--fail-on` applies to any of them, else 2 when any was not assessed in full, else 0. `--source`, `--reports-dir`, `--threat-model` and `--since` are about one project and are refused with several. With `--json` the reports are printed as one array, and the table goes to standard error. Characters in names and code that a terminal acts on are written as `\u` escapes in every `--json` document that is printed.

A single file can be scanned when it is an atom, a program or a package. atom reads the classes of a `.jar`, `.war`, `.ear` or `.aar` file, and blint reads an APK, an IPA or a program. The findings in a package name the class file and the line of its source, as in `demo/Main.class:7`, when the classes have line numbers. The classes of libraries that are packed into the file are scanned with it. The atom of a package is made again only when the file changes. A program or a package has a reports folder of its own, `.chen/chennai-reports/files/<name>-<hash>` in the folder that it is in, so its report replaces neither the one of that folder nor the one of another file. `chennai explain`, `chennai triage` and `chennai projects` find it when they are given the file, as in `chennai triage --path app.apk`. The report of an atom is written to the reports folder of its project. Any other file is refused, because its report would be empty.

The project is analyzed first, and that analysis is used again until a file changes. An analysis that came with
the project is not used; name an `.atom` file to scan one that you trust. Each rule then looks at the
paths from input to one kind of dangerous call, such as a shell command, an SQL statement or the path of a
file. `chennai scan --list-rules` prints the rules with their CWE and the analyzers that support them.

Nothing is downloaded while a project is analyzed, with or without the sandbox. Go modules and crates that are
not on the machine are named in the report under what was not assessed. Run `go mod download` or `cargo fetch`
where the network is allowed, and the next scan includes them. atom does not start Maven, Gradle or sbt, because
these also run code that the project names.

A finding of these rules says that a path exists, not that the project can be attacked: it carries the path as
its proof, the state `proven` and the review `not reviewed`. Paths that end at the same call are one finding with its other sources listed. The
rules leave a path out when they cannot tell, for example when the value is checked on the way, is bound to a
statement, or comes from the person who runs the program. The report names those calls and the reason under what
was not assessed, so that you can look at them. Calls in tests and in a folder named `examples` outside the
source folders are treated the same way.

For the languages that atom reads, the code property graph decides whether a check protects a path. A check
counts when it is a call that takes a value of the path and either the value passes through it or it is a
condition that has to hold for the sink to be reached, so a check of another value, a check in the other branch
and a result that nothing is decided by do not count. A path is also left out when every value of the call comes
from something harmless: a fixed text, a number, an entry of a fixed table, the address of a route, or a
condition that lets only such values pass, followed through other functions of the project and through their
callers. For the memory errors of C, the check for NULL, the bound or the limit has to come before the use in the
control flow and be about the same variable, with no new value in between. The report names the check with its
file and line.

In C and C++ a command is often put together in a buffer. The rule for commands follows a value through `snprintf`,
`strcpy`, `strcat` and the like to `system` and `popen`, and to `execl` and its relatives where they start a shell. A
number, or a value that `strcmp` compares with a fixed text first, does not count as weak there. The input that it
knows in these languages is the arguments of the program; what a program reads from a socket, from standard input or
from the environment is not followed.

Some guards cannot be judged: a condition whose branch cannot be told, or a function that only its name calls a
check. The path then stays a finding with low confidence, and the reason names the guard. A path also stays a
finding when anything on the way is not understood.

A path that is left out because a rule cannot tell whether a check is enough is not forgotten. It is named in the
coverage notes, and the JSON document lists it under `checked_paths`, together with the findings whose path passes
a check or a change by the project's own code. [`chennai audit`](audit.md) gives this list to a role that reads
each check.

Some reasons to leave a path out are still patterns on the code of the path: whether a command runs in a shell,
whether markup is written, whether a template switches its escaping off, and the words of settings that are taken
as safe, such as `SafeLoader`.

golem has no graph here, so for Go chennai reads the source text for the same questions, and the paths of rusi,
kosi and dosai are judged from their steps and the text of the lines on them.

A second set of rules needs no path. They look for a password hashed with a fast algorithm, an outdated cipher, a
certificate check that is switched off, an old version of TLS, a key that is too short, a token that is not verified,
a secret in the code or from a predictable generator, and a debug server.

For the languages that atom reads, a scan also reports Unicode that hides what the code does: a name that looks like
another name of its file (`lookalike-name`), such as `isAdmin` spelled with a Cyrillic letter or an escape;
bidirectional control characters in a string (`bidirectional-control`); and, in Java, a Unicode escape that ends a
line, a comment or a literal, so that what reads as a comment is compiled (`hidden-code`). atom records these in every
atom that chennai builds. It does not see bidirectional controls in most comments.
A broken cipher that atom's crypto flows name is reported as `weak-cipher` also when no operation gets it, such as
`algorithms.TripleDES(key)` in a method that only returns it. This needs a language for which atom records crypto:
Java, Python, PHP, Ruby, C and C++.

For the languages that atom reads, the rules about calls ask the code property graph which fixed values and settings
a call gets, also when they come through a variable, a constant or the callers. Where the graph shows the weak value
itself, such as `verify=False` or the name of a broken cipher, the finding is `proven`. When a call can also get
another value, the finding has low confidence. For a password that is hashed and for a secret made from predictable
numbers, the graph shows where the value comes from and goes to, but only its name says what it is, so these findings
are `matched`. The rules on settings files, secrets in the code, Android and C# match a pattern on the text, and so do
the rules about calls in your own rule files. The records of the analyzers are used too, and
findings from them are `proven`, because an analyzer made the record: the
cryptography findings of dosai, golem, rusi and kosi, the memory errors that atom finds in C, unsafe code in Rust,
Go and Kotlin, and what blint says about a binary. With an atom, such a finding also names the nearest entry point
that calls the code. A digest of a file or a random delay
protects nothing, so such places are named under what was not assessed. A missing permission check needs
[`chennai audit`](audit.md#chennai-audit) or a person. A certificate check that is switched off only
under a condition, such as a setting of the user, has low confidence and names the condition.

Templates of pages are read as well: Jinja, Django, Twig, EJS, Handlebars, Pug, Thymeleaf, JSP, ERB, Blade,
Razor and the templates of Go. Where one writes a value without escaping it, and the code that renders the
page takes that value from a request or from stored data, the scan reports cross-site scripting. No analyzer
has shown such a path, so the finding is never called proven (its state is `matched`), and one about stored
data has low confidence.
Values that could not be connected with the code are listed under what was not assessed. For Haml, FreeMarker
and Velocity the report only names the lines that may write a value unescaped, and Vue components are not read
this way.

For Android, the scan reads the manifests and the files that they name: parts of the app that others can
start, backups, traffic without encryption and folders that a file provider shares. In Kotlin and Java it
reports values of an intent that choose the address of a WebView or start another part of the app. For .NET,
chennai tells dosai about sources and dangerous calls that dosai does not list, also when the packages of the
project are not restored. What the manifests, Android code and C# files show is matched in the text, so these
findings are `matched` too.

### Which findings come from an analyzer

The findings of the data-flow rules and of the records of atom, golem, rusi, kosi, dosai, blint and the BOM tools
rest on an analyzer, and their state is `proven`. So are the settings and ciphers that the graph shows in a call. Findings that go by a pattern or a name are `matched`, and so are
those of the templates of pages, which chennai reads as text. The report of a scan says how many of the asserted findings rest on an
analyzer and how many on a pattern or a name.

A `matched` finding is asserted when its confidence is above Low. A pattern has low confidence when it only
suspects something that the line does not show: that input reaches the address of a WebView or an intent, that a
string chooses the type of a serializer, that a key is made from a known value, that a SQL statement in C# is put
together from input, or that a text may be a password and not a label. A check that is switched off only under a
condition has low confidence too. Such findings are not asserted, so they do not count for `--fail-on` or in the
SARIF and VDR exports. They stay in `report.json` and `report.detailed.md`, and the interfaces mark them as
uncertain.

For Rust only the syntax of unsafe code is read, because more needs a build. `--allow-build` lets rusi use the
compiler, which finds more. That needs a nightly toolchain and runs the build scripts and macros of the project
and of its dependencies, so use it only for code that you would build yourself. Cargo is told to stay offline
then too, but only the sandbox keeps those scripts from the network.

In a build, look only at what changed and fail on serious findings:

```bash
chennai scan . --since origin/main --fail-on high --export sarif
```

The threat model of the project can leave findings out. When you scan a change of somebody else, name the one that
counts with `--threat-model FILE`; an empty file stands for none.

`--baseline FILE` leaves out the findings that a file lists, written with [`chennai triage baseline`](triage.md), and
`--min-severity` leaves lower severities out of the Markdown reports and the exports.

A scan covers every language and every package of a repository that chennai has an analyzer for, and writes one
report. The report names source files that no analysis has, and says that it is incomplete when code is missing.
It gives the reason for each file that atom left out, and says how many files atom could read only in part.

The exit status is decided in this order:

1. 2 when nothing could be assessed.
2. 1 when `--fail-on` applies.
3. 2 when an analyzer failed and nothing of its language was analyzed, for example because it stopped with an
   error or is not installed. The report is written and has the findings of the other languages.
4. 0 otherwise. A part that was read only in places, an unresolved import, missing BOM evidence, a language that
   chennai does not analyze and Scala code that is not compiled leave it at 0, and the report names what is missing.

The report files are the same as those of an audit, so [exports](reports.md) work the same way, and
`--json` prints the `chennai.audit.v2` document.

### Scanning again as you work

`chennai scan --watch ./app` scans, then scans again after files of the folder were saved, until Ctrl+C. After the
first run it prints only what is new and what is no longer reported since the run before, and one line with the
counts. `--min-severity` limits both, and `--out` and `--sarif` are written after every run.

```text
10:15:55  32 findings: 21 high, 11 medium.
New:
  high     app/views.py:166  Untrusted input reaches a shell command
10:16:25  1 new; 33 findings: 22 high, 11 medium.
```

A finding that is no longer reported is not shown to be fixed. When a run did not look at everything, a missing
finding is listed once as "Not seen" instead, and is not called new when it is reported again. The same holds for a
finding whose path has a place in a file that atom read only in part, for example because of a syntax error: the
report names those files under `coverage.read_in_part`, and the other findings are compared as usual. `chennai diff`
and the comparison pages follow the same rule.

Saves that follow each other within about a second make one run, and a file saved during a scan is scanned after
it. Files that are written without a rest wait for 8 seconds at most. Scans never run side by side. Hidden folders
such as `.git`, the folders chennai writes to, what a scan does not read and the build folders of Cargo, Maven and
Gradle do not start one. Neither does a file that the watch writes its own output to, as with `2>err.log`, and a log
file (`.log`, `.out`, `.err`, `.trace`, `.pid` or `.tmp`) that alone started three scans in a row without a
difference, such as that of `| tee x.log`, starts no more, which one line says; `rescan = "on-save"` does the same.
A link is compared by itself and not by what it leads to. A file that is saved without a change of its size or its
time of change is not seen. chennai reads the size and time of each file at intervals instead of asking the system
for events: 0.5 seconds for a small project and 2 seconds for one of 20,000 files, where one look takes about 0.1
seconds, and never more than 5.

`--format json` writes one JSON document on a line for each run, with `schema` `chennai.watch.v1`, `run`,
`complete`, `compared` (false for the first run that worked), `counts`, `new`, `no_longer_reported` and `not_seen`. A run that failed writes a line with `schema`,
`run` and `error`, and the next run is compared with the last one that worked. `--format json` also works without
`--watch`, as `--json` does. `--watch` needs a folder and cannot be combined with `--fail-on`.

## Rules of your own

A TOML file adds rules, names sources and validators that only your project has, and switches built-in rules off:

```toml
disable = ["debug-server"]

# A path from input to a call.
[[rule]]
id = "audit-log-forging"
cwe = "CWE-117"
severity = "medium"
reaches = "the audit log"
sink = [{ calls = ["write_audit"], arguments = [1] }]
checks = ["one_line"]
remediation = "Take line breaks out of the value."

# A call that is a weakness wherever it stands. The patterns are regular expressions on its code.
[[call]]
id = "old-client"
cwe = "CWE-477"
severity = "low"
title = "The old client is used"
calls = ["LegacyClient"]
code = ['LegacyClient\(']

# A call that returns input.
[[source]]
calls = ["read_queue"]

# A call that makes a value safe, for these rules or for all of them.
[[validator]]
calls = ["clean_path"]
rules = ["path-traversal"]
```

`chennai scan . --rules team.toml` uses the file, and so does `chennai audit`. Rules in
`~/.config/chennai/rules.toml` are always used. A project can hide its weaknesses behind such a file, so
`.chennai/rules.toml` in the project is used only when `--rules` names it, and the report says which files were
in use. A sink with `calls` alone and the `[[call]]` and `[[source]]` entries work for the languages of atom, and
the report says when they were not used; for another analyzer, a sink names it and one of its categories, such as
`{ analyzer = "golem", tag = "command" }`.

Mark the lines that have to be found in a directory of samples with a comment `scan: audit-log-forging`, and
check that the rules find those lines and no others:

```bash
chennai test-rules ./samples --rules team.toml
```

The lesson [write a rule and test it](lessons/own-rule.md) builds such a file step by step.

## `chennai doctor`

Says which languages a project has, whether a scan can look at them here, and what to install when it cannot:
an analyzer, a program that it starts such as `go`, `cargo`, `node` or `php`, or a build file.

```bash
chennai doctor ./app
```

Nothing of the project runs. The exit status is 1 when a language cannot be analyzed, and `--json` prints the
result for a script. Under "Sandbox" it also names the [sandbox](sandbox.md) mode, the sandbox engine it
found with its version and contract, what this machine can enforce and which programs would run without a sandbox.

## `chennai analyze`

Makes the analysis of a project without a model: the atom or the report of its analyzer, the SBOM, what the BOM rules say about it and, with an atom, where the project uses its packages. An analysis that is still about the code is kept, and an older one is made again. The atom is written as `app.atom`, with `app.parse.json` beside it, in `.chen/chennai-reports`, which git ignores. An atom that already lies in the project directory is left alone.

```bash
chennai analyze ./app
```

## `chennai surface`

Lists the functions that input enters, the dangerous calls that each of them reaches, and the functions that most
of the paths go through, where one check covers many paths. It shows all paths to calls that a rule is about, also
those that `scan` does not report, so it is an overview and not a list of weaknesses.

```bash
chennai surface ./app
```

`--json` prints all of it. When a project has no input that the analyzer knows, as a library, the parameters of its
functions count as input.

## `chennai explain`

Tells a finding of the last scan or audit in words, from templates and without a model: where input enters, each
place it passes, why the last call is dangerous, the usual fix for that weakness in the language of the file, and
what is left for you to check.

```bash
chennai explain F-38e2
```

It reads the last report of the project in the current directory. `--path` names another project, and `--report` names a saved `report.json`.
