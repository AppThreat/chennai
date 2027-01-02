# chennai

chennai finds weaknesses in source code and binaries on your own machine. Where an analyzer follows input to a
dangerous call, it shows the path that proves it.

![The terminal interface of chennai: a list of findings, and the path and code of an SQL injection](docs/images/terminal-findings.svg)

The analysis is real. Analyzers ([atom](https://github.com/AppThreat/atom),
[rusi, golem, kosi](https://github.com/cdxgen/cdxgen-plugins-bin), [dosai](https://github.com/owasp-dep-scan/dosai)
and [blint](https://github.com/owasp-dep-scan/blint)) read your code, and a fixed set of rules follows input to
dangerous calls. Such a finding carries that path as its proof, step by step, so that you can check it. Some rules,
such as those for a password in the code or an unescaped value in a page template, only match a pattern or a name in the
code. Their findings say `matched`, not `proven`, and the report counts both kinds. Scanning needs no
model, no key and no network, and the same code gives the same report. An agent is there if you want one: with the
key of an Anthropic or OpenAI compatible model it can answer questions, audit the code and write patches, using the
same tools you can run yourself.

## Quick start

```bash
npm install -g @appthreat/chennai
chennai setup        # installs atom and cdxgen, and connects your coding agents
cd your-project
chennai scan         # prints the findings
chennai              # opens them in the terminal interface
```

`chennai doctor .` says what a project needs that is missing. The [first lesson](docs/first-finding.md) does all of
this on a small sample project.

## With your coding agent

Claude Code, Codex, Cursor, Gemini CLI, Kiro, OpenCode and ZCode can do security reviews with chennai. `chennai setup`
offers to connect the ones you have. To do it later, or again after an update:

```bash
chennai setup agents --allow-analysis
```

Then start a new session in a project and ask, for example:

> Review the security of my branch against main.

The agent scans the change, reads the code around each finding and tells you what blocks the merge. It works in the
same way for a pull request, a full audit, a single suspicion or the findings of another scanner. It uses its own
model, so chennai needs no key, and an analyzer checks what it claims. `--allow-analysis` lets it start scans without
asking you. [Use chennai from your coding agent](docs/agents.md) has more to ask, what is changed on your machine, the
setup for a team, and how to connect any other agent over MCP.

## The terminal interface

![Three projects open, with the runs beside them on the workflows page](docs/images/terminal-workflows.svg)

The first screen is the list of findings, with the path of the chosen one and its code side by side. `/` searches
them and `w` groups them by file, call, CWE or severity. Ctrl+P finds any view, command, tool or finding by what it
does. Several projects can be open at once, and scans, audits, patches and SBOMs run beside them as workflows. Dark,
light, 16-color and no-color themes are built in, as are eight color themes, and Ghostty themes are read too.

![The palette of Ctrl+P](docs/images/terminal-palette.svg)

| Key | What it does |
| --- | --- |
| `?` | Show the keys of where you are |
| Ctrl+P | Search everything |
| Enter, Esc | Go into a finding, and back |
| `n`, `p` | Next or previous step of the path |
| `e` | Tell the finding in words, with the usual fix |
| `a`, `x`, `z` | Accept, dismiss or postpone it |
| `/` | Search the findings |
| `o` | Open the place in your editor |
| `v` | Next view: data flows, calls, endpoints, packages and more |
| Ctrl+T | Keys for several projects and workflows |

All keys, views and themes are in [the terminal interface](docs/terminal.md).

## The desktop interface (upcoming)

A window over the same analysis and decisions, for local use and for people who like to try things early. It is not
signed and not part of the npm package. Build it from a clone of this repository with
`cargo build --release --manifest-path gui/Cargo.toml`, put `gui/target/release/chennai-gui` on PATH or beside
`chennai`, and run `chennai gui your-project`.

![A finding in the desktop interface, with its path and the whole file](docs/images/desktop-findings.png)

More about it is in [the desktop interface](docs/desktop.md).

## What you can do

| You want to | Read |
| --- | --- |
| scan a project and decide about a finding | [First finding](docs/first-finding.md) |
| work on several projects and run things beside them | [Projects and workflows](docs/lessons/projects-and-workflows.md) |
| scan a pull request | [Review a change](docs/lessons/review-a-change.md) |
| write your own rule | [A rule and its test](docs/lessons/own-rule.md) |
| ask where input goes | [Follow input through the code](docs/lessons/follow-input.md) |
| find out what a dependency does | [Dependencies](docs/lessons/dependencies.md) |
| let a model look for more, and patch | [Audit and patch](docs/lessons/audit.md) |
| fuzz code that reads files | [Fuzz a reader](docs/lessons/fuzz-a-reader.md) |
| use a window | [The desktop interface](docs/lessons/desktop.md) |
| review code from Claude Code, Kiro, OpenCode and others | [Use chennai from your coding agent](docs/agents.md) |
| run analyzers in a sandbox | [The sandbox](docs/sandbox.md) |

## More

<details>
<summary>Supported languages and artifacts, and how the analyzer is chosen</summary>

| Backend | Targets | What it shows |
| --- | --- | --- |
| atom | Java, Scala, JavaScript/TypeScript, Python, PHP, Ruby, C/C++ | methods, calls, namespaces, tags, literals, data flows, graph algorithms |
| rusi | Rust source | declarations, imports, usages, call graph, data-flow slices, crypto, HTTP endpoints |
| golem | Go source | packages, declarations, usages, call graph, taint summaries, crypto, HTTP endpoints |
| kosi | Kotlin source, with the Java sources beside it | declarations, usages, call graph, data-flow slices, crypto, HTTP endpoints, services |
| dosai | .NET (C#/VB/F#, assemblies) | methods, call graph, data-flow nodes and slices, weakness candidates, dangerous-API reachability, API endpoints |
| blint | ELF/PE/Mach-O/WASM binaries, Android APK/AAB, iOS IPA | binary metadata, hardening findings, capability reviews, symbols, strings, SBOM components, Android and iOS behaviours |

The analyzer is chosen from the target: atom languages start the Scala engine, Rust, Go, Kotlin and .NET their own
analyzers, and a binary, APK or IPA file (by extension or first bytes) goes to blint. A jar, war, ear or aar file goes to atom. A Maven or Gradle project
counts as Kotlin when it has more `.kt` than `.java` files outside its tests. A folder that already holds a `.atom`
file is opened as an atom, whatever its language.

</details>

<a id="installation"></a>

<details>
<summary>Installation: Homebrew, direct download, and the analyzers for Go, Rust, Kotlin, .NET and binaries</summary>

Homebrew, on macOS arm64 and Linux amd64 or arm64:

```bash
brew tap appthreat/tap
brew trust --tap appthreat/tap   # only needed if HOMEBREW_REQUIRE_TAP_TRUST is set
brew install chennai
```

A direct download is on the [releases page](https://github.com/AppThreat/chennai/releases): extract it and put
`chennai` and `chennai-engine` on PATH. The analyzers beyond atom come with a script of this repository,
`bash scripts/setup.sh` (`--no-blint` leaves out blint). Details are in [installing](docs/install.md).

</details>

<details>
<summary>Container image with every analyzer</summary>

```bash
docker pull ghcr.io/appthreat/chennai:latest
docker run --rm -it -e ANTHROPIC_API_KEY -v "$(pwd)":/app:rw -w /app ghcr.io/appthreat/chennai:latest /app
```

The image has the toolchains for atom, the Android SDK, chennai, every analyzer and blint. The key is only needed
for the agent. [More about the image](docs/install.md#container-image).

</details>

<details>
<summary>Requirements: memory, Java and the programs each language needs</summary>

At least 4 GB of free memory for the interface and the engine together. Java 23 or newer only for free-form queries
and data-flow expressions in the native engine, and for the JAR fallback. Rust and Go need `rusi` and `golem`;
Kotlin needs `kosi` and a JDK; .NET needs `dosai`; binaries need `blint`. The full list is in
[requirements](docs/install.md#requirements).

</details>

<details>
<summary>Needed only sometimes: audits, patches, exports, MCP, sandbox, clean-up, configuration</summary>

- [`chennai audit`](docs/audit.md) and [`chennai patch`](docs/audit.md#patches) use a model.
- [`chennai fuzz`](docs/fuzzing.md) runs code in Go, Rust, C, C++, JavaScript, Python, PHP, Ruby, Java, Kotlin, Scala and .NET on damaged inputs, in a container without a network, when you allow it.
- [`chennai review`](docs/review.md) reviews a pull request, a commit or a branch, and posts short comments on lines and columns when you ask for it.
- [Reports and exports](docs/reports.md): HTML, SARIF, CycloneDX VDR, JSON and `chennai diff`.
- [`chennai mcp`](docs/agent.md#chennai-mcp) serves the analysis to another agent. [`chennai setup agents`](docs/agents.md) connects the common ones.
- [`--sandbox`](docs/sandbox.md) runs the analyzers without a network and with only the files they need.
- [`chennai projects`](docs/terminal.md#all-projects) lists every project with what was found in it, and both interfaces start with that list.
- [`chennai session`](docs/project-files.md#cleaning-up-chennai-session) shows and removes what chennai wrote.
- [Configuration](docs/configuration.md): every option, environment variable, config key and settings file.
- [Ghostty, Rex and tmux](docs/terminals.md): open chennai and your editor in one of these terminals.
- [Editors](docs/editors.md): `chennai lsp` shows the findings in the code of your editor, and records your decisions.

</details>

<details>
<summary>Screencasts: a JavaScript project, and Android apps</summary>

Analysing cdxgen, a JavaScript project:

[![asciicast](https://asciinema.org/a/1D6OQ5rn5yRSN393.svg)](https://asciinema.org/a/1D6OQ5rn5yRSN393)

Analysing Android apks:

[![asciicast](https://asciinema.org/a/AjDLPEPUlnI3aCgN.svg)](https://asciinema.org/a/AjDLPEPUlnI3aCgN)

</details>

## Documentation

The [documentation index](docs/README.md) lists every lesson, guide and reference page.

## Trust and privacy

Analysis runs on your machine, and chennai has no server. Text of your code leaves the machine only when you use a
model or connect another agent over MCP. Decisions, remembered facts and rule files that came with a project are not
used unless you say so, so a project cannot dismiss its own findings with them. A threat model in the project is read
and can leave findings out, so read it before you trust a result. The analyzers read code that you may not trust;
[`--sandbox auto`](docs/sandbox.md) narrows what they can do. Report a weakness in chennai as
[SECURITY.md](SECURITY.md) describes.

## Development

[Development and design](docs/development.md) has the build steps, the architecture and the ideas behind it.

## License

MIT
