# Development and design

## Prerequisites

- Rust 1.101.0 (`rustup` installs it from `rust-toolchain.toml`)
- Scala 3.10.1 and sbt 2.1.4 (for atom mode engine development; chen 4.0.21 is fetched from GitHub Packages, so set GITHUB_TOKEN)
- GraalVM Community Edition 25 for native-image builds (optional for development)
- Rusi binary (for Rust mode development, optional)

## Build

```
# Engine (staged JAR distribution, atom mode only)
(cd engine && sbt stage)

# Engine native image (requires GraalVM, atom mode only)
bash ci/native-image.sh

# The program that runs inside the containers of chennai fuzz (optional, for Linux on both processors)
bash ci/fuzz-runner.sh

# TUI (required for all modes)
(cd tui && cargo build --release)

# Desktop interface (optional)
(cd gui && cargo build --release)

# Rusi (for Rust mode development, optional)
(cd /path/to/rusi && cargo build --release -p rusi-cli)
```

`ci/fuzz-runner.sh` adds two Rust targets with `rustup` and puts the two programs into `fuzz-runner/dist`, from where the build of `tui` takes them into chennai. Without them chennai builds, and `chennai fuzz run` says that they are missing. The tests that fuzz samples with planted defects in containers are ignored by default, because they need docker and the images of the languages, which `docs/fuzzing.md` names:

```
(cd tui && cargo test --test fuzz -- --include-ignored --test-threads=2)
```

Each test fuzzes for a few seconds, which is too little when all of them share the processors.

## Native image metadata

The native engine reflects only on what `engine/src/main/resources/META-INF/native-image` names. After a dependency change, regenerate it with a GraalVM `JAVA_HOME` and compare the binary with the JVM engine:

```
bash ci/trace-native-image.sh
bash ci/native-image.sh
bash ci/native-smoke.sh engine/target/graalvm-native-image/chennai-engine
```

## Build all npm packages locally

```
bash wrapper/nodejs/scripts/build-local.sh
```

## Architecture

chennai is built on the [chen](https://github.com/AppThreat/chen) library (Code Hierarchy Exploratory Network). (chennai stands for chen N ai.)

chennai has two analysis paths depending on the project language.

### Try it as a user has it

The tests of the crates name their analyzers with variables such as `RUSI_CMD`, which hides a tool that a normal installation does not find. `ci/as_a_user.py` starts `chennai mcp` without them, as a coding agent does, on the samples of `bench/corpus` and one in Scala. It checks that the known weakness is reported, that the repaired copy is quiet, and that the question who makes the dangerous call names its file:

```bash
python3 ci/as_a_user.py tui/target/release/chennai --engine engine/target/universal/stage/bin/chennai-engine
```

CI does not run it, so run it before a release and after a change to how chennai finds or starts its tools. Add a sample when a user reports something that it did not see.

### Atom mode (JavaScript, Python, Java, Scala, PHP, Ruby, C/C++)

Two processes communicate over NDJSON on stdin/stdout.

The engine (`chennai-engine`) is a Scala 3 application built with the chen library. It reads atom files and runs queries against the atom file. It is distributed as a GraalVM native-image binary on supported platforms and as a JAR distribution elsewhere. The engine accepts NDJSON request lines on stdin and writes NDJSON response lines to stdout. Each request has an id, a command, and arguments. The engine opens an atom file on startup and keeps it in memory for the duration of the session.

A native image cannot run the Scala compiler, so the native engine carries its own jars. The first free-form REPL query, completion or data-flow expression unpacks them into the cache, starts them on a Java 23+ runtime it finds on the machine, and hands the open atom to that process, which answers every request from then on. Without a Java runtime those commands report what is missing and the rest of the engine keeps working.

The desktop interface (`chennai-gui`): the crate in `gui/` draws a window with [Rune](https://github.com/anomalyco/rune), pinned to one revision. It uses the library in `tui/` for everything else, so both interfaces start, analyze and decide in the same way. `chennai` itself does not depend on Rune.

The terminal interface (`chennai`) is a Rust application using ratatui and crossterm. It spawns the engine as a child process, opens the atom file, and presents the findings of its rules first, with a summary panel, a REPL panel for input, and an output panel for results. It finds the engine binary by itself: by default it looks for chennai-engine in the same directory, then checks the standard development build paths.

### Rust mode (rusi)

For Rust projects, chennai uses [rusi](https://github.com/AppThreat/rusi) (Rust Source Inspector) instead of the atom tool and the Scala engine. Rusi produces a structured JSON report containing declarations, imports, usages, security signals, call graph nodes and edges, data-flow slices, and cryptographic evidence. The TUI loads this report and provides a set of rusi-specific tools to the AI agent. No separate engine process is needed: the analysis data lives in memory within the TUI process.

The agent has access to seven rusi tools: `rusi_endpoints`, `rusi_summary`, `rusi_query`, `rusi_callgraph`, `rusi_flows`, `rusi_detail`, and `rusi_crypto`. These tools provide the same kind of structured analysis as the atom tools but are backed by the rusi report instead of a Code Property Graph. The system prompt is adapted to describe rusi's data model and instruct the agent to use rusi tools for analysis.

## Where state goes

`tui/src/shared/places.rs` decides where what chennai and its tools write for a project goes. Do not join `.chen` onto a project by hand: ask it for the reports, the triage file, the audit state or another folder, and add a helper there for a new kind of file, with its class in `session/layout.rs` so that `chennai session` knows it. A command that writes for a project calls `places::open` first. A program that is started through `Launch` is told where to put its temp files and caches. `ci/as_a_user.py --read-only` opens each sample from a copy that cannot be written and compares the findings.

## Design

### Code analysis, not chat

chennai was built on a simple conviction: an LLM that cannot run code analysis is guessing. Most AI coding tools wrap a chat window around a vector index. They retrieve documentation, sprinkle in a few file contents, and hope the model's training prior is good enough. That works for boilerplate generation but fails for anything that requires precise answers about a real codebase: reachability, data-flow paths, call graphs, dependency resolution.

chennai is the opposite: the model coordinates and does not answer on its own authority. The code analysis is done by real tools: the chen DSL for graph traversals, the rusi analysis engine for Rust codebases, the data-flow engine for taint paths, graph algorithms for structural analysis, and ripgrep for source search. The agent's job is to decide which tool to call and how to interpret the result, never to invent an answer from its training data.

### Tools are first-class, not afterthoughts

A typical AI coding tool has tools bolted on: "search the codebase," "read a file," maybe "run a test." The tool list is an implementation detail the user never sees.

In chennai, the tools are the interface. Every tool is a real analysis capability exposed directly in the TUI as well. Users can run `atom.method.name("auth").callee(using NoResolve).toJson` in the REPL (atom mode) or ask the agent to call `rusi_query` (Rust mode), see the exact same result the agent would get, and then ask the agent to explain it. The agent's tool calls are streamed to the transcript in real time, so users watch the agent think, pick tools, and interpret results. Nothing is hidden.

This design feeds both directions:

- User to Agent: You can explore manually, then ask the agent to go deeper. The console history section of the system prompt means the agent knows what queries you already ran and what they returned, so follow-up questions have real context.
- Agent to User: When the agent discovers something interesting, its tool results stay in the transcript. You can inspect the exact query that produced the finding.

### The DSL is the interface (atom mode)

The chen DSL is a user-facing query language designed for interactive exploration. The agent uses it via `atom_dsl_eval`, and you use it directly in the REPL with the same syntax, the same semantics, and the same results.

This symmetry means the agent does not have a "special" way of querying the atom that is hidden from you. Every query the agent runs is one you could have typed yourself. There is no black box between the agent's reasoning and the actual code analysis: the full traversal reference is available through `atom_traversal_docs`, and every tool result is visible.

### The report is the interface (Rust mode)

For Rust codebases, the rusi analysis report plays the same role as the Code Property Graph in atom mode. The agent queries the report using rusi-specific tools, and the results are structured evidence that can be inspected and cross-referenced with source code. The report contains declarations, imports, usages, security signals, call graph data, data-flow slices, and crypto evidence, all organized into queryable sections.

### Grounding rules and the trust boundary

The system prompt's grounding rules are not decorative: they are the contract that makes the tool-based architecture work:

1. Never invent call graphs, taints, or reachability. Every claim must trace to a tool result.
2. Prefer structured evidence over source text search. Traversals, report queries, and data-flow slices are structured evidence; text search is for cross-referencing.
3. If a tool returns nothing, state it plainly. The agent must not dress up a grep-based guess as a real finding.
4. Concrete file:line references for every finding. The user must be able to verify every claim.

These rules mean the agent operates within a strict trust boundary. It is authorized to analyze the user's own code. It does not need to be "harmless" or refuse to look at code. The tool results are the single source of truth, and the agent is explicitly directed to refuse to answer based on its training prior alone.

### Offline-first, agent-optional

The agent is a feature of chennai, not the product. Every analysis capability (queries, data-flows, algorithms, graph traversals) works offline with no API key, no network, and no LLM. In atom mode, the TUI is a fully functional static analysis environment by itself. For the other analyzers, the findings and the same views are built from their reports. The agent layer adds natural-language orchestration on top, but it is strictly additive.

This means you can:

- Explore code with the REPL during development (atom mode)
- Run rusi analysis on Rust codebases for structured insights
- Save queries as reproducible analysis steps
- Run the agent only when you need natural-language reasoning about what you found

The architecture ensures that the agent's value is proportional to the quality of the underlying analysis tools, not the size of the LLM's context window or training corpus.
