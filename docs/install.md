# Installing chennai

This page lists the ways to install chennai, what each analyzer needs, and what happens the first time chennai opens a project. The short version is `npm install -g @appthreat/chennai` followed by `chennai setup`.

## Requirements

- For atom-based analysis: an atom file (from atom 4.0.15 or later) to open. The atom file is a Code Property Graph produced by running atom against a codebase.
- For Rust and Go analysis: the `rusi` / `golem` binaries, which `chennai setup` installs with cdxgen. Override resolution with `RUSI_CMD` / `GOLEM_CMD`.
- For Kotlin analysis: the `kosi` binary from cdxgen-plugins-bin 4.6.0 or later, and a JDK, without which kosi cannot resolve the Java types. `KOSI_CMD` overrides resolution, and may also name `kosi-portable.jar`, which runs on the Java in `JAVA_HOME` or on `PATH`.
- For .NET analysis: the `dosai` binary (use the full release). Override with `DOSAI_CMD`. The data-flow report is the primary source; the optional methods report is best-effort and will be skipped if dosai cannot load a project's assemblies.
- For binary / APK / IPA analysis: `blint` on PATH (`uv tool install blint` or `pip install blint[extended]`). The `extended` extra adds the disassembler (its wheels carry LLVM), and full APK depth needs the Android SDK. Override with `BLINT_CMD`.
- Java 23 or newer if running the engine via the JAR fallback distribution (atom mode only). The native engine needs one too for free-form REPL queries, completions and data-flow expressions; everything else runs without Java.
- At least 4GB of available memory for the TUI and engine together. Larger codebases may need more. The non-atom backends (rusi, golem, kosi, dosai, blint) do not require the Scala engine.

## Homebrew (macOS arm64, Linux amd64 and arm64)

```
brew tap appthreat/tap
brew trust --tap appthreat/tap   # only needed if HOMEBREW_REQUIRE_TAP_TRUST is set
brew install chennai
```

## npm (all platforms)

```
npm install -g @appthreat/chennai
```

## Direct download (any platform)

Download the archive for your platform from the [releases page](https://github.com/AppThreat/chennai/releases), extract it, and add the `chennai` and `chennai-engine` binaries to your PATH:

```bash
# Example for macOS arm64
curl -sL https://github.com/AppThreat/chennai/releases/latest/download/chennai-darwin-arm64.tar.gz | tar xz
sudo chmod +x chennai chennai-engine
sudo cp chennai chennai-engine /usr/local/bin/
```

After installation the `chennai` command is available globally.

```
chennai [path-to-project-or-atom-file] [options]
```

The path is optional; when omitted, chennai analyses the current working directory (resolved to an absolute path).

The [desktop interface](desktop.md) is a separate download. For macOS on Apple silicon it can be a disk image with
`chennai.app`, which holds `chennai` and `chennai-engine` too: see
[installation of the desktop interface](desktop.md#macos-on-apple-silicon-the-disk-image).

## Analyzers for Go, Rust, Kotlin, .NET and binaries

The container image has these analyzers, and `chennai setup` installs all but `blint`: npm brings `rusi`, `golem`, `kosi` and `dosai` as plugins of cdxgen, where chennai finds them. Without npm, or for `blint`, use the script [`scripts/setup.sh`](../scripts/setup.sh) of this repository. It detects your OS/arch, downloads `rusi`, `golem` and `kosi` (from cdxgen-plugins-bin) and `dosai` (full build), and installs `blint` via uv/pip:

```bash
# Installs into $HOME/.local/bin (or /usr/local/bin with --system)
bash scripts/setup.sh

# Skip blint, or force re-download:
bash scripts/setup.sh --no-blint
bash scripts/setup.sh --force
```

Because the binaries land on `PATH`, chennai resolves them automatically (the `RUSI_CMD` / `GOLEM_CMD` / `KOSI_CMD` / `DOSAI_CMD` / `BLINT_CMD` env vars override the lookup). `blint` disassembly comes with its `extended` extra and APK/IPA depth needs the Android SDK. The container image bundles both.

## `chennai setup`

Install or update the required analysis tools (cdxgen, atom, atom-parsetools) and the engine of the
[sandbox](sandbox.md) via npm:

```
chennai setup
```

This runs `npm install -g --ignore-scripts @cdxgen/cdxgen @appthreat/atom@^4.0.15 @appthreat/atom-parsetools@^2.0.12`.
On macOS, Linux and Windows for x64 and arm64 it then installs the package of the sandbox engine for that machine,
such as `@cdxgen/safer-exec-linux-arm64@^2`. When only that fails, everything but `--sandbox` works.

In a terminal it then asks whether to connect the coding agents that it finds, such as Claude Code, Kiro or OpenCode.
`chennai setup agents` does only that part. [Use chennai from your coding agent](agents.md) describes it.

When it finds Ghostty or Rex, or runs inside tmux, and `terminal` is not set yet, `chennai setup` also asks once which terminal to use.
`chennai setup terminal` does only that part. [Ghostty, Rex and tmux](terminals.md) describes it.

## Shell completions and manual pages

`chennai completions SHELL` prints the completions for bash, zsh, fish, PowerShell or elvish. Run
the line of your shell once, and again after an update of chennai:

```sh
# bash, with the bash-completion package
mkdir -p ~/.local/share/bash-completion/completions && chennai completions bash > ~/.local/share/bash-completion/completions/chennai
# zsh: the folder has to be in fpath before compinit, so put `fpath=(~/.zfunc $fpath)` there in ~/.zshrc
mkdir -p ~/.zfunc && chennai completions zsh > ~/.zfunc/_chennai
# fish
mkdir -p ~/.config/fish/completions && chennai completions fish > ~/.config/fish/completions/chennai.fish
# elvish
chennai completions elvish >> ~/.config/elvish/rc.elv
```

In PowerShell, add `chennai completions powershell | Out-String | Invoke-Expression` to the file that
`$PROFILE` names.

`chennai man` prints the main manual page, and `chennai man FOLDER` writes `chennai.1` and a page for
each command into a folder:

```sh
chennai man ~/.local/share/man/man1
man chennai-scan
```

A package such as the Homebrew formula could install both from the program that it installs: the
completions of bash, zsh and fish, and the pages of `chennai man`.

## Tool discovery

chennai looks for each tool in this order:

| Tool   | Env var      | Search path                                       |
| ------ | ------------ | ------------------------------------------------- |
| cdxgen | `CDXGEN_CMD` | PATH, node_modules/.bin/cdxgen, npm global        |
| atom   | `ATOM_CMD`   | ATOM_CMD, PATH                                    |
| rusi   | `RUSI_CMD`   | RUSI_CMD, PATH, the plugins of cdxgen             |
| golem  | `GOLEM_CMD`  | GOLEM_CMD, PATH, the plugins of cdxgen            |
| kosi   | `KOSI_CMD`   | KOSI_CMD, PATH, the plugins of cdxgen             |
| dosai  | `DOSAI_CMD`  | DOSAI_CMD, PATH, the plugins of cdxgen            |
| blint  | `BLINT_CMD`  | BLINT_CMD, PATH (uv venv path is preferred)       |
| dep-scan | `DEPSCAN_CMD` | DEPSCAN_CMD, PATH (`depscan`, then `dep-scan`)   |
| npm    |              | PATH                                              |
| safer-exec-rt | `SAFER_EXEC_RT_CMD` | SAFER_EXEC_RT_CMD, what `chennai setup` installed, PATH, a global `@cdxgen/safer-exec` |

[`chennai doctor`](scan.md#chennai-doctor) says which of these a project needs and what is missing.

## Making the analysis

When you point chennai at a project directory that has no pre-existing analysis, it detects the language and offers to generate the appropriate analysis:

Atom-based languages (JavaScript, Python, Java, Scala, PHP, Ruby, C/C++). atom reads Scala from its compiled classes, so build a Scala project first, for example with `sbt compile`:

```
$ chennai /path/to/project
/path/to/project is not analyzed yet.

An atom is a file with a map of the code: its functions, their calls and the ways that values take through them. chennai looks for findings in it. Two programs on this computer make it:
1. cdxgen lists the packages that the project uses.
2. atom reads the source code.

How long that takes depends on the size of the code. The atom is kept as /path/to/project/.chen/chennai-reports/app.atom.

Make the atom now? [Y/n]
```

A project whose atom was declined or could not be made shows no findings and no count of them, because nothing is known about them. Open it again, or type `:analyze` in the session, to make the atom.

If the tools are not installed but `npm` is available, chennai offers to install them automatically before proceeding.

For Rust, Go, Kotlin and .NET projects chennai runs `rusi`, `golem`, `kosi` or `dosai` without asking, in the background when the interface is open and before the first question with `--ask` and `chennai audit`. It writes the report, such as `rusi-report.json`, into the reports directory and loads it from there, or from the project directory, the next time.

## Container image

A multi-arch (amd64/arm64) image is published to GitHub Container Registry. It bundles everything chennai needs in every mode: the atom toolchains (Java, Scala, Node, PHP, Ruby), the Android SDK, the chennai engine and TUI, the standalone non-atom backends (`rusi`, `golem`, `kosi`, `dosai`), and `blint` (with LLVM) for binary / APK / IPA analysis. It gives every language and binary backend without installing toolchains on the machine.

```bash
docker pull ghcr.io/appthreat/chennai:latest

# Analyse the current directory (atom, Rust, Go, Kotlin, .NET, or a binary/APK/IPA).
docker run --rm -it \
  -e ANTHROPIC_API_KEY \
  -v "$(pwd)":/app:rw -w /app \
  ghcr.io/appthreat/chennai:latest /app
```

Notes:

- Pass your LLM credentials through with `-e ANTHROPIC_API_KEY` (or `-e OPENAI_API_KEY` / `-e OPENAI_BASE_URL` for OpenAI-compatible providers).
- Mount the project read-write (`-v "$(pwd)":/app:rw`) so generated reports (`rusi-report.json`, `golem-report.json`, `kosi-report.json`, dosai/blint outputs, the SBOM) are written back to the host.
- For Android APK / iOS IPA analysis, mount the artifact and point chennai at the file: `-v "$(pwd)/app.apk":/app/app.apk ... /app/app.apk`.
- The image tags follow the convention `:latest`, `:vX.Y.Z` (release tags), and per-arch `:<tag>-amd64` / `:<tag>-arm64` variants.

## Platform support

| Platform | Architecture      | Engine        | TUI           |
| -------- | ----------------- | ------------- | ------------- |
| Linux    | x64 (glibc)       | native        | native        |
| Linux    | arm64 (glibc)     | native        | native        |
| Linux    | x64 (musl/Alpine) | native (musl) | native (musl) |
| macOS    | Apple Silicon     | native        | native        |
| Windows  | x64               | native        | native        |

The [desktop interface](desktop.md) is a program of its own for Linux with glibc 2.35 or newer, macOS and Windows.

Other platforms fall back to the JAR distribution for the engine while the TUI runs natively where available. Rusi-based Rust analysis does not require the Scala engine.
