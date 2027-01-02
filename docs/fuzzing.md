# Fuzzing

`chennai fuzz` runs code of a project on many damaged inputs and reports what fails: crashes, panics, memory errors, endless loops, memory out of proportion and records that get lost. It is meant for code that reads files, packets or other input from outside. [Lesson 9](lessons/fuzz-a-reader.md) does it once on a small sample.

A scan reads code. Fuzzing executes it, so it is off until you allow it with `--allow-fuzz`, each time. No file of the project, setting, environment variable or agent can allow it for you.

## What you need

- docker or podman on Linux or macOS. Without one of them nothing runs, and chennai never runs the code outside of a container instead.
- an image with the compiler or interpreter: `golang`, `rust`, `gcc`, `node`, `python`, `php`, `ruby`, `eclipse-temurin` (Java and Scala), `gradle` (Kotlin) or `mcr.microsoft.com/dotnet/sdk`, the official ones. An image that is already there is used. `--image golang:1.27` names one, and pulls it when it is missing.
- the packages that the project needs, on your machine, because the container has no network. chennai copies them from the caches of Go, Cargo, Maven, Gradle, Coursier, Ivy, NuGet and RubyGems, from a `vendor` or `node_modules` folder, or from the virtual environment `.venv` of a Python project. A usual build or install of the project puts them there, and chennai names what is missing. Packages of Python with compiled parts for macOS or Windows do not load in the container. Put those for Linux into `.venv-linux`, which chennai takes first, with the processor and the Python version of the image:

  ```bash
  uv venv .venv-linux --python 3.14
  uv pip install --python .venv-linux --python-platform aarch64-manylinux_2_28 -r pyproject.toml
  ```


The container image of chennai has no docker in it, so fuzzing does not work from there.

## The commands

```bash
chennai fuzz targets                          # what is worth fuzzing, and why
chennai fuzz prepare parse-header             # write a harness, valid files and cases
chennai fuzz run parse-header --allow-fuzz    # fuzz for 5 minutes
chennai fuzz show                             # the latest run, or a run or result by its name
chennai fuzz repeat fuzz-1a2b3c4d --allow-fuzz
chennai fuzz advisory fuzz-1a2b3c4d           # write it up for the maintainers
```

| Command | What it does | Runs code of the project |
| --- | --- | --- |
| `targets [PATH]` | Lists functions that read input, the best first, each with the reason and whether untrusted input reaches it. `--since REV` looks only at changed files, `--no-analysis` leaves out where input comes from, and `--all` shows the long list | no |
| `prepare TARGET` | Writes the target, described below. With `--allow-fuzz` it is also built and tried, and the model corrects what does not work, up to three times | with `--allow-fuzz` |
| `run [TARGET]` | Fuzzes it | with `--allow-fuzz` |
| `resume [RUN]` | Goes on with a run that was paused or broken off. `--more-time SECONDS` adds time | with `--allow-fuzz` |
| `repeat RESULT` or a file | Tries one input again in new processes. The status is 1 while it fails | with `--allow-fuzz` |
| `minimize RESULT` | Looks for a smaller input that fails in the same way | with `--allow-fuzz` |
| `advisory [RESULT]...` | [Writes up](#telling-the-maintainers) confirmed results, or all of the latest runs when none is named | no |
| `list`, `show [NAME]` | Show runs and results | no |
| `pause`, `stop` | End a run that goes on elsewhere: `pause` saves it for `resume`, `stop` judges what it has | no |

All of them take `--path` or the project folder, and `--json`. The exit status is 0 when the run completed, 1 when `--fail-on SEVERITY` applies, 2 when it was not allowed, could not be isolated or had nothing that could be tested, and 130 when it was interrupted.

## What can be fuzzed

| Language | What runs |
| --- | --- |
| Go | Functions, `go test -fuzz` tests of the project |
| Rust | Functions, `cargo fuzz` targets of the project |
| C and C++ | Functions, `LLVMFuzzerTestOneInput` of the project, with the address and undefined behaviour sanitizers |
| JavaScript | Exported functions, also of TypeScript that Node runs as it is, with the code coverage of Node |
| Python | Functions and methods, and Atheris tests of the project |
| PHP | Functions and methods, with the classes of Composer |
| Ruby | Methods, with the gems of `Gemfile.lock` |
| Java, Kotlin, Scala | Methods and functions, and Jazzer tests of the project that take a byte array. The image needs a JDK of version 24 or later |
| C#, F#, Visual Basic | Methods and functions, also internal ones, built for the .NET version of the image |
| any other | A program that reads a file: `prepare NAME --program "build/tool --check {file}"`, with `--build` for the commands that make it |

Jazzer tests and Jazzer.js tests that take their input through a `FuzzedDataProvider` are listed and not run. Programs without their source, network protocols, Windows containers and Cargo dependencies from Git are not supported.

Only code on your machine can be a target, never an address or a running service.

In languages with exceptions, an error that no one means counts as a defect, unless the code raises it itself to refuse an input: a `TypeError` or `RangeError` in JavaScript, an `IndexError` or `AttributeError` in Python, a `NullPointerException` or `ArrayIndexOutOfBoundsException` in Java, a `NullReferenceException` in .NET, and a failed assertion. Every other error is the answer of a reader to a damaged file.

Inputs that run a command or write a file are looked for too. The container has a program named `chennai-mark`, and changed inputs hold that name in the forms in which a shell, a template or an unsafe loader would start it. When it runs, or when a file of that name appears in `/tmp`, the input has done it. In most languages chennai also sees an option of a command, a file outside of the project or a host that the input names.

Kotlin code is compiled with the compiler in the image `gradle`, or with one that Gradle left on your machine, and Scala code with one from sbt. Where the sources do not compile in the container, chennai uses the classes that the last build of the project made, so build it first.

## How targets are chosen

chennai makes an SBOM with cdxgen and runs `atom reachables` with it, or golem or rusi for Go and Rust. Functions that untrusted input is known to reach come first, and the reasons name what the input gets to, such as a file or a command. The model that writes a harness is told the same facts, so that it does not have to guess them from the text. When something is missing, chennai says what.

A function also moves up when its work can multiply with each layer of the input: it looks up what a name refers to, calls itself for each thing that it finds, and does not remember what it has seen. Such a function is often private, so chennai names it in the reason and lists the functions that call it. This goes by the text of the code, and the run has to show whether an input really takes too long.

The SBOM and the atom are kept and used again until the code changes. For a large project they take minutes and much memory. If you have slices already, give them:

```bash
atom reachables -l js --bom-file bom.json -o app.atom -s slices.json .
chennai fuzz targets --slices slices.json
```

Before a model is asked, `prepare` prints what it starts from: where input enters, which calls it reaches, and the packages of the SBOM that the file uses. The model can ask for more while it works: `code_facts` answers for any function or file, also when you gave only slices, and `analysis_help` explains what the analysis means and what to try at each kind of dangerous call. golem and rusi read the dependencies from this machine only. When one is missing, chennai says so and names the command that gets it, such as `cargo fetch`, and the model then has only the text of the project.

`prepare` takes `--slices` too. `--no-analysis` skips all of this, and the model then has only the text of the project.

## Preparing a target

`prepare` uses a fuzz test of the project when there is one. Otherwise, with the key of a model, the model reads the code and writes the target. Without a key, or with `--template`, chennai fills in a template, which fits functions that take bytes, text, a stream or a path. Your coding agent can write one with [its own model](#from-your-coding-agent). The fuzzing itself never calls a model.

The effort `medium` is enough for most targets. From `--effort high` on, a model can think for many minutes about one reply, and chennai says every half minute that it is still at work. `--token-budget` limits what one `prepare` may use: 400,000 weighted tokens by default, and 1,000,000 from the effort `high` on.

A target is a folder in `.chen/fuzz`. Read it, and change it where you know better:

| File | What it is |
| --- | --- |
| `target.toml` | What is tested, how it is built and run, limits, and the list of cases |
| `harness/` | The program that gives an input to your code |
| `seeds/` | Valid files to start from, with the files that tests of the project give to the same function. `seed_directory` in `target.toml` names a folder of the project instead |
| `cases/` | One file for each suspected defect, and valid ones to compare with |

A file keeps its name for the reader, because many readers go by it. What stands before a `~` only tells files apart: `crlf~package.json` and `deep~package.json` are both `package.json` to the reader.

A file `x.records` beside `x` lists the records that a reader has to report, one in a line. When the reader says that it succeeded and one is missing, that is a failure too. `accepted = true` in the list of cases says that the tool that owns the format accepts the file. Losses from such files come first, and those from files with `accepted = false` are kept as information. chennai takes this from whoever wrote the case and does not check it.

Good valid files matter more than time: give one for each version and variant of the format. A target can also have a generator that makes them.

Before chennai runs a harness that a model wrote, or that changed since you last agreed, it lists the files and asks. `--accept-harness` answers yes for a run without a terminal, so read them first. To share a target with others, move its folder to `.chennai/fuzz/` and commit it. chennai never adds anything to your repository itself.

## What a run does

1. It copies the source and builds the harness in the container.
2. It reads the valid files. When one of them is not read, the target counts as not covered, because such a run says nothing.
3. It tries the cases and the inputs that failed in earlier runs.
4. It changes inputs until the time is up, first with chennai's own changes, and then with the fuzzer of Go, with libFuzzer, or for a language with a driver of chennai with a search that goes on from inputs which reach new code or take long. `--seed N` repeats chennai's own changes exactly, and `--no-native` leaves the other fuzzer out.
5. It tries each failure three times in new processes, puts those at the same place together and makes the input smaller.

A failure is `confirmed` when all three processes failed in the same way, `flaky` when some did and `not repeated` when none did. Only a confirmed one becomes a finding.

Ctrl-C, `pause` and a crash of the machine leave a run that `resume` continues.

## Limits

| What | Default | Option |
| --- | --- | --- |
| Time for inputs | 300 seconds | `--time` |
| Time for one input | 2 seconds, and a hang is confirmed with 10 | `--input-timeout` |
| Memory of the container | 2048 MB | `--memory` |
| Copy of the source and build | 1024 MB | `--disk` |
| Inputs that are kept | 256 MB for a target | |
| Builds that are kept | 3 GB for a project | |

The container has 2 processors and 256 processes. A build may use 6144 MB of memory. Builds are in the cache folder and not in the project, where a scan would read them as more code. A run does not start, or ends, when less than 5 GB of disk is free. Building and judging come on top of `--time`.

Memory is reported when one input takes more than 256 MB and more than a thousand times its own size.

## The container

The code runs without a network, without your environment variables and credentials, without Linux capabilities, as your user and not as root, on a read-only file system. It sees a copy of the source and a work folder, which is all it can write. chennai reads the files that it writes without following links and with a size limit. What the program prints is treated as data, on the screen and in prompts. [The sandbox](sandbox.md#what-is-never-wrapped) says more.

A container shares the kernel of the machine, or of the virtual machine of docker on macOS. Use a separate machine for code that you believe to be hostile.

## Reading a result

```
fuzz-821821a9  Panic in labels.Parse on a damaged input (confirmed)
  panic: runtime error: index out of range [17] with length 17
  at labels.go:29
  CWE-129 The program ends, or the thread that reads the input does.
  3 of 3 new processes failed in this way, after 2 ms with 2 MB.
```

`proven` on such a finding means that the program fails on this input. It does not say who can send the input, which you have to judge: a command line tool that stops on a file of its own user has a defect, and a service that one upload ends has a weakness. The severity is medium unless memory was corrupted by input that is known to be untrusted, which is high. chennai does not claim that code can be executed.

Fuzzing is a flow of its own, apart from the [audit](audit.md) with its hunters and refuter. What confirms a result is that the input fails again in new processes, and no model takes part in that decision. No refuter asks whether others can send the input, or whether the harness uses the function as the project does, so check both before you report a result.

**A run that finds nothing does not show that the code is safe.** It says how many inputs were tried in what time, and which targets were not reached. Look at those numbers before you rely on it.

Results are findings like all others. `chennai triage` decides about them, a baseline leaves them out, and `--reports-dir DIR --export sarif,html,vdr` writes them to files with the input and the command to repeat it.

## Telling the maintainers

```bash
chennai fuzz advisory fuzz-821821a9 --exposure network --credit "Your name"
```

This writes a folder for each result below `.chen/fuzz/advisories`, or below the folder of `--to`. The ones that are critical or high are in `critical-high`, the others in `medium-low`, and `CRITICAL-HIGH.md` and `MEDIUM-LOW.md` list them. In the folder are:

- `advisory.md`, with the product and its version, a summary, who can send the input, the score and why, the cause with the code and the stack, how to reproduce it, a repair, what was not shown, and the credit to chennai with its version and to you with `--credit`
- the input, and the target with its harness, so that someone else can run it with or without chennai
- `advisory.json`, with the main facts for a program

The score is CVSS 4.0, and chennai works it out from what the run showed: a hang counts as a loss of availability, and only an input that ran a program in the container counts as running commands. Who can send the input decides the rest, which a run cannot know. Say `--exposure network` for a service that takes such input from anyone, or `local` for a program that is given a file. Without it the lower score is used, and the text gives both.

With a key for a model, the model reads the code and adds the cause, the way of the input, a repair as a change, and a regression test. Those parts say that a model wrote them, and nobody ran them. A model can say `network` only when it names the line where the input comes from there, and it cannot change what the run showed. `--template` leaves the model out. When `chennai patch` has written a patch that was not rejected, the text has that too.

Read a draft before anyone gets it. chennai sends nothing. A defect in a package is for the maintainers of that package: look for `SECURITY.md` or the private report form of its repository.

## Fixing

```bash
chennai patch fuzz-821821a9 . --allow-fuzz
```

Each patch is tried in the container with the small input, with all earlier inputs and in a new run of a minute. It brings a small regression test in the style of the project, which has to fail without the patch and pass with it. The patch is [written to a file](audit.md#patches) and nothing in the project changes.

## In the interfaces

`:fuzz` or Ctrl+T `f` opens the page in [the terminal](terminal.md#fuzzing), and "Fuzz" on the workflows page in [the desktop interface](desktop.md#fuzzing). Both show the same targets, runs and results as the command line, and ask before code runs.

## From your coding agent

```bash
chennai setup agents --allow-analysis --allow-fuzz
```

The agent can then write targets with its own model, run them in the same container, and write up what fails. `--allow-fuzz` here is your consent for the harnesses that it writes, because there is no one to ask. Without the option it can only list targets and read results. Then ask, for example: "Fuzz the code that reads uploaded files."

## In CI

The [GitHub Action](lessons/review-a-change.md#in-a-pull-request) has the input `fuzz`. It runs the targets that are in the repository, either fuzz tests or folders in `.chennai/fuzz`, for two minutes together, and in a pull request only those whose code changed.

## Cleaning up

`chennai session clear` removes builds and kept inputs, and `archive` and `delete` also results. A harness that you changed stays. [Project files](project-files.md#cleaning-up-chennai-session) has the whole table. Images are yours: `docker image ls` shows them.
