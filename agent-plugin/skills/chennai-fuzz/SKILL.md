---
name: chennai-fuzz
description: "Fuzzes the code of a project that reads files, packets or other input: finds the functions worth it, writes a harness with a generator of valid files and one file for each suspected defect, runs it in a container without a network, and judges what fails. Use when the user asks to fuzz something, to test a parser or decoder with damaged input, or to find crashes, hangs, memory blow-ups and lost records by running code. Runs project code, so only when the person allowed it."
---

# Fuzz a reader of input

Read [../../reference/safety.md](../../reference/safety.md) first and follow its rules. [../../reference/fuzzing.md](../../reference/fuzzing.md) says how a good target is written and what a result means.

1. **Choose.** Call `open_project`, then `fuzz_targets`. Prefer code that untrusted input reaches: ask `flows` and `callgraph` who calls the function and with what. Name the two or three best with the reason, and let the person choose when it is not clear. Only code of this computer can be a target, never an address, a service or another machine.
2. **Check the leave.** `fuzz_prepare` and `fuzz_run` are offered only when the person started the server with `--allow-fuzz`. Without them, write the command for the person to run, and stop there. Never add the option to a configuration yourself, and never run the harness in another way.
3. **Use what is there.** A target that is ready, such as a fuzz test of the project, can run as it is.
4. **Write the target.** [../../reference/fuzzing.md](../../reference/fuzzing.md) says what belongs to one. Read the reader first and write down the layout of its format. Then call `fuzz_prepare` with the harness, the generator and the cases. Most defects are found by the valid files of every variant and by one file for each suspected defect, and not by time. Tell the person which files you wrote, and that they can read and change them.
5. **Run.** Call `fuzz_run`, for 60 seconds at first. Follow it with `fuzz_results` and `wait`. When the build fails, correct the files and write them again. When a valid file is not read, the harness or the generator is wrong, or the reader is: find out which, because such a run covers nothing.
6. **Judge.** Read each confirmed result with `fuzz_results` and the code at its stack. Say who controls that input and what the effect is. A crash is not by itself a vulnerability: a command line tool that stops on a file of its own user is a defect, and a service that one request ends is a weakness. Never claim that code can be executed because memory was written out of bounds: say what was shown.
7. **Report.** Give for each result the small input, the command that repeats it, the place and the effect, and for the run how much was tried and which targets were not. "Nothing was found in 120,000 inputs" is a result, and "the parser is safe" is not.

A defect in a package is for its maintainers. Say which version it is, and how they take private reports, such as `SECURITY.md` or a private report on the page of the repository. Leave sending it to the person.

When the person wants a write-up, read the failing code, its callers and its entry first, and call `fuzz_advisory` with the cause, who can send the input, and a repair. chennai adds the input, the harness, the numbers, a CVSS 4.0 score and the credit. Say `network` only for code that takes this very input from the network, and name that place. Without the tool, give the command `chennai fuzz advisory ID`.

Never add the inputs, the corpus or the target to the history of the project without asking. For a fix, hand over to chennai-patch: the small input becomes a test.
