# The engine contract, version 2

This folder is the contract between the engine (`safer-exec-rt`) and a program that runs it. The npm package is one such program. A client that follows this contract does not have to know how the engine applies a sandbox on each platform, and can rely on the engine to refuse what it does not understand.

`config.schema.json` is the schema of the config. `cases/` holds configs with what the engine has to make of them, and `reports/` holds reports with how a client has to read them. The tests of the engine and of the npm package run both.

Contract 1 is the config and report of safer-exec 1.4.5 and earlier. An engine still accepts it: a config without a `contract` field, or with `"contract": 1`, is treated as before, unknown fields included.

## Finding out what an engine can do

`safer-exec-rt --describe` prints one JSON object and does nothing else:

```json
{"version":"1.4.5","contracts":[1,2],"platform":"darwin","arch":"arm64","features":["config-file","config-fd","report-file","check-config","stdin","accept-reduced","hidden-read-paths"]}
```

A client checks that `contracts` holds 2 before it sends a config of contract 2. An older engine does not know `--describe`: it ends with an error, or with output that is not this object, and ignores the `contract` field, so a client must not send it such a config.

## Passing the config

`--config-file=<absolute path>` reads the config from a file, which must be a regular file of the engine's user, with one name, and no link. The engine reads and closes it before it starts anything. Such a config has to be of contract 2.

A config of contract 2 can also come over stdin, or with `--config-fd=<n>`. Over stdin it cannot ask for `"stdin": "inherit"`.

`"stdin"` says what the command reads: `"null"` (the default) for end of file, `"inherit"` for the engine's stdin.

`--check-config --config-file=<path>` validates the config and prints it with everything that the engine does to it applied, as a config of contract 2. It starts nothing and writes no report. Grants that would be left out are listed on stderr. It exits 0, or 125 when the config is refused.

## What the engine refuses

Contract 2 fails closed. A config is refused, and nothing is started, when it has any of the following. The error names the field.

* a field that the contract does not have, at any depth, including a name written in another case
* a field, or a variable of `env`, given twice
* a value of the wrong type, a fraction or a negative number where a whole number belongs, or `null`
* anything after the object, a string that is not valid UTF-8, or a NUL
* a relative path where a path is expected; `cmd` is a name or an absolute path
* a mode outside its set (`stdin`, `protectSystem`, `protectHome`, `cryptoProbeMode`, `acceptReduced`)
* both `reportFile` and `reportFd`
* `inheritStdin` or `configFilePath`, which belong to the engine
* a number in `contract` other than 1 or 2

## What the engine adds

A client gives the grants that its command needs, and the engine adds what every client would have to add:

* The working directory of the config, or of the engine when the config names none, is readable. `/` is not granted.
* On Linux, the paths that a program needs to start are readable: `/bin`, `/sbin`, `/usr`, `/lib`, `/lib64`, the dynamic linker's configuration, the public certificates, the system's cryptographic policy, a few files of `/etc` and the standard devices. `/etc/resolv.conf` and `/etc/hosts` are added when the network is not disabled. OpenBSD has its own list.
* Grants of paths that do not exist are left out. Hidden paths (with a component that starts with a dot) are left out unless `allowHidden` is set, the path is listed in `hiddenReadPaths`, or it is one of the `settingsPaths`.
* The command cannot start `safer-exec`, `safer-exec-rt` or the engine itself, by name or by path. Windows has no such rule, because a container cannot make another one.
* Variables that control the dynamic loader or an interpreter, and variables that look like credentials, are removed from `env` unless `allowEnvs` or `settingsEnvs` names them.
* `RUNNING_IN_SAFER_EXEC_SANDBOX=true` is set.

The folders of a Node.js installation or of another runtime are not added. A client that needs them grants them.

On Linux in full isolation the command is the first process of its PID namespace, and the kernel ignores the default action of a signal that such a process sends to itself. A program that aborts can then run on forever, as those of .NET do. `useReaper` keeps a process of the engine as the first one, so that the command ends as it does elsewhere. It cannot be combined with `blockFork`.

## The report

A client asks for a report with `"reportFile": "<absolute path>"`: an existing, empty regular file that it made, with one name, which belongs to the engine's user and is no link. The engine refuses the run when the report file or the config file lies below a path that the command can write. Besides the write grants of the config, that covers the temporary directories that a run can write (`/tmp`, and `$TMPDIR` on macOS) unless `noDefaultTmp` is set, and on Linux the working directory and `tmpOverlayPaths`. A learning run, which restricts nothing, takes no report file. `reportFd` names a descriptor instead, as in contract 1.

The report has one JSON object per line. A line without its newline was not written to its end.

| Record | Meaning |
| --- | --- |
| `{"report":2,"engine":"1.4.5"}` | The first record. |
| `{"dropped":[{"path":"/x","reason":"missing"}]}` | Grants of the config that were left out. `reason` is `missing` or `hidden`. |
| `{"isolation":{"level":"full","missing":[],"notes":[]}}` | What the command runs with. Written once, before the command starts. |
| `{"message":{"level":"warning","text":"..."}}` | A diagnostic of the engine: `error`, `warning` or `info`. |
| `{"audit":{...}}`, `{"result":{...}}` | As in contract 1. |
| `{"exit":{"by":"command","code":0,"signal":null,"timedOut":false}}` | The last record. |

A client skips records that it does not know, and ignores everything after the exit record.

### Isolation

`level` is `full` when `missing` is empty and `reduced` otherwise. The record describes what was applied on this machine, not what the config asked for. `notes` is text for people. A strict run is refused when `missing` holds anything that `acceptReduced` does not name.

`acceptReduced` can name `host-filtering`, `listen-address` and `url-rules`, limits of a platform that a caller can decide to accept. The names in `missing` are `user-namespaces`, `mount-namespace`, `pid-namespace`, `ipc-namespace`, `pivot-root`, `landlock-filesystem`, `landlock-scope`, `network-rules`, `listen-rules`, `listen-address`, `host-filtering`, `url-rules`, `egress-proxy`, `seccomp`, `seccomp-filters`, `allow-exec`, `block-exec`, `block-fork`, `resource-limits`, `lock-files`, `block-jit`, `block-crypto`, `block-tpm`, `strict-fips`, `protect-system`, `protect-home`, `private-tmp`, `proc-hardening`, `dev`, `read-only-mounts`, `submount-readonly`, `tmp-overlay`, `bind-fds`, `persistence-writes`, `filesystem-grants`, `process-tree`, `sandbox` (a learning run) and `other`. A client treats a name that it does not know like any other missing protection.

### Exit

`by` is `command` when the command was started and its result is known. `code` is then the command's exit code, 128 plus the signal when a signal ended it, or 124 when the engine stopped it at `timeoutMs` (`signal` 9, `timedOut` true). A signal that the command handles and turns into an exit code is not reported as a signal. With `useReaper` on Linux, the reaper holds no report channel, so a signal can show only in `code`.

`by` is `engine` when the command was not started (a refused config, a strict refusal, a command that does not exist or cannot be executed, a failure of the sandbox: `code` 125), when the engine was told to end and stopped the command or left it running (`code` 128 plus the signal that the engine received), and for runs that start no command, such as `dumpProfile` and `validateProfile` (`code` 0).

The engine's own exit code is `code`. A command can itself exit with 124 or 125, so a client reads `by`, not the number. A report without an exit record means that the engine was killed, and nothing is known about the command.

A config that is refused is reported in the report when the file or descriptor that it names can be used, and on stderr otherwise.

## Changes to this contract

A change that keeps the number 2 adds something that a client asks for with a new field, which an older engine refuses. New names in `features` and in `missing`, new record types and new members of existing records are allowed, and a client skips what it does not know. Anything else, such as another meaning of a field, another default or a new rule about what the engine adds, needs a new number.
