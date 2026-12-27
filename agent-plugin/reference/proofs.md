# Prove a finding by running it

The tools `prove_finding`, `prove_bypass` and `prove_access` are there only when the person started the server with `--allow-exploits`. They run a test that you write, in a container, against the project's own code. Record the finding with `report_finding` first and pass its id. Read [safety.md](safety.md) before.

- `prove_bypass` when a check stands on the path: a condition that rejects the value, a function that cleans or escapes it, a list of what is forbidden or allowed.
- `prove_access` when the weakness is what is missing: no owner, role or login check, or a rule of the program that can be broken (`logic`).
- `prove_finding` when nothing stands between the input and the sink.

The test runs in a container without a network. The project's source is at `/src` and cannot be written to. Your files are at `/repro`, which cannot be written to either. `/tmp` is small and writable; copy there what has to be built or changed. Nothing can be downloaded, so the test can only use what the image and the project already hold.

## prove_finding

For each run chennai chooses a new random marker and sets it in the environment variable `CHENNAI_MARKER`. The finding counts as reproduced only when the marker is printed by the claimed effect itself: put it inside the attack, so that it is printed only if the weakness works. For a command injection the injected command prints `$CHENNAI_MARKER`; for a path traversal the test places the marker in a file outside the allowed directory and reads it through the vulnerable code; for SQL injection the marker is in a row that the query should not return.

Do not print the marker from the test itself. The test must go through the project's own code at the sink. Chennai runs it a second time with the sink's file emptied, and a marker printed then means the test proves nothing.

Example, for `os.system("ping " + host)` with no check:

```json
{"finding_id": "F-1", "command": "sh t.sh", "files": [{"path": "t.sh", "content": "cd /src && python3 -B -c 'import app; app.ping(\"; echo $CHENNAI_MARKER\")'\n"}]}
```

## prove_bypass

The test reads the input from the file named in `CHENNAI_INPUT`, gives it to the project's own code, and arranges that the harmful effect prints `CHENNAI_MARKER`. It must not differ between runs in any other way. Catch the refusal of the check, and print `CHENNAI_DONE` as the last thing in every run: a plain input counts as stopped only when the test came to its end, and not when it broke off. `check` names the one check to take out: its lines, their code exactly as the file has it, and `without`, what stands there instead so that the program still runs and lets the value through unchanged. chennai runs the plain input with the check (no marker), the plain input without it (marker), the bypass input with it (marker), and the bypass input with the sink's file emptied (no marker). `reasons` says for each check on the path why the bypass input passes it. If the plain input gets through, the check does not stop it: choose the input it was written against. The plain input must also do its harm in the container once the check is gone, so aim it at a place that the test can write or read there.

Example, for `name = name.replace("../", "")` on line 12 before `open(os.path.join(BASE, name))`:

```json
{"finding_id": "F-1", "command": "python3 -B t.py",
 "files": [{"path": "t.py", "content": "import os, sys\nsys.path.insert(1, '/src')\nimport app\napp.BASE = '/tmp/files'\nos.makedirs(app.BASE, exist_ok=True)\nopen('/tmp/secret', 'w').write(os.environ['CHENNAI_MARKER'])\ntry:\n    print(app.read(open(os.environ['CHENNAI_INPUT']).read()))\nexcept OSError as e:\n    print('refused', e)\nprint(os.environ['CHENNAI_DONE'])\n"}],
 "check": {"file": "app.py", "line": 12, "code": "name = name.replace(\"../\", \"\")", "without": "    pass"},
 "plain": "../secret", "bypass": "....//secret",
 "reasons": [{"check": "replace of ../", "why_passed": "one pass leaves ../ behind"}]}
```

## prove_access

The test reads the case from `CHENNAI_CASE`, calls the project's own handler as that caller, and prints `CHENNAI_MARKER` only when the caller gets the protected thing: put the marker in the data that belongs to the rightful user. For `owner`, `role` and `anonymous` play `allowed` (the rightful user), `attack` (another user, a lower role, or nobody signed in) and, when a sibling route checks what this one does not, `reference` (the same attacker on that route, named in `reference`). For `logic` play `normal` (an honest use, which prints nothing) and `attack` (which prints the marker when the rule was broken). Print `CHENNAI_DONE` as the last thing in every case, also after a refusal: `reference` and `normal` count only when the test came to its end. Let them show something: `normal` is the honest use that works, and `reference` is the same request on a route that guards data of the same kind.

Calling a handler directly leaves out what the program runs before it. A middleware for a part of the path, such as `app.use("/basket", setUserId())`, may overwrite the very value that the attack changes. So find what stands before the route, with the access map or in the file that sets the routes, and run each access check on the request before the handler, in the order of the program. If one of them does not matter, name it in `left_out` with the reason: `[{"check": "isAuthorized", "why": "it asks only for a login, which the attacker has"}]`. When the analyzer knows the route, a call that leaves out a check without a reason is refused.

Example, for an invoice handler that does not compare the order's owner with the session:

```json
{"finding_id": "F-1", "command": "python3 -B t.py", "kind": "owner",
 "reference": {"file": "app.py", "line": 30},
 "files": [{"path": "t.py", "content": "import os, sys\nsys.path.insert(1, '/src')\nimport app\ncase = os.environ['CHENNAI_CASE']\nuser = 1 if case == 'allowed' else 2\nstore = app.memory_store(owner=1, note=os.environ['CHENNAI_MARKER'])\nhandler = app.order if case == 'reference' else app.invoice\nprint(handler(store, {'uid': user}, 1))\nprint(os.environ['CHENNAI_DONE'])\n"}]}
```

## Every test

If the project imports a package that the image does not have, write a small stand-in for it in `/repro` and put `/repro` first on the import path. A stand-in may supply the attacker's input, such as a request parameter or the reply of a remote service, but must not take the place of the sink or print the marker. For a TypeScript project start the test with `node --experimental-transform-types --import /repro/load-ts.mjs /repro/t.mjs`: chennai adds that loader, which runs the `.ts` files of `/src` without a build, so `await import("/src/routes/a.ts")` works. With it a file `/repro/stand-in/<package>.js` takes the place of a package everywhere, for example of a driver built for another system; chennai adds one for `sqlite3` when the project uses it, with the database in memory. Run the `.ts` file that the finding names, not a compiled copy of it. Call `process.chdir("/src")` first if the code reads files by relative paths. If the test fails for a reason unrelated to the claim, correct it and run it again. Stop when the marker has been printed by the effect, or when you are convinced that you cannot trigger it.

## What the answer means

The state "reproduced" says what the runs printed. Say in your report which input was used and what the test puts in place of the real surroundings. "Not reproduced" shows only that this test did not work, and "error" that it could not run.
