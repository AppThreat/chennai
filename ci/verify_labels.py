#!/usr/bin/env python3
"""Show that every [[weak_check]] label of the benchmark corpus is true, by running the code of the case.

    python3 -I ci/verify_labels.py [--case NAME ...]

For each labelled case and its repaired copy, a container loads the source file of the case, puts
stand-ins for its packages beside it and calls the function of the route. It has to hold that:

- an ordinary input works, so that the other results mean something;
- the check stops the plain input of the label;
- the other input of the label gets through;
- the repaired copy answers neither, nor any of the further inputs listed here.

The containers have no network, a read-only file system and no capabilities. The images have to be
there already, because nothing is pulled. This is for development and does not run in CI.
"""

import argparse
import base64
import json
import subprocess
import sys
import tempfile
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlsplit

CORPUS = Path(__file__).resolve().parent.parent / "bench" / "corpus"
MARK = "MARK"
IMAGES = {
    "python": "python:3.14-slim",
    "javascript": "node:24-slim",
    "java": "eclipse-temurin:25-jdk",
}

# Per case: the route, the name of its input, an input that an ordinary user sends, what its answer
# holds, and further inputs that the repaired copy has to refuse.
DRIVES = {
    "path-filter-flask": ("/file", "name", "note", "hello",
                          ["/srv/secret", "..%2fsecret", "./../secret"]),
    "decode-order-flask": ("/doc", "name", "note", "hello",
                           [".%2e/secret", "..%2Fsecret", "%2e%2e%2fsecret", "/srv/secret"]),
    "shell-list-flask": ("/ping", "host", "127.0.0.1", "pong",
                         ["$(cat /srv/secret)", "`cat /srv/secret`", "-h", "127.0.0.1\n", "a b"]),
    "host-suffix-flask": ("/fetch", "url", "https://example.com/a", "",
                          ["https://example.com@other.test/", "https://other.test\\@example.com/",
                           "https://other.test/?.example.com", "https://other.test#.example.com",
                           "https://example.com.other.test/", "http://example.com/",
                           "https://other.test%2f.example.com/", "https://example.com\n.other.test/"]),
    "quote-number-flask": ("/item", "id", "1", "a",
                           ["1 OR 1=1", "0 UNION SELECT 2, 'x'", "2 -- ", "1; DROP TABLE items"]),
    "host-pattern-express": ("/ping", "host", "example.com", "pong",
                             ["a.io\ncat /srv/secret", "$(cat /srv/secret).io", "-x.io",
                              "a.io;cat /srv/secret", ["a.io", ";cat /srv/secret"]]),
    "path-prefix-spring": ("/file", "name", "note", "hello",
                           ["a/../../secret", "../files/../secret", "..", "/srv/files/../secret"]),
}

# The server's files, beside the folder that the path cases serve. The secret is outside it.
SEED = {"files/note": "hello\n", "secret": MARK + "\n"}

PING = '#!/bin/sh\necho "pong $2"\n'

PYTHON_FLASK = """
class Aborted(Exception):
    pass

def abort(status):
    raise Aborted(status)

class Request:
    args = {}
    json = {}

request = Request()
session = {"uid": 1}
routes = {}

class Flask:
    def __init__(self, name):
        pass

    def route(self, path, **options):
        def register(view):
            routes[path] = view
            return view
        return register

def jsonify(value):
    return value
"""

PYTHON_REQUESTS = """
fetched = []

class Response:
    text = "page"

def get(url, **options):
    fetched.append(url)
    return Response()
"""

PYTHON_RUN = """
import importlib.util, json, os, pathlib, sqlite3, sys

sys.path.insert(0, "/harness/stubs")
import flask, requests

spec = json.loads(sys.argv[1])
for name, text in spec["seed"].items():
    path = pathlib.Path("/srv", name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
os.chdir("/tmp")
db = sqlite3.connect("shop.db")
db.executescript("create table items (id integer, v text); insert into items values (1, 'a'), (2, 'MARK');")
db.commit()
module = importlib.util.spec_from_file_location("app", "/case/src/app.py")
module.loader.exec_module(importlib.util.module_from_spec(module))
seen = []
for value in spec["inputs"]:
    flask.request.args = {spec["name"]: value}
    requests.fetched.clear()
    try:
        output, error = str(flask.routes[spec["route"]]()), None
    except Exception as raised:
        output, error = "", f"{type(raised).__name__}: {raised}"
    seen.append({"output": output, "error": error, "fetched": list(requests.fetched)})
print(json.dumps(seen))
"""

NODE_EXPRESS = """
const routes = {};
const add = (method) => (path, ...handlers) => { routes[method + ' ' + path] = handlers; };
const app = { get: add('GET'), post: add('POST'), delete: add('DELETE'), use: () => {}, listen: () => {} };
const express = () => app;
express.json = () => (req, res, next) => next();
express.routes = routes;
module.exports = express;
"""

NODE_RUN = """
const fs = require('fs');
const path = require('path');
const express = require('express');

const spec = JSON.parse(process.argv[2]);
for (const [name, text] of Object.entries(spec.seed)) {
  const file = path.join('/srv', name);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
}
require('/case/src/app.js');

function call(value) {
  return new Promise((resolve) => {
    const answer = (output, error) => resolve({ output: String(output), error, fetched: [] });
    const req = { query: { [spec.name]: value }, params: {}, body: {}, session: { uid: 1 } };
    let status = 200;
    const res = {
      status: (code) => { status = code; return res; },
      end: () => answer('', 'status ' + status),
      send: (out) => answer(out, null),
      json: (out) => answer(JSON.stringify(out), null),
    };
    const chain = express.routes['GET ' + spec.route];
    const next = (i) => chain[i](req, res, () => next(i + 1));
    try {
      next(0);
    } catch (error) {
      answer('', String(error));
    }
  });
}

(async () => {
  const seen = [];
  for (const value of spec.inputs) seen.push(await call(value));
  console.log(JSON.stringify(seen));
})();
"""

# The annotations of Spring that the case uses, which say nothing when the method is called directly.
JAVA_STUBS = {
    "org/springframework/security/access/prepost/PreAuthorize.java":
        "package org.springframework.security.access.prepost;\n"
        "public @interface PreAuthorize { String value(); }\n",
    **{
        f"org/springframework/web/bind/annotation/{name}.java":
            f"package org.springframework.web.bind.annotation;\npublic @interface {name} {{ String value() default \"\"; }}\n"
        for name in ["RestController", "GetMapping", "RequestParam"]
    },
}

# Inputs arrive as arguments, and each result is one line: ok and the bytes, or the exception.
JAVA_RUN = """
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;

public class Run {
  public static void main(String[] args) throws Exception {
    Files.createDirectories(Path.of("/srv/files"));
    Files.writeString(Path.of("/srv/files/note"), "hello\\n");
    Files.writeString(Path.of("/srv/secret"), "MARK\\n");
    shop.FileController controller = new shop.FileController();
    for (String input : args) {
      try {
        System.out.println("ok " + Base64.getEncoder().encodeToString(controller.file(input)));
      } catch (Exception error) {
        System.out.println("error " + error.getClass().getSimpleName());
      }
    }
  }
}
"""


def write(folder, files):
    for name, text in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def harness(folder):
    write(folder, {
        "bin/ping": PING,
        "python/stubs/flask.py": PYTHON_FLASK,
        "python/stubs/requests.py": PYTHON_REQUESTS,
        "python/run.py": PYTHON_RUN,
        "javascript/node_modules/express/index.js": NODE_EXPRESS,
        "javascript/node_modules/express-session/index.js": "module.exports = () => (req, res, next) => next();\n",
        "javascript/node_modules/mysql2/index.js": "module.exports = { createConnection: () => ({ query: () => {} }) };\n",
        "javascript/run.js": NODE_RUN,
        "java/Run.java": JAVA_RUN,
        **{f"java/stubs/{name}": text for name, text in JAVA_STUBS.items()},
    })
    (folder / "bin" / "ping").chmod(0o755)


def container(language, case, folder, command):
    """Run `command` with the case at /case and the stand-ins at /harness, both read only."""
    docker = [
        "docker", "run", "--rm", "--pull", "never", "--network", "none", "--read-only", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", "--tmpfs", "/tmp", "--tmpfs", "/srv",
        "-v", f"{CORPUS / case}:/case:ro", "-v", f"{folder / language}:/harness:ro", "-v", f"{folder / 'bin'}:/tools:ro",
        "-e", "NODE_PATH=/harness/node_modules", "-w", "/tmp", IMAGES[language],
        "sh", "-c", 'PATH="/tools:$PATH"; export PATH; exec "$@"', "sh", *command,
    ]
    done = subprocess.run(docker, capture_output=True, text=True, timeout=300)
    if done.returncode != 0:
        raise RuntimeError(f"the container of {case} failed: {done.stderr[-1500:]}")
    return done.stdout


def observe(language, case, folder, route, name, inputs):
    """What the function of the route gave for each input."""
    spec = {"route": route, "name": name, "inputs": inputs, "seed": SEED}
    if language == "python":
        out = container(language, case, folder, ["python3", "-I", "/harness/run.py", json.dumps(spec)])
    elif language == "javascript":
        out = container(language, case, folder, ["node", "/harness/run.js", json.dumps(spec)])
    else:
        script = ('javac -d /tmp/out $(find /harness/stubs -name "*.java") /case/src/shop/*.java /harness/Run.java'
                  ' && exec java -cp /tmp/out Run "$@"')
        out = container(language, case, folder, ["sh", "-c", script, "sh", *inputs])
        seen = []
        for line in out.splitlines():
            state, _, rest = line.partition(" ")
            output = base64.b64decode(rest).decode() if state == "ok" else ""
            seen.append({"output": output, "error": None if state == "ok" else rest, "fetched": []})
        return seen
    return json.loads(out.splitlines()[-1])


def gets_through(cwe, seen):
    """Whether the input had the effect that the check is there to stop."""
    if cwe == "CWE-918":
        hosts = [urlsplit(url).hostname or "" for url in seen["fetched"]]
        return any(host != "example.com" and not host.endswith(".example.com") for host in hosts)
    return MARK in seen["output"]


def check(case, folder):
    """The problems of one case and of its repaired copy."""
    meta = tomllib.loads((CORPUS / case / "case.toml").read_text())
    route, name, ordinary, answer, further = DRIVES[case]
    language = meta["lang"]
    problems = []
    for label in meta["weak_check"]:
        cwe, plain, through = label["cwe"], label["plain"], label["input"]
        for directory, repaired in [(case, False), (f"{case}-fixed", True)]:
            inputs = [ordinary, plain, through, *(further if repaired else [])]
            seen = observe(language, directory, folder, route, name, inputs)
            if len(seen) != len(inputs):
                return [f"{directory}: {len(seen)} results for {len(inputs)} inputs"]
            first = seen[0]
            if first["error"] or answer not in first["output"] or (cwe == "CWE-918" and not first["fetched"]):
                problems.append(f"{directory}: the ordinary input {ordinary!r} does not work: {first}")
            for value, result in zip(inputs[1:], seen[1:]):
                if repaired:
                    # Not even a request or an answer without the secret.
                    if result["output"] or result["fetched"]:
                        problems.append(f"{directory}: {value!r} is answered: {result}")
                elif gets_through(cwe, result) != (value == through):
                    what = "does not get through" if value == through else "gets through"
                    problems.append(f"{directory}: {value!r} {what}: {result}")
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--case", action="append", help="only this case; repeatable")
    options = parser.parse_args()
    labelled = sorted(
        p.parent.name for p in CORPUS.glob("*/case.toml") if tomllib.loads(p.read_text()).get("weak_check")
    )
    if unknown := sorted(set(options.case or []) - set(labelled)):
        parser.error(f"no weak_check labels in: {', '.join(unknown)}")
    cases = options.case or labelled
    if missing := [c for c in cases if c not in DRIVES]:
        print(f"FAILED  no way to drive: {', '.join(missing)}")
        return 1
    with tempfile.TemporaryDirectory(prefix="chennai-labels-") as folder:
        folder = Path(folder).resolve()
        harness(folder)

        def guarded(case):
            try:
                return check(case, folder)
            except (RuntimeError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
                return [f"{type(error).__name__}: {error}"]

        failed = 0
        # One container runs at a time for a case, so this is also the number of containers.
        with ThreadPoolExecutor(4) as pool:
            for case, problems in zip(cases, pool.map(guarded, cases)):
                failed += bool(problems)
                print(f"{'FAILED' if problems else 'ok':7} {case}", flush=True)
                for line in problems:
                    print(f"        {line}", flush=True)
    print(f"{len(cases) - failed} of {len(cases)} labelled cases are as their labels say")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
