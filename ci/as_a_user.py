#!/usr/bin/env python3
"""Use chennai the way a coding agent of a user does, on a known weakness in each language.

    python3 ci/as_a_user.py path/to/chennai [--engine path/to/chennai-engine] [--case NAME ...] [--read-only]

A weakness that bench/scan-expected.toml does not list as found is a known gap. It is shown and does
not fail the run. Scala is read from its classes, so its sample needs `scalac`.

The analyzers have to be installed by `chennai setup` or npm. No variable names one of them, because a
user sets none. Each sample of bench/corpus is opened through `chennai mcp --allow-analysis`, and
then has to hold that:

- the scan says of no analyzer that it is missing;
- the known weakness is asserted at its line, and nothing of that kind in the repaired copy;
- the question who makes the dangerous call is answered with its file.

With --read-only each sample is opened a second time from a copy that cannot be written, by a server
with a work folder. It has to give the same findings and leave the copy as it was.
"""

import argparse
import contextlib
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / "bench" / "corpus"
# Said by chennai when a program that it needs is not there.
MISSING = re.compile(r"CLI not found|is not on PATH|engine .*not found")

SCALA = """package shop

object Thumbs:
  def main(args: Array[String]): Unit =
    val line = "convert " + args(0) + " out.png"
    Runtime.getRuntime.exec(Array("sh", "-c", line))
"""


class Server:
    """`chennai mcp`, started as the settings that `chennai setup agents` writes say."""

    def __init__(self, program, engine, project, environment, work=None):
        command = [program, "mcp", *(["--engine", engine] if engine else []), "--allow-analysis"]
        command += ["--work-dir", str(work)] if work else []
        self.said = tempfile.TemporaryFile("w+")
        self.process = subprocess.Popen(
            command, cwd=project, env=environment, text=True,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.said,
        )
        self.number = 0
        client = {"name": "as-a-user", "version": "1"}
        self.ask("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": client})

    def ask(self, method, params):
        self.number += 1
        message = {"jsonrpc": "2.0", "id": self.number, "method": method, "params": params}
        self.process.stdin.write(json.dumps(message) + "\n")
        self.process.stdin.flush()
        for line in self.process.stdout:
            reply = json.loads(line)
            if reply.get("id") == self.number:
                if "error" in reply:
                    raise RuntimeError(f"{method}: {reply['error']}")
                return reply["result"]
        self.said.seek(0)
        raise RuntimeError(f"the server ended: {self.said.read()[-800:]}")

    def call(self, tool, **arguments):
        result = self.ask("tools/call", {"name": tool, "arguments": arguments})
        text = "\n".join(part.get("text", "") for part in result["content"])
        if result.get("isError"):
            raise RuntimeError(f"{tool} {arguments}: {text[:800]}")
        return text

    def close(self):
        self.process.kill()
        self.process.wait()


def user_environment():
    """The environment without what points at a tool of chennai."""
    ours = re.compile(r"^(CHENNAI_|CDXGEN_|ATOM_|ASTGEN_|SAFER_EXEC_)|_CMD$")
    return {name: value for name, value in os.environ.items() if not ours.search(name)}


def findings(server):
    report = json.loads(server.call("get_report", format="json"))
    return report["findings"]


def set_writable(project, writable):
    for path in [project, *project.rglob("*")]:
        if not path.is_symlink():
            mode = path.stat().st_mode
            path.chmod(mode | stat.S_IWUSR if writable else mode & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))


def snapshot(project):
    """Every file and folder of the project with what a write would change."""
    state = {}
    for path in [project, *project.rglob("*")]:
        content = hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None
        state[str(path.relative_to(project))] = (path.lstat().st_mtime_ns, content)
    return state


@contextlib.contextmanager
def server_of(options, project, work):
    """A server for `project`. With a work folder the project cannot be written while it runs, and
    has to be left as it was."""
    before = None
    if work:
        set_writable(project, False)
        before = snapshot(project)
    server = Server(options.chennai, options.engine, project, user_environment(), work)
    changed = []
    try:
        yield server, changed
    finally:
        server.close()
        if work:
            after = snapshot(project)
            names = sorted(n for n in before.keys() | after.keys() if before.get(n) != after.get(n))
            changed += [f"the project was changed: {', '.join(names[:10])}"] if names else []
            set_writable(project, True)


def places(found):
    return sorted((f["cwe"], f["sink"]["file"], f["sink"]["line"] or 0, f["asserted"]) for f in found)


def compared(normal, read_only):
    if places(normal) == places(read_only):
        return []
    return [f"read only, the findings differ: {shown(read_only)} and not {shown(normal)}"]


def check_sample(name, options, folder, work=None):
    """The problems, the known gaps and the findings of one opening of a sample."""
    case = tomllib.loads((CORPUS / name / "case.toml").read_text())
    problems, gaps, found = [], [], []
    project = folder / "project"
    shutil.copytree(CORPUS / name / "src", project / "src")
    # Of the build steps only those that put a file in its place. The analysis is for chennai to make.
    if case.get("build", "").startswith("mv "):
        subprocess.run(case["build"], shell=True, cwd=project, check=True)
    with server_of(options, project, work) as (server, changed):
        try:
            scanned = server.call("scan", path=str(project))
            problems += [line for line in scanned.splitlines() if MISSING.search(line)]
            found = findings(server)
            for known in case.get("ground_truth", []):
                place = f"{known['sink_file']}:{known['sink_line']}"
                near = [
                    f for f in found
                    if f["cwe"] == known["cwe"] and f["sink"]["file"] == known["sink_file"]
                    and abs((f["sink"]["line"] or 0) - known["sink_line"]) <= known.get("line_window", 0)
                ]
                if not near and f"{name} {known['id']}" in options.expected:
                    problems.append(f"{known['cwe']} at {place} was not reported; found: {shown(found)}")
                elif not near:
                    gaps.append(f"{known['cwe']} at {place} is not found")
                sink = re.findall(r"(\w+)\s*\(", known["sink_code"])[0]
                answer = server.call("callgraph", name=sink)
                if Path(known["sink_file"]).name not in answer:
                    problems.append(f"who calls {sink}? The answer does not name {known['sink_file']}: {answer[:300]!r}")
            if not case.get("ground_truth"):
                problems += [f"{shown([f])} was reported in the repaired copy" for f in found]
        except (RuntimeError, KeyError, ValueError, TypeError) as error:
            problems.append(f"{type(error).__name__}: {error}")
    return problems + changed, gaps, found


def check(name, options):
    with tempfile.TemporaryDirectory(prefix="chennai-user-") as folder:
        folder = Path(folder).resolve()
        problems, gaps, found = check_sample(name, options, folder / "writable")
        if options.read_only:
            more, _, again = check_sample(name, options, folder / "read-only", folder / "work")
            problems += [f"read only: {p}" for p in more] + compared(found, again)
    return problems, gaps


def shown(found):
    return ", ".join(f"{f['cwe']} {f['sink']['file']}:{f['sink']['line']}" for f in found) or "nothing"


def check_scala_sample(options, folder, work=None):
    """What the scan says before the sample is compiled, and what it finds afterwards."""
    problems, found = [], []
    project = folder / "project"
    source = project / "src" / "main" / "scala" / "shop" / "Tools.scala"
    classes = project / "target" / "classes"
    source.parent.mkdir(parents=True)
    classes.mkdir(parents=True)
    source.write_text(SCALA)
    (project / "build.sbt").write_text('scalaVersion := "3.3.6"\n')
    with server_of(options, project, work) as (server, changed):
        try:
            said = server.call("scan", path=str(project))
        except RuntimeError as error:
            said = str(error)
        if "Build the project" not in said:
            problems.append(f"without classes the scan does not say to build the project: {said[:300]!r}")
    problems += changed
    subprocess.run([options.scalac, "-d", str(classes), str(source)], check=True)
    with server_of(options, project, work) as (server, changed):
        try:
            server.call("scan", path=str(project))
            found = findings(server)
            if [(f["cwe"], f["sink"]["file"], f["sink"]["line"]) for f in found] != [("CWE-78", "src/main/scala/shop/Tools.scala", 6)]:
                problems.append(f"CWE-78 in Tools.scala:6 was expected; found: {shown(found)}")
        except (RuntimeError, KeyError, ValueError, TypeError) as error:
            problems.append(f"{type(error).__name__}: {error}")
    return problems + changed, found


def check_scala(options):
    with tempfile.TemporaryDirectory(prefix="chennai-user-") as folder:
        folder = Path(folder).resolve()
        problems, found = check_scala_sample(options, folder / "writable")
        if options.read_only:
            more, again = check_scala_sample(options, folder / "read-only", folder / "work")
            problems += [f"read only: {p}" for p in more] + compared(found, again)
    return problems, []


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("chennai", type=lambda p: str(Path(p).resolve()))
    parser.add_argument("--engine", type=lambda p: str(Path(p).resolve()))
    parser.add_argument("--case", action="append", help="only this sample; repeatable")
    parser.add_argument("--jobs", type=int, default=3)
    parser.add_argument("--read-only", action="store_true", help="also from a copy that cannot be written")
    options = parser.parse_args()
    options.expected = tomllib.loads((ROOT / "bench" / "scan-expected.toml").read_text())["found"]
    options.scalac = shutil.which("scalac")
    cases = options.case or sorted(p.parent.name for p in CORPUS.glob("*/case.toml"))
    if not options.case and options.scalac:
        cases.append("scala")
    elif not options.case:
        print("skipped scala, because scalac is not on PATH")

    def timed(name):
        start = time.monotonic()
        return name, check_scala(options) if name == "scala" else check(name, options), time.monotonic() - start

    failed = 0
    with ThreadPoolExecutor(options.jobs) as pool:
        for name, (problems, gaps), seconds in pool.map(timed, cases):
            failed += bool(problems)
            print(f"{'FAILED' if problems else 'ok':7} {name} ({seconds:.0f} s)", flush=True)
            for line in problems + [f"known gap: {gap}" for gap in gaps]:
                print(f"        {line}", flush=True)
    print(f"{len(cases) - failed} of {len(cases)} samples behave as a user expects")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
