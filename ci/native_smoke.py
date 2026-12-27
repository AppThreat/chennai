"""Drive chennai-engine --serve sessions over the fixtures in ci/smoke.

compare: send the same requests to a native engine and to the JVM stage and fail when a reply
differs, when a request does not succeed or fail as expected, or when either engine reports a
missing native-image registration.

trace: send the requests a native engine answers itself to the JVM stage under the native-image
agent. The REPL requests (eval, complete, expression flows) are left out, because a native engine
runs those on a separate JVM and must not carry metadata for the compiler.

Every reply is also checked for what it should hold, so that two engines failing alike do not pass.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent / "smoke"
TIMEOUT_SECONDS = 600

REGISTRATION_ERRORS = re.compile(
    r"Missing(?:Reflection|Resource|JNI|Foreign)RegistrationError|MissingResourceException|"
    r"ClassNotFoundException|NoClassDefFoundError|NoSuchFieldException|NoSuchFieldError|"
    r"NoSuchMethodException|NoSuchMethodError|MissingCoreLibraryException"
)

QUERY_KINDS = [
    "files", "methods", "externalMethods", "internalMethods", "calls", "namespaces",
    "annotations", "imports", "literals", "configFiles", "overlays", "tagNames", "tags",
]

# Per fixture: the caller and callee for shortest-path, the source and sink of the expression
# flows, a call to open in detail, and text a literal must hold exactly.
FIXTURE_FACTS = {
    "java": {
        "path": ("users", "lookup"),
        "source": 'atom.method.name("lookup").parameter.name("name")',
        "sink": 'atom.call.name("executeQuery").argument',
        "call": "executeQuery",
        "literal": "Gr\u00fc\u00dfe, \u4e16\u754c",
    },
    "js": {
        "path": ("anonymous", "ping"),
        "source": 'atom.method.name("ping").parameter.name("host")',
        "sink": 'atom.call.name("exec").argument',
        "call": "exec",
        "literal": "Gr\u00fc\u00dfe, \u4e16\u754c",
    },
    "python": {
        "path": ("users", "lookup"),
        "source": 'atom.identifier.name("host")',
        "sink": 'atom.call.name("call")',
        "call": "call",
        "literal": "Caf\u00e9 \u00e0 la carte",
    },
    "c": {
        "path": ("main", "run"),
        "source": 'atom.call.name("getenv")',
        "sink": 'atom.call.name("system").argument',
        "call": "system",
        "literal": "COMMAND",
    },
}


class Failure(Exception):
    pass


class Session:
    """One engine process, fed one request at a time."""

    def __init__(self, command, work, env):
        self.stderr_path = work / "engine.stderr"
        self.stderr = open(self.stderr_path, "wb")
        self.process = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.stderr, env=env
        )
        self.watchdog = threading.Timer(TIMEOUT_SECONDS, self.process.kill)
        self.watchdog.start()
        self.replies = []
        self.problems = []

    def send(self, label, cmd, args=None, ok=True):
        """Send a request. `ok` is the outcome expected, or None when either is fine."""
        request = {"id": len(self.replies) + 1, "cmd": cmd, "args": args or {}}
        line = b""
        try:
            self.process.stdin.write(json.dumps(request).encode("utf-8") + b"\n")
            self.process.stdin.flush()
            line = self.process.stdout.readline()
        except OSError:
            pass
        if not line:
            raise Failure(f"{label}: the engine stopped answering")
        try:
            reply = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as error:
            raise Failure(f"{label}: the reply is not UTF-8 JSON ({error})") from error
        self.replies.append((label, reply))
        if ok is not None and reply.get("ok") is not ok:
            self.problems.append(f"{label}: expected ok={ok}, got {json.dumps(reply)[:400]}")
        found = REGISTRATION_ERRORS.search(json.dumps(reply))
        if found:
            self.problems.append(f"{label}: {found.group(0)} in the reply")
        return reply

    def expect(self, label, condition, message):
        if not condition:
            self.problems.append(f"{label}: {message}")

    def finish(self):
        try:
            self.process.stdin.close()
            self.process.wait(timeout=TIMEOUT_SECONDS)
        finally:
            self.watchdog.cancel()
            if self.process.poll() is None:
                self.process.kill()
            self.stderr.close()
        text = self.stderr_path.read_text(encoding="utf-8", errors="replace")
        # Each kind of error once, with the lines that follow it, which name what is missing
        lines = text.splitlines()
        reported = set()
        for index, line in enumerate(lines):
            found = REGISTRATION_ERRORS.search(line)
            if found and found.group(0) not in reported:
                reported.add(found.group(0))
                detail = "\n      ".join(lines[index:index + 12])
                self.problems.append(f"stderr reports {found.group(0)}:\n      {detail}")
        if self.process.returncode != 0:
            self.problems.append(f"the engine exited with {self.process.returncode}: {text[-2000:]}")


def rows(reply):
    data = reply.get("data") or {}
    return [[cell["v"] for cell in row] for row in data.get("rows", [])]


def native_requests(session, name, work):
    """Every command, query kind, detail kind and algorithm that needs no REPL."""
    facts = FIXTURE_FACTS[name]
    atom = str(work / "app.atom")
    send = session.send

    send("ping", "ping")
    send("summary-before-open", "summary", ok=False)
    send("open-missing", "open", {"path": str(work / "missing.atom")}, ok=False)
    send("open", "open", {"path": atom, "sourceRoot": str(work)})

    summary = send("summary", "summary")
    counts = {r["label"]: r["count"] for r in (summary.get("data") or {}).get("rows", [])}
    session.expect("summary", counts.get("Files", 0) > 0, "no files")

    tables = {kind: send(f"query-{kind}", "query", {"kind": kind}) for kind in QUERY_KINDS}
    send("query-configFiles-pattern", "query", {"kind": "configFiles", "pattern": ".*json"})
    send("query-tags-pattern", "query", {"kind": "tags", "pattern": "framework.*", "limit": 20})
    send("query-window", "query", {"kind": "calls", "offset": 2, "limit": 3})
    send("query-unknown", "query", {"kind": "nothing"}, ok=False)
    for kind in ("files", "methods", "internalMethods", "calls", "literals", "overlays"):
        session.expect(f"query-{kind}", rows(tables[kind]), "no rows")
    literals = " ".join(r[0] for r in rows(tables["literals"]))
    session.expect("query-literals", facts["literal"] in literals,
                   f"{facts['literal']!r} is missing or garbled")

    methods = {r[0]: r[1] for r in rows(tables["internalMethods"])}
    first_file = next((r[0] for r in rows(tables["files"]) if r[1] != "0"), "")
    send("detail-files", "detail", {"kind": "files", "key": first_file})
    caller, callee = facts["path"]
    for kind in ("methods", "internalMethods"):
        detail = send(f"detail-{kind}", "detail",
                      {"kind": kind, "key": methods.get(callee, callee)})
        session.expect(f"detail-{kind}", (detail.get("data") or {}).get("code"), "no source code")
    external = rows(tables["externalMethods"])
    send("detail-externalMethods", "detail",
         {"kind": "externalMethods", "key": external[0][1] if external else "none"})
    for label, method in sorted(methods.items())[:8]:
        send(f"detail-method-{label}", "detail", {"kind": "methods", "key": method})
    call = next((r for r in rows(tables["calls"]) if r[0] == facts["call"]), None)
    session.expect("query-calls", call, f"no call to {facts['call']}")
    if call:
        send("detail-calls", "detail",
             {"kind": "calls", "key": call[0], "file": call[2], "line": int(call[3] or 0)})
    send("detail-unsupported", "detail", {"kind": "imports", "key": "x"})
    send("detail-without-key", "detail", {"kind": "files"}, ok=False)

    for algo in ("pagerank", "scc", "toposort", "dominators"):
        send(f"algo-{algo}", "algo", {"name": algo}, ok=None)
        send(f"algo-{algo}-internal", "algo", {"name": algo, "scope": "internal"}, ok=None)
    send("algo-shortest-path", "algo", {
        "name": "shortest-path",
        "from": re.escape(methods.get(caller, caller)),
        "to": re.escape(methods.get(callee, callee)),
    })
    send("algo-reachable-by", "algo", {"name": "reachable-by", "sinkTag": ".*"}, ok=None)
    send("algo-reachable-by-source", "algo",
         {"name": "reachable-by", "sourceTag": "framework.*"}, ok=None)
    send("algo-unknown", "algo", {"name": "nothing"}, ok=False)
    send("algo-without-name", "algo", ok=False)

    presets = ("dataflows", "reachables", "cryptos")
    for preset in presets:
        send(f"flows-{preset}", "flows", {"preset": preset})
    send("flows-sinks", "flows", {"preset": "sinks", "sinkTags": "sql"})
    send("flows-scoped", "flows",
         {"preset": "dataflows", "sourceTags": "framework-input", "sinkTags": ["sql"],
          "passesThrough": "a", "doesNotPassThrough": "zzzz", "limit": 2, "take": 5})
    send("trace", "trace", {"sink": {"name": facts["call"]}, "sourceTags": [".*"], "all": True}, ok=None)
    send("trace-without-sink", "trace", ok=False)
    send("access", "access")

    send("enrich-missing", "enrich", {"bom": str(work / "missing.json")}, ok=False)
    send("enrich", "enrich", {"bom": str(work / "bom.json")})
    send("enriched-summary", "summary")
    send("enriched-tagNames", "query", {"kind": "tagNames"})
    send("enriched-tags", "query", {"kind": "tags", "limit": 500})
    for preset in presets:
        send(f"enriched-flows-{preset}", "flows", {"preset": preset})


def repl_requests(session, name, work):
    """The requests that make a native engine hand the atom to a JVM."""
    facts = FIXTURE_FACTS[name]
    send = session.send
    send("open", "open", {"path": str(work / "app.atom"), "sourceRoot": str(work)})
    found = send("eval", "eval", {"expr": "atom.method.internal.name"})
    session.expect("eval", rows(found), "no rows")
    send("eval-literals", "eval", {"expr": "atom.literal.code"})
    send("eval-nodes", "eval", {"expr": f'atom.call.name("{facts["call"]}")'})
    send("eval-error", "eval", {"expr": "atom.noSuchStep"}, ok=False)
    completions = send("complete", "complete", {"line": "atom.met", "cursor": 8})
    session.expect("complete", (completions.get("data") or {}).get("completions"),
                   "no completions")
    flows = send("flows-source-sink", "flows",
                 {"source": facts["source"], "sink": facts["sink"]})
    session.expect("flows-source-sink", (flows.get("data") or {}).get("total"), "no flows")
    send("flows-expr", "flows",
         {"expr": f'{facts["sink"]}.reachableByFlows({facts["source"]})'})
    send("summary-after-handover", "summary")
    send("query-after-handover", "query", {"kind": "methods"})
    send("close", "close")
    send("unknown", "nothing", ok=False)


def run_session(command, name, requests, scratch, env):
    """Run one session on a fresh copy of the fixture, always at the same path."""
    work = scratch / name
    shutil.rmtree(work, ignore_errors=True)
    shutil.copytree(FIXTURES / name, work)
    session = Session(command, work, env)
    try:
        requests(session, name, work)
    except Failure as failure:
        session.problems.append(str(failure))
    finally:
        session.finish()
    return session


def compare(options, scratch, env):
    failures = 0
    for name in FIXTURE_FACTS:
        for suite, requests in (("native", native_requests), ("repl", repl_requests)):
            sessions = {
                engine: run_session([path, "--serve"], name, requests, scratch, env)
                for engine, path in (("jvm", options.jvm), ("native", options.native))
            }
            problems = [f"{e}: {p}" for e, s in sessions.items() for p in s.problems]
            jvm, native = (dict(sessions[e].replies) for e in ("jvm", "native"))
            for label in dict.fromkeys([*jvm, *native]):
                if jvm.get(label) != native.get(label):
                    problems.append(
                        f"{label} differs\n      jvm    {json.dumps(jvm.get(label))[:500]}"
                        f"\n      native {json.dumps(native.get(label))[:500]}"
                    )
            total = len(sessions["jvm"].replies)
            print(f"{'FAIL' if problems else 'ok'} {name}/{suite}: {total} requests", flush=True)
            for problem in problems:
                print(f"  {problem}")
            failures += bool(problems)
    return failures


def trace(options, scratch, env):
    failures = 0
    agent = f"-J-agentlib:native-image-agent=config-merge-dir={Path(options.agent_dir).resolve()}"
    for name in FIXTURE_FACTS:
        session = run_session([options.jvm, agent, "--serve"], name, native_requests, scratch, env)
        print(f"{'FAIL' if session.problems else 'ok'} {name}: {len(session.replies)} requests",
              flush=True)
        for problem in session.problems:
            print(f"  {problem}")
        failures += bool(session.problems)
    return failures


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    modes = parser.add_subparsers(dest="mode", required=True)
    for mode in ("compare", "trace"):
        sub = modes.add_parser(mode)
        sub.add_argument("--jvm", required=True, type=os.path.abspath, help="the staged chennai-engine script")
        if mode == "compare":
            sub.add_argument("--native", required=True, type=os.path.abspath, help="the native chennai-engine")
        else:
            sub.add_argument("--agent-dir", required=True, help="where the agent merges into")
    options = parser.parse_args()
    for key in ("jvm", "native"):
        if getattr(options, key, None):
            setattr(options, key, str(Path(getattr(options, key)).resolve()))
    with tempfile.TemporaryDirectory(prefix="chennai-smoke-") as directory:
        scratch = Path(directory).resolve()
        # The C locale is what a minimal container gives, and where a stream that follows the
        # locale loses every non-ASCII character
        env = dict(os.environ, CHENNAI_CACHE_DIR=str(scratch / "cache"), LC_ALL="C", LANG="C")
        failures = (compare if options.mode == "compare" else trace)(options, scratch, env)
    if failures:
        print(f"{failures} session(s) failed")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
