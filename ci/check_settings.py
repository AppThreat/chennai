#!/usr/bin/env python3
"""Check that the documentation names every setting that the sources read.

The keys of config.toml and gui.json, the environment variables and the command-line options are
taken from the sources. A key has to have a row in a table of docs/configuration.md, and so does a
variable, or be named there as `NAME`. An option has to be on the page of its command. What is left
out on purpose is listed below, each with the reason.

    python3 ci/check_settings.py
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REFERENCE = "docs/configuration.md"

# The pages that may describe the options of a command. `chennai` is the program without one.
PAGES = {
    "chennai": [REFERENCE],
    "chennai-gui": [REFERENCE],
    "gui": [REFERENCE, "docs/desktop.md"],
    "setup agents": ["docs/agents.md"],
    "setup terminal": ["docs/terminals.md"],
    "projects": ["docs/terminal.md"],
    "memory": ["docs/memory.md"],
    "sessions": ["docs/terminals.md"],
    "workspace": ["docs/terminals.md"],
    "dump-system-prompt": ["docs/agent.md"],
    "audit": ["docs/audit.md"],
    "patch": ["docs/audit.md"],
    "fuzz": ["docs/fuzzing.md"],
    "review": ["docs/review.md"],
    "threat-model": ["docs/audit.md"],
    "scan": ["docs/scan.md"],
    "doctor": ["docs/scan.md"],
    "analyze": ["docs/scan.md"],
    "surface": ["docs/scan.md"],
    "explain": ["docs/scan.md"],
    "test-rules": ["docs/scan.md"],
    "triage": ["docs/triage.md"],
    "session": ["docs/project-files.md"],
    "report": ["docs/reports.md"],
    "diff": ["docs/reports.md"],
    "mcp": ["docs/agents.md", "docs/agent.md"],
    "lsp": ["docs/editors.md"],
}

# Options that mean the same wherever they are, so that the reference says it once.
SHARED = {
    "engine", "source", "reports-dir", "provider", "model", "api-key", "base-url", "effort",
    "role-model", "role-effort", "no-thinking", "debug",
}

# What is not documented, and why.
EXCEPTIONS = {
    "CHENNAI_SLOTS": "set by chennai for the runs that it starts",
    "CHENNAI_SLOTS_ANALYZERS": "set by chennai for the runs that it starts",
    "CHENNAI_SLOTS_MODEL_CALLS": "set by chennai for the runs that it starts",
    "CHENNAI_OPENED_IN": "set by chennai for the program that it opens in a terminal",
    "CHENNAI_CASE": "set inside the container that runs a test",
    "CHENNAI_DONE": "set inside the container that runs a test",
    "CHENNAI_INPUT": "set inside the container that runs a test",
    "CHENNAI_MARKER": "set inside the container that runs a test",
    "CHENNAI_PATH": "set inside the container that runs a fuzz target",
    "GIT_CONFIG_COUNT": "set by chennai for the git that it starts",
    "SSH_ASKPASS_REQUIRE": "set by chennai for the git that it starts",
    "FTP_PROXY": "only set to nothing in the containers that run tests",
    "APPDATA": "set by Windows, where npm keeps its global packages",
    "SystemRoot": "set by Windows",
    "from_config": "kept in memory only, never written to gui.json",
    "--events": "hidden, for a program that runs chennai",
    "--atom-copy": "hidden, for a program that runs chennai",
    "--chosen": "hidden, for chennai itself when it moves to another terminal",
    "make-bom": "hidden command, for an interface that shows the SBOM",
}

NAME = r"([A-Za-z_][A-Za-z0-9_]*)"
# Ways in which the sources read a variable: the standard library, chennai's own wrappers, and the
# closures through which tests give an environment of their own.
RUST_READS = [
    rf'\b(?:env|environment)::var(?:_os)?\(\s*"{NAME}"',
    rf'\bprograms::given\(\s*"{NAME}"',
    rf'(?<![\w.])(?:env|env_var|var|set|absolute|folder|set_variable)\(\s*"([A-Z][A-Z0-9_]+)"',
    rf'\b(?:var_path|vars\.get|vars\.contains_key)\(\s*"{NAME}"',
]
# Names that are chennai's or a tool's, wherever they stand, such as in a constant.
RUST_NAMES = r'"((?:CHENNAI|ANTHROPIC|OPENAI|SAFER_EXEC|ATOM|REX|GHOSTTY)_[A-Z0-9_]*[A-Z0-9]|[A-Z][A-Z0-9_]*_CMD)"'
# A list of names that is read one after the other.
RUST_LISTS = [
    r'\[((?:\s*"[A-Z][A-Z0-9_]+",?)+\s*)\]\s*\.(?:into_iter|iter|map)\b[^;]{0,120}?\bvar(?:_os)?\b',
    r'for name in \[((?:\s*"[A-Z][A-Z0-9_]+",?)+\s*)\]',
    r'const (?:IF_MISSING|NAMES)\b[^=]*=\s*\[([^\]]*)\]',
]


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


def rust_sources():
    """The Rust sources of the programs, without tests, as (path, text)."""
    for crate in ("tui/src", "gui/src"):
        for path in sorted((ROOT / crate).rglob("*.rs")):
            name = path.relative_to(ROOT).as_posix()
            if re.search(r"(^|/|_)(tests?|hostile\w*|toolchains)(\.rs$|/)", name):
                continue
            # A module of tests ends the file.
            text = re.split(r"^#\[cfg\((?:all\()?test\b[^\n]*\n(?:pub )?mod \w+ \{", path.read_text(encoding="utf-8"), flags=re.M)[0]
            yield name, re.sub(r"^\s*//.*$", "", text, flags=re.M)


def variables():
    """Each variable that the sources read, with one file that does."""
    found = {}

    def add(name, path):
        found.setdefault(name, path)

    for path, text in rust_sources():
        for pattern in RUST_READS + [RUST_NAMES]:
            for name in re.findall(pattern, text):
                add(name, path)
        for pattern in RUST_LISTS:
            for listed in re.findall(pattern, text):
                for name in re.findall(r'"([A-Z][A-Z0-9_]+)"', listed):
                    add(name, path)
    for path in sorted((ROOT / "engine/src/main").rglob("*.scala")):
        text = path.read_text(encoding="utf-8")
        name_of = path.relative_to(ROOT).as_posix()
        for name in re.findall(r'"((?:CHENNAI_[A-Z0-9_]+)|[A-Z]+_HOME|LOCALAPPDATA|XDG_[A-Z_]+)"', text):
            add(name, name_of)
    for path in sorted((ROOT / "wrapper/nodejs/packages").rglob("*.js")):
        if "node_modules" in path.parts:
            continue
        for name in re.findall(r"\b(?:process\.)?env\.([A-Za-z_]\w*)", path.read_text(encoding="utf-8")):
            add(name, path.relative_to(ROOT).as_posix())
    return found


def body(text, start):
    """What stands between the braces of the item that `start` finds."""
    match = re.search(start, text, re.M)
    if not match:
        sys.exit(f"ci/check_settings.py: no `{start}` in the sources")
    depth, at = 1, text.index("{", match.start()) + 1
    begin = at
    while depth:
        depth += {"{": 1, "}": -1}.get(text[at], 0)
        at += 1
    return text[begin:at - 1]


def fields(text, struct):
    inside = body(text, rf"^(?:pub )?struct {struct}\b")
    return re.findall(r"^\s*(?:pub(?:\([^)]*\))? )?([a-z_][a-z0-9_]*):", inside, re.M)


def keys():
    """The keys of config.toml and gui.json, as (key, file that reads it)."""
    config = read("tui/src/config.rs")
    found = [(key, "config.toml") for struct in ("FileConfig", "LimitsTable") for key in fields(config, struct)]
    # What other places take from the config file of the user.
    for path, text in rust_sources():
        if "config_path()" in text:
            found += [(key, "config.toml") for key in re.findall(r'\b(?:table|doc)\.get\("(\w+)"\)', text)]
    found += [(key, "gui.json") for key in fields(read("gui/src/state/settings.rs"), "Settings")]
    return found


def options():
    """Every option, as (command, name)."""
    found = []

    def scan(command, text):
        # `#[arg(...)]`, more attributes or comments, then the field.
        for attribute, field in re.findall(
            r"#\[arg\(((?:[^()\[\]]|\((?:[^()]|\([^()]*\))*\)|\[[^\]]*\])*)\)\]\s*(?:(?://[^\n]*|#\[[^\n]*\])\s*)*(?:pub )?(\w+):",
            text,
        ):
            if not re.search(r"\blong\b", attribute):
                continue
            named = re.search(r'\blong\s*=\s*"([^"]+)"', attribute)
            found.append((command, named.group(1) if named else field.replace("_", "-")))

    args = read("tui/src/cli/args.rs").split("#[cfg(test)]")[0]
    scan("chennai", body(args, r"^pub struct Args\b"))
    scan("chennai-gui", body(read("gui/src/args.rs"), r"^pub struct Args\b"))

    def variants(enum, prefix):
        inside = body(args, rf"^pub enum {enum}\b")
        # A variant starts at an indentation of four, with its attributes above it.
        starts = list(re.finditer(r"^    ([A-Z]\w*)\b", inside, re.M))
        previous = 0
        for index, start in enumerate(starts):
            above = inside[previous:start.start()]
            end = starts[index + 1].start() if index + 1 < len(starts) else len(inside)
            renamed = re.findall(r'#\[command\([^\]]*\bname\s*=\s*"([^"]+)"', above)
            name = renamed[-1] if renamed else re.sub(r"(?<!^)(?=[A-Z])", "-", start.group(1)).lower()
            yield prefix + name, inside[start.end():end]
            previous = start.end()

    for command, text in variants("CliCommand", ""):
        scan(command, text)
    for command, text in variants("SetupCommand", "setup "):
        scan(command, text)
    for command, _ in [("session", None)]:
        scan(command, body(args, r"^pub enum SessionCommand\b"))
        scan(command, body(args, r"^pub struct RemovalOptions\b"))
    scan("triage", body(args, r"^pub enum TriageCommand\b"))
    # Each command of `chennai memory` with many options has a type of its own.
    for item in re.findall(r"^pub (?:enum|struct) Memory\w+", args, re.M):
        scan("memory", body(args, rf"^{item}\b"))
    scan("threat-model", body(args, r"^pub enum ThreatModelCommand\b"))
    return found


def named(name, text):
    return re.search(rf"(?<![\w-]){re.escape(name)}(?![\w-])", text) is not None


def main():
    missing, count = [], 0
    reference = read(REFERENCE)
    # The first cell of each row of the tables of the reference.
    rows = {word for cell in re.findall(r"^\|([^|\n]*)\|", reference, re.M) for word in re.findall(r"`([^`]+)`", cell)}
    for key, file in keys():
        count += 1
        if key not in rows and key not in EXCEPTIONS:
            missing.append(f"{REFERENCE}: no table row for the key `{key}` of {file}")
    quoted = " ".join(re.findall(r"`([^`\n]+)`", reference))
    for name, path in sorted(variables().items()):
        count += 1
        if not named(name, quoted) and name not in EXCEPTIONS:
            missing.append(f"{REFERENCE}: the variable {name}, read in {path}, is not named")
    for command, name in options():
        if command in EXCEPTIONS or f"--{name}" in EXCEPTIONS:
            continue
        count += 1
        pages = PAGES.get(command)
        if pages is None:
            missing.append(f"ci/check_settings.py: no page is listed for the command `{command}`")
            continue
        if name in SHARED:
            pages = pages + [REFERENCE]
        if not any((ROOT / page).is_file() and named(f"--{name}", read(page)) for page in pages):
            where = command if command.startswith("chennai") else f"chennai {command}"
            missing.append(f"{' or '.join(pages)}: the option --{name} of {where} is not named")
    print("\n".join(dict.fromkeys(missing)) or f"{count} settings checked")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
