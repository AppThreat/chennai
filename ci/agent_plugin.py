#!/usr/bin/env python3
"""Write and check the manifests of the coding-agent plugin in agent-plugin/.

Every client reads its own manifest file. They are all written from the values here and the version
in tui/Cargo.toml, so they cannot disagree.

    python3 ci/agent_plugin.py                    write the manifests
    python3 ci/agent_plugin.py --check            fail when a manifest or a skill is wrong
    python3 ci/agent_plugin.py --check --chennai PATH
                                                  also check commands and tool names with a binary
"""

import argparse
import json
import re
import shlex
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLUGIN = ROOT / "agent-plugin"
NAME = "chennai"
MARKETPLACE = "chennai-plugins"
DESCRIPTION = (
    "Chennai for coding agents: explore how a program works, hunt for security weaknesses, and have "
    "every claim checked by an analyzer before it is reported."
)
AUTHOR = {"name": "Team AppThreat", "email": "cloud@appthreat.com", "url": "https://github.com/AppThreat"}
REPOSITORY = "https://github.com/AppThreat/chennai"
KEYWORDS = ["chennai", "appthreat", "security", "code-analysis", "data-flow", "sast", "audit", "cbom"]
MCP = {"mcpServers": {NAME: {"command": "chennai", "args": ["mcp"]}}}


def manifests():
    cargo = (ROOT / "tui/Cargo.toml").read_text(encoding="utf-8")
    version = re.search(r'^version = "([^"]+)"', cargo, re.MULTILINE).group(1)
    shared = {
        "description": DESCRIPTION,
        "version": version,
        "author": AUTHOR,
        "homepage": REPOSITORY,
        "repository": REPOSITORY,
        "keywords": KEYWORDS,
    }
    short_author = {"name": AUTHOR["name"], "email": AUTHOR["email"]}
    entry = {k: v for k, v in shared.items() if k not in ("version", "author")}
    return {
        "agent-plugin/.claude-plugin/plugin.json": {"name": NAME, **shared},
        # The Agent Plugins format, which Codex and Cursor read. Codex would take hooks/hooks.json by
        # default, and the hook is for Claude Code and ZCode.
        "agent-plugin/plugin.json": {
            "$schema": "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json",
            "name": NAME,
            **shared,
            "extensions": {"com.openai": {"hooks": []}},
        },
        "agent-plugin/.zcode-plugin/plugin.json": {
            "name": NAME,
            **{k: v for k, v in shared.items() if k != "keywords"},
            "skills": "./skills",
            "hooks": "./hooks/hooks.json",
            "mcpServers": "./.mcp.json",
        },
        "agent-plugin/gemini-extension.json": {
            "name": NAME,
            "version": version,
            "description": DESCRIPTION,
            **MCP,
        },
        "agent-plugin/.mcp.json": MCP,
        "agent-plugin/mcp.json": MCP,
        ".claude-plugin/marketplace.json": {
            "name": MARKETPLACE,
            "description": "AppThreat chennai plugin for Claude Code",
            "owner": AUTHOR,
            "plugins": [{"name": NAME, "source": "./agent-plugin", "category": "security", **entry}],
        },
        ".agents/plugins/marketplace.json": {
            "name": MARKETPLACE,
            "interface": {"displayName": "Chennai"},
            "plugins": [
                {
                    "name": NAME,
                    "source": {"source": "local", "path": "./agent-plugin"},
                    "policy": {"installation": "AVAILABLE", "authentication": "ON_INSTALL"},
                    "category": "Developer Tools",
                }
            ],
        },
        ".cursor-plugin/marketplace.json": {
            "name": MARKETPLACE,
            "owner": short_author,
            "metadata": {"description": DESCRIPTION, "version": version},
            "plugins": [
                {
                    "name": NAME,
                    "source": "agent-plugin",
                    "version": version,
                    "author": short_author,
                    "category": "security",
                    **entry,
                }
            ],
        },
    }


def render(value):
    return json.dumps(value, indent=2, ensure_ascii=False) + "\n"


def frontmatter(text):
    """The keys of a front matter in which every value is on one line.

    Some clients read it with a strict YAML parser, so a value with a colon or a hash has to be quoted.
    """
    match = re.match(r"---\n(.*?)\n---\n", text, re.DOTALL)
    if not match:
        raise ValueError("no front matter")
    values = {}
    for line in match.group(1).splitlines():
        key, separator, value = line.partition(": ")
        if not separator or key in values or not re.fullmatch(r"[A-Za-z_-]+", key):
            raise ValueError(f"cannot read the front matter line {line[:60]!r}")
        if value.startswith('"'):
            value = json.loads(value)
        elif ": " in value or " #" in value or value[0] in "'[{&*!|>%@`":
            raise ValueError(f"the value of {key} needs double quotes")
        values[key] = value
    return values


def check_texts():
    problems = []
    skills = sorted((PLUGIN / "skills").iterdir())
    documents = [(skill / "SKILL.md", skill.name) for skill in skills]
    documents += [(agent, agent.stem) for agent in sorted((PLUGIN / "agents").glob("*.md"))]
    for path, name in documents:
        try:
            values = frontmatter(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            problems.append(f"{path}: {error}")
            continue
        if values.get("name") != name or not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", name):
            problems.append(f"{path}: the name does not match")
        if not 40 <= len(values.get("description", "")) <= 1024:
            problems.append(f"{path}: the description has to have 40 to 1024 characters")
    for path in PLUGIN.rglob("*.md"):
        text = path.read_text(encoding="utf-8")
        for target in re.findall(r"\]\((\.{0,2}/?[^)#:\s]+)\)", text):
            if not (path.parent / target).exists():
                problems.append(f"{path}: {target} does not exist")
    return problems


def commands():
    """The chennai commands in the shell blocks of the plugin's documents."""
    for path in sorted(PLUGIN.rglob("*.md")):
        for block in re.findall(r"^ *```bash\n(.*?)^ *```", path.read_text(encoding="utf-8"), re.DOTALL | re.MULTILINE):
            for line in block.splitlines():
                if line.strip().startswith("chennai "):
                    yield path, shlex.split(line.strip())[1:]


def check_binary(binary):
    problems = []
    found = 0
    for path, arguments in commands():
        found += 1
        # Options are read from left to right, so --help is reached only when the others are known.
        result = subprocess.run([binary, *arguments, "--help"], capture_output=True, text=True, timeout=30, check=False)
        if result.returncode != 0:
            problems.append(f"{path}: chennai {' '.join(arguments)}: {result.stderr.strip().splitlines()[0]}")
    if not found:
        problems.append("no command was found to check")

    request = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\n"
    listed = subprocess.run([binary, "mcp", "--allow-exploits", "--allow-fuzz"], input=request, capture_output=True, text=True, timeout=30, check=True)
    tools = {tool["name"]: tool["inputSchema"]["properties"] for tool in json.loads(listed.stdout)["result"]["tools"]}
    known = set(tools) | {key for properties in tools.values() for key in properties}
    prefix = f"mcp__plugin_{NAME}_{NAME}__"
    for path in PLUGIN.rglob("*.md"):
        text = path.read_text(encoding="utf-8")
        for name in re.findall(rf"{prefix}(\w+)", text):
            if name not in tools:
                problems.append(f"{path}: there is no tool {name}")
        # A name in backticks with an underscore is a tool or an argument, or one of these words.
        for name in re.findall(r"`([a-z]+(?:_[a-z]+)+)`", text):
            words = {"dead_code", "test_code", "trusted_input", "out_of_scope", "not_assessed"}
            words |= {"pull_request_target", "workflow_run", "owner_id"}
            if name not in known | words:
                problems.append(f"{path}: {name} is not a tool or an argument")
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--chennai", metavar="PATH")
    options = parser.parse_args()
    problems = []
    for name, value in manifests().items():
        path = ROOT / name
        if not options.check:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(render(value), encoding="utf-8")
        elif not path.is_file() or path.read_bytes() != render(value).encode():
            problems.append(f"{path} is not up to date; run python3 ci/agent_plugin.py")
    if options.check:
        problems += check_texts()
    if options.chennai:
        problems += check_binary(options.chennai)
    for problem in problems:
        print(problem.replace(f"{ROOT}/", ""), file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
