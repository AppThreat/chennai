#!/usr/bin/env python3
"""SessionStart hook: say so when chennai is missing or older than this plugin.

It runs `chennai --version` and nothing else, and it never installs anything. A version that
cannot be read is accepted, because a wrapper script may print something else.
"""

import json
import os
import re
import shutil
import subprocess
import sys

MANIFEST = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".claude-plugin", "plugin.json")
INSTALL = "Install it with: npm install -g @appthreat/chennai"


def numbers(text):
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", text or "")
    return tuple(int(n) for n in match.groups()) if match else None


def warning():
    binary = shutil.which("chennai")
    if not binary:
        return f"The chennai plugin needs the chennai command, which is not on PATH. {INSTALL}"
    with open(MANIFEST, encoding="utf-8") as manifest:
        wanted = numbers(json.load(manifest)["version"])
    try:
        result = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=5, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    found = numbers(result.stdout)
    if found and wanted and found < wanted:
        version = ".".join(map(str, found))
        return f"chennai {version} is older than its plugin, so some skills will not work. {INSTALL}"
    return None


if __name__ == "__main__":
    message = warning()
    if message:
        print(json.dumps({"systemMessage": message}))
    sys.exit(0)
