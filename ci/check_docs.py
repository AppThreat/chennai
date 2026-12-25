#!/usr/bin/env python3
"""Check the relative links, pictures and anchors of the Markdown files of the repository.

Needs no network: links with a scheme are not looked at, except links to the files of this
repository on github.com, which are checked like relative ones. Anchors are the ones GitHub
gives to headings, and explicit `<a id>` or `<a name>` anchors.

    python3 ci/check_docs.py
"""
import html
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent
REPOSITORY = re.compile(r"^https://github\.com/AppThreat/chennai(?:/(?:blob|tree)/main/([^#]*))?(#.*)?$", re.I)
LINK = re.compile(r"!?\[(?:[^\[\]]|\[[^\[\]]*\])*\]\(\s*<?([^()\s>]*(?:\([^()]*\)[^()\s>]*)*)>?(?:\s+\"[^\"]*\")?\s*\)")
HTML_LINK = re.compile(r"""<(?:a|img|source)\b[^>]*?\b(?:href|src|srcset)=["']([^"']+)["']""", re.I)
ANCHOR = re.compile(r"""<a\b[^>]*?\b(?:id|name)=["']([^"']+)["']""", re.I)
FENCE = re.compile(r"^\s{0,3}(```+|~~~+)")


def lines_outside_code(text):
    fence = None
    for number, line in enumerate(text.splitlines(), 1):
        mark = FENCE.match(line)
        if fence:
            if mark and mark.group(1).startswith(fence):
                fence = None
        elif mark:
            fence = mark.group(1)
        else:
            yield number, line


def slug(heading):
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", heading)
    text = html.unescape(re.sub(r"<[^>]+>", "", text)).replace("`", "")
    return re.sub(r"[^\w\- ]", "", text.strip().lower()).replace(" ", "-")


def anchors(path):
    found, seen = set(), {}
    for _, line in lines_outside_code(path.read_text(encoding="utf-8")):
        found.update(ANCHOR.findall(line))
        heading = re.match(r"^#{1,6}\s+(.*?)(?:\s+#+)?\s*$", line)
        if heading:
            name = slug(heading.group(1))
            count = seen.get(name, 0)
            seen[name] = count + 1
            found.add(f"{name}-{count}" if count else name)
    return found


def documents():
    listed = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "-z", "--cached", "--others", "--exclude-standard", "*.md"],
        check=True, capture_output=True,
    ).stdout.decode()
    for name in filter(None, listed.split("\0")):
        path = ROOT / name
        # Sample projects and test data are input of programs, not documentation.
        if path.is_file() and not re.search(r"(^|/)(fixtures[^/]*|corpus|testdata)/", name):
            yield path


def check(path, target, known):
    """What is wrong with one link of a document, or None."""
    inside = REPOSITORY.match(target)
    if inside:
        base, target = ROOT, (inside.group(1) or "README.md") + (inside.group(2) or "")
    elif re.match(r"^[a-z][a-z0-9+.-]*:|^//", target, re.I):
        return None
    else:
        base = path.parent
    file, _, anchor = target.partition("#")
    file = unquote(file.split("?")[0])
    if not file:
        found = path
    else:
        found = (ROOT / file.lstrip("/") if file.startswith("/") else base / file).resolve()
    if not found.is_relative_to(ROOT):
        return "leaves the repository"
    if not found.exists():
        return "no such file"
    if anchor and found.suffix == ".md":
        if found not in known:
            known[found] = anchors(found)
        if unquote(anchor) not in known[found]:
            return "no such anchor"
    return None


def main():
    known, broken, count = {}, [], 0
    for path in documents():
        for number, line in lines_outside_code(path.read_text(encoding="utf-8")):
            line = re.sub(r"`[^`]*`", "``", line)
            for target in LINK.findall(line) + HTML_LINK.findall(line):
                count += 1
                problem = check(path, target, known)
                if problem:
                    broken.append(f"{path.relative_to(ROOT)}:{number}: {target}: {problem}")
    print("\n".join(broken) or f"{count} links checked")
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main())
