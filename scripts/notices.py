#!/usr/bin/env python3
"""Write the licences of what is linked into chennai-gui: chennai, the fonts, the themes, Rune and every crate.

    python3 scripts/notices.py --target x86_64-unknown-linux-gnu --output NOTICES.txt

The crates come from `cargo metadata`, without those that only build or test the program. It fails
when a crate or a font has no licence, or one that is not in ALLOWED, so that a new dependency is
looked at before it is released.
"""

import argparse
import hashlib
import json
import pathlib
import re
import subprocess
import sys

# Licences that let a binary be passed on with their text beside it.
ALLOWED = {
    "0BSD", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "BSL-1.0", "CC0-1.0", "CDLA-Permissive-2.0",
    "ISC", "MIT", "MIT-0", "OFL-1.1", "Unicode-3.0", "Unicode-DFS-2016", "Unlicense", "WTFPL", "Zlib",
    "Apache-2.0 WITH LLVM-exception",
}

# For a crate that says it is MIT and ships no text of it.
MIT = """Permission is hereby granted, free of charge, to any person obtaining a copy of this software and
associated documentation files (the "Software"), to deal in the Software without restriction,
including without limitation the rights to use, copy, modify, merge, publish, distribute,
sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or
substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT
NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
"""

NAMES = re.compile(r"^(licen[sc]e|copying|unlicense|notice|ofl|third_party_notices)", re.IGNORECASE)
NOT_TEXT = {".rs", ".toml", ".json", ".ttf", ".png"}


def allowed(expression):
    """Whether an SPDX expression can be met with the licences of ALLOWED."""
    words = re.findall(r"\(|\)|/|[^\s()/]+", expression)
    at = 0

    def take():
        nonlocal at
        at += 1
        return words[at - 1]

    def either():
        ok = both()
        while at < len(words) and words[at] in ("OR", "/"):
            take()
            ok = both() or ok
        return ok

    def both():
        ok = one()
        while at < len(words) and words[at] == "AND":
            take()
            ok = one() and ok
        return ok

    def one():
        word = take()
        if word == "(":
            ok = either()
            take()
            return ok
        if at < len(words) and words[at] == "WITH":
            take()
            word = f"{word} WITH {take()}"
        return word in ALLOWED

    try:
        return either() and at == len(words)
    except IndexError:
        return False


def metadata(manifest, target):
    command = ["cargo", "metadata", "--format-version", "1", "--locked", "--manifest-path", str(manifest)]
    if target:
        command += ["--filter-platform", target]
    return json.loads(subprocess.run(command, check=True, capture_output=True, encoding="utf-8").stdout)


def linked(data):
    """The packages that are linked into the program or generate code of it."""
    nodes = {node["id"]: node for node in data["resolve"]["nodes"]}
    seen, pending = set(), [data["resolve"]["root"]]
    while pending:
        package = pending.pop()
        if package in seen:
            continue
        seen.add(package)
        for dependency in nodes[package]["deps"]:
            if any(kind["kind"] is None for kind in dependency["dep_kinds"]):
                pending.append(dependency["pkg"])
    packages = {package["id"]: package for package in data["packages"]}
    return sorted((packages[i] for i in seen), key=lambda p: (p["name"], p["version"]))


def texts(package):
    """The licence files of a package, and for one from git those of its repository."""
    folder = pathlib.Path(package["manifest_path"]).parent
    found = [p for p in folder.rglob("*") if NAMES.match(p.name)]
    if (package["source"] or "").startswith("git+"):
        for above in folder.parents:
            found += [p for p in above.iterdir() if NAMES.match(p.name)]
            if (above / ".git").exists() or (above / ".cargo-ok").exists():
                break
    if package.get("license_file"):
        found.append(folder / package["license_file"])
    return sorted({p for p in found if p.is_file() and p.suffix.lower() not in NOT_TEXT})


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--target", help="the triple that the program is built for")
    parser.add_argument("--output", required=True, type=pathlib.Path)
    args = parser.parse_args()
    root = pathlib.Path(__file__).resolve().parent.parent

    problems = []
    listed = []
    # Each text once, with what it belongs to.
    bodies = {}

    def add(owner, title, text):
        text = text.replace("\r\n", "\n").strip()
        key = hashlib.sha256(text.encode()).hexdigest()
        bodies.setdefault(key, (title, text, []))[2].append(owner)

    add("chennai", "LICENSE", (root / "LICENSE").read_text(encoding="utf-8"))

    fonts = sorted((root / "gui" / "assets").glob("*.ttf"))
    for font in fonts:
        family = font.stem.split("-")[0]
        licence = font.with_name(f"{family}-LICENSE.txt")
        if not licence.is_file():
            problems.append(f"the font {font.name} has no {licence.name}")
            continue
        text = licence.read_text(encoding="utf-8")
        if "SIL OPEN FONT LICENSE" not in text.upper():
            problems.append(f"{licence.name} is not the SIL Open Font License")
        add(f"font {font.name}", licence.name, text)

    themes = sorted((root / "gui" / "assets" / "themes").glob("*-LICENSE.txt"))
    for licence in themes:
        add(f"themes of {licence.name.removesuffix('-LICENSE.txt')}", licence.name, licence.read_text(encoding="utf-8"))
    if not themes:
        problems.append("the built-in themes have no licence texts")

    for package in linked(metadata(root / "gui" / "Cargo.toml", args.target)):
        name = f"{package['name']} {package['version']}"
        # The crates of this repository have its licence.
        if package["source"] is None:
            continue
        expression = package["license"]
        files = texts(package)
        if not expression and not files:
            problems.append(f"{name} has no licence")
            continue
        if not expression or not allowed(expression):
            problems.append(f"{name} has a licence that is not allowed: {expression or 'only a file'}")
            continue
        listed.append(f"{name}: {expression}")
        for file in files:
            add(name, file.name, file.read_text(encoding="utf-8", errors="replace"))
        if not any(not f.name.lower().startswith(("notice", "third_party")) for f in files):
            if "MIT" not in re.split(r"[\s()/]+", expression):
                problems.append(f"{name} ({expression}) ships no text of its licence")
                continue
            authors = ", ".join(package["authors"]) or f"the authors of {package['name']}"
            add(name, "MIT", f"Copyright (c) {authors}\n\n{MIT}")

    if problems:
        sys.exit("\n".join(f"notices: {p}" for p in problems))

    rule = "=" * 78
    out = ["Licences of chennai-gui and of what is built into it.", "", *listed]
    for title, text, owners in bodies.values():
        out += ["", rule, f"{title}, for: {', '.join(owners)}", rule, "", text]
    args.output.write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"{args.output}: {len(listed)} crates, {len(fonts)} fonts, {len(themes)} licences of themes, {len(bodies)} texts")


if __name__ == "__main__":
    main()
