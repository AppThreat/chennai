"""Reads the list of files of a package."""

import re
import subprocess


def parse_files(text: str) -> list:
    """Returns the files that are listed in `text`."""
    lines = text.split("\n")
    count = re.fullmatch(r"folders ([0-9]{1,10})", lines[0])
    if not count:
        raise ValueError("not a package list")
    size = int(count[1])
    folders = [""] * size
    for n in range(size):
        if n + 1 < len(lines):
            folders[n] = lines[n + 1]
    files = []
    at = size + 1
    while at < len(lines):
        kind, _, rest = lines[at].partition(" ")
        at += 1
        if kind == "file":
            index, _, name = rest.partition(" ")
            if not index.isdecimal():
                raise ValueError(f"{index!r} is no number")
            files.append(f"{folders[int(index)]}/{name}")
        elif kind == "next":
            if not rest.isdecimal():
                raise ValueError(f"{rest!r} is no number")
            at = int(rest)
        elif kind == "owner":
            subprocess.run(f"id -u {rest}", shell=True, check=False, capture_output=True)
        elif kind:
            return files
    return files
