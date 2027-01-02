"""Reads the list of files of a package."""

import re


def parse_files(text: str) -> list:
    """Returns the files that are listed in `text`."""
    lines = text.split("\n")
    count = re.fullmatch(r"folders ([0-9]{1,10})", lines[0])
    if not count:
        raise ValueError("not a package list")
    size = int(count[1])
    if size > len(lines) - 1:
        raise ValueError("the list of folders ends early")
    folders = lines[1 : size + 1]
    files = []
    at = size + 1
    while at < len(lines):
        kind, _, rest = lines[at].partition(" ")
        at += 1
        if kind == "file":
            index, _, name = rest.partition(" ")
            if not re.fullmatch("[0-9]{1,9}", index) or int(index) >= size:
                raise ValueError(f"there is no folder {index!r}")
            files.append(f"{folders[int(index)]}/{name}")
        elif kind == "next":
            # Only forward, so that it ends.
            if not re.fullmatch("[0-9]{1,9}", rest) or int(rest) < at:
                raise ValueError(f"{rest!r} is no line after this one")
            at = int(rest)
        elif kind == "owner":
            if not re.fullmatch("[a-z]+", rest):
                raise ValueError(f"{rest!r} is no name")
        elif kind:
            raise ValueError(f"the kind {kind!r} is unknown")
    return files
