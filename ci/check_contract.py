#!/usr/bin/env python3
"""Check the copy of the contract of safer-exec that chennai's tests read against a checkout.

Usage: python3 ci/check_contract.py /path/to/safer-exec [--update]

The exit status is 0 when the copy and the folder `contract` of the checkout hold the same files.
With --update the copy is replaced by that of the checkout.
"""

import pathlib
import shutil
import sys

COPY = pathlib.Path(__file__).resolve().parent.parent / "tui" / "tests-data" / "contract"


def files(folder):
    return {p.relative_to(folder).as_posix(): p.read_bytes() for p in folder.rglob("*") if p.is_file()}


def main(arguments):
    update = "--update" in arguments
    paths = [a for a in arguments if a != "--update"]
    if len(paths) != 1:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    source = pathlib.Path(paths[0]) / "contract"
    if not (source / "config.schema.json").is_file():
        print(f"{source} holds no contract", file=sys.stderr)
        return 2
    if update:
        shutil.rmtree(COPY, ignore_errors=True)
        shutil.copytree(source, COPY)
    theirs, ours = files(source), files(COPY)
    different = sorted(name for name in theirs.keys() | ours.keys() if theirs.get(name) != ours.get(name))
    for name in different:
        print(f"differs: {name}")
    if not different:
        print(f"{len(ours)} files of the contract are the same")
    return 1 if different else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
