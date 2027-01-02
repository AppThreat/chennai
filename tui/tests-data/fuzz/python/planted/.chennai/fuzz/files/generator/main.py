# Writes valid files and files with one suspected defect each.
import sys
from pathlib import Path

seeds, cases = map(Path, sys.argv[1:3])


def write(path, lines, records=()):
    path.write_text("\n".join(lines) + "\n")
    if records:
        Path(f"{path}.records").write_text("\n".join(records) + "\n")


valid = ["folders 2", "/bin", "/etc", "file 0 ls", "next 5", "file 1 hosts.conf"]
records = ["/bin/ls", "/etc/hosts.conf"]


def changed(at, line):
    return [line if n == at else old for n, old in enumerate(valid)]


write(seeds / "two-folders.txt", valid, records)
write(seeds / "empty.txt", ["folders 0"])
write(cases / "control.txt", valid, records)
write(cases / "folder-missing.txt", changed(3, "file 7 ls"))
write(cases / "next-loop.txt", changed(4, "next 4"))
write(cases / "folders-many.txt", ["folders 99999999"])
write(cases / "kind-unknown.txt", changed(4, "link 0 ls"), records)
write(cases / "owner-command.txt", changed(4, "owner $(chennai-mark)"))
