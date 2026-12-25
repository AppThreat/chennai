#!/usr/bin/env python3
"""Pack a release build of chennai-gui with its licences, and write the checksum of the archive.

    python3 scripts/package_gui.py --target x86_64-unknown-linux-gnu --name chennai-gui-linux-amd64

It writes NAME.tar.gz (NAME.zip for Windows) and NAME.tar.gz.sha256 into the current folder. For
macOS the program is inside chennai.app, where `chennai gui` finds it. The application is not
signed.
"""

import argparse
import hashlib
import pathlib
import plistlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent


def version():
    manifest = (ROOT / "gui" / "Cargo.toml").read_text(encoding="utf-8")
    return re.search(r'^version = "([^"]+)"', manifest, re.MULTILINE)[1]


def lay_out(folder, binary, target):
    """Put the files of the archive into `folder`."""
    notices = folder / "NOTICES.txt"
    command = [sys.executable, "-I", str(ROOT / "scripts" / "notices.py"), "--target", target, "--output", str(notices)]
    subprocess.run(command, check=True)
    if "apple" not in target:
        shutil.copy(binary, folder / binary.name)
        return
    contents = folder / "chennai.app" / "Contents"
    (contents / "MacOS").mkdir(parents=True)
    (contents / "Resources").mkdir()
    shutil.copy(binary, contents / "MacOS" / "chennai-gui")
    shutil.copy(notices, contents / "Resources" / "NOTICES.txt")
    information = {
        "CFBundleDevelopmentRegion": "en",
        "CFBundleDisplayName": "chennai",
        "CFBundleExecutable": "chennai-gui",
        "CFBundleIdentifier": "com.appthreat.chennai",
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": "chennai",
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": version(),
        "CFBundleVersion": version(),
        "LSMinimumSystemVersion": "11.0",
        "NSHighResolutionCapable": True,
    }
    with open(contents / "Info.plist", "wb") as out:
        plistlib.dump(information, out)


def pack(folder, name, windows):
    files = sorted(p for p in folder.rglob("*") if p.is_file())
    if windows:
        archive = pathlib.Path(f"{name}.zip")
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as out:
            for file in files:
                out.write(file, file.relative_to(folder).as_posix())
        return archive

    def plain(entry):
        entry.uid = entry.gid = 0
        entry.uname = entry.gname = ""
        program = entry.name.rsplit("/", 1)[-1] == "chennai-gui"
        entry.mode = 0o755 if entry.isdir() or program else 0o644
        return entry

    archive = pathlib.Path(f"{name}.tar.gz")
    with tarfile.open(archive, "w:gz") as out:
        for entry in sorted(folder.iterdir()):
            out.add(entry, entry.name, filter=plain)
    return archive


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--target", required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--binary", type=pathlib.Path, help="the program, else that of gui/target/TARGET/release")
    args = parser.parse_args()
    windows = "windows" in args.target
    built = ROOT / "gui" / "target" / args.target / "release" / ("chennai-gui.exe" if windows else "chennai-gui")
    binary = args.binary or built
    if not binary.is_file():
        sys.exit(f"package_gui: there is no {binary}")
    with tempfile.TemporaryDirectory() as folder:
        lay_out(pathlib.Path(folder), binary, args.target)
        archive = pack(pathlib.Path(folder), args.name, windows)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    pathlib.Path(f"{archive}.sha256").write_text(f"{digest}  {archive}\n", encoding="ascii", newline="\n")
    print(f"{archive}: {archive.stat().st_size // 1024} KiB, sha256 {digest}")


if __name__ == "__main__":
    main()
