#!/usr/bin/env python3
"""Pack a release build of chennai-gui with its licences, and write the checksum of the archive.

    python3 scripts/package_gui.py --target x86_64-unknown-linux-gnu --name chennai-gui-linux-amd64

It writes NAME.tar.gz (NAME.zip for Windows) and NAME.tar.gz.sha256 into the current folder. For
macOS the program is inside chennai.app, where `chennai gui` finds it, and --cli and --engine put
chennai and the native chennai-engine beside it. --image also writes NAME.dmg. The app gets an ad
hoc signature, or with --identity one of a Developer ID that --notarize sends to Apple. See
docs/signing.md.
"""

import argparse
import hashlib
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
# `python3 -I` leaves the folder of the script out of the path.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import macos_bundle  # noqa: E402
import macos_sign  # noqa: E402


def version():
    manifest = (ROOT / "gui" / "Cargo.toml").read_text(encoding="utf-8")
    return re.search(r'^version = "([^"]+)"', manifest, re.MULTILINE)[1]


def write_notices(to, target):
    command = [sys.executable, "-I", str(ROOT / "scripts" / "notices.py"), "--target", target, "--output", str(to)]
    subprocess.run(command, check=True)


def build_time():
    """When what is packed was committed, or SOURCE_DATE_EPOCH, for the times of the files."""
    given = os.environ.get("SOURCE_DATE_EPOCH")
    if given:
        return int(given)
    done = subprocess.run(["git", "-C", str(ROOT), "log", "-1", "--format=%ct"], capture_output=True, text=True)
    return int(done.stdout) if done.returncode == 0 and done.stdout.strip() else None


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
        program = entry.name.rsplit("/", 1)[-1] == "chennai-gui" or "/Contents/MacOS/" in entry.name
        entry.mode = 0o755 if entry.isdir() or program else 0o644
        return entry

    archive = pathlib.Path(f"{name}.tar.gz")
    with tarfile.open(archive, "w:gz") as out:
        for entry in sorted(folder.iterdir()):
            out.add(entry, entry.name, filter=plain)
    return archive


def checksum(file):
    digest = hashlib.sha256(file.read_bytes()).hexdigest()
    pathlib.Path(f"{file}.sha256").write_text(f"{digest}  {file.name}\n", encoding="ascii", newline="\n")
    print(f"{file}: {file.stat().st_size // 1024} KiB, sha256 {digest}")


def package_macos(args, binary, folder):
    """chennai.app signed, then the archive and the disk image of it."""
    signed_in = macos_sign.credentials(args.keychain_profile) if args.notarize else None
    notices = folder / "NOTICES.txt"
    write_notices(notices, args.target)
    given = {macos_bundle.GUI: binary, macos_bundle.CLI: args.cli, macos_bundle.ENGINE: args.engine}
    programs = {name: file for name, file in given.items() if file}
    missing = [name for name, file in given.items() if not file]
    if missing:
        print(f"package_gui: chennai.app holds no {' and no '.join(missing)}, which it looks for elsewhere")
    application = macos_bundle.lay_out(folder, args.target, version(), programs, notices)
    macos_sign.sign(application, args.identity)
    print(f"chennai.app is signed {'by ' + args.identity if args.identity else 'ad hoc'}")
    if signed_in:
        macos_sign.notarize_app(application, signed_in)
    macos_sign.assess(application, "execute")
    if not args.no_archive:
        checksum(pack(folder, args.name, False))
    if args.image:
        image = pathlib.Path(f"{args.name}.dmg").resolve()
        macos_sign.image(application, notices, image, args.identity, build_time())
        if signed_in:
            macos_sign.submit(image, signed_in)
            macos_sign.staple(image)
        macos_sign.assess(image, "open")
        checksum(pathlib.Path(image.name))


def parse(words=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--target", required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--binary", type=pathlib.Path, help="the program, else that of gui/target/TARGET/release")
    macos = parser.add_argument_group("macOS")
    macos.add_argument("--cli", type=pathlib.Path, help="the chennai to put into chennai.app")
    macos.add_argument("--engine", type=pathlib.Path, help="the native chennai-engine to put into chennai.app")
    macos.add_argument("--image", action="store_true", help="also write NAME.dmg")
    macos.add_argument("--no-archive", action="store_true", help="write no NAME.tar.gz")
    macos.add_argument("--identity", help="the Developer ID Application identity to sign with")
    macos.add_argument("--notarize", action="store_true", help="have Apple notarize, and staple the tickets")
    macos.add_argument("--keychain-profile", help="credentials of notarytool store-credentials, else "
                       + ", ".join(macos_sign.KEY_VARIABLES))
    args = parser.parse_args(words)
    given = [args.cli, args.engine, args.image, args.no_archive, args.identity, args.notarize]
    if "apple" not in args.target and any(given):
        parser.error("these options are for macOS")
    if args.notarize and not args.identity:
        parser.error("--notarize wants --identity, because Apple notarizes no ad hoc signature")
    if args.no_archive and not args.image:
        parser.error("--no-archive without --image leaves nothing to write")
    return args


def main(words=None):
    args = parse(words)
    windows = "windows" in args.target
    built = ROOT / "gui" / "target" / args.target / "release" / ("chennai-gui.exe" if windows else "chennai-gui")
    binary = args.binary or built
    for file in (binary, args.cli, args.engine):
        if file and not file.is_file():
            sys.exit(f"package_gui: there is no {file}")
    with tempfile.TemporaryDirectory() as folder:
        folder = pathlib.Path(folder)
        if "apple" in args.target:
            package_macos(args, binary, folder)
            return
        write_notices(folder / "NOTICES.txt", args.target)
        shutil.copy(binary, folder / binary.name)
        checksum(pack(folder, args.name, windows))


if __name__ == "__main__":
    main()
