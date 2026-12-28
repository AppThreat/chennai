"""Signing, notarization and the disk image of chennai.app. Used by package_gui.py.

Nothing here prints a command line: those of notarytool name the key and the account.
"""

import json
import os
import pathlib
import shutil
import sys
import tempfile

import macos_bundle as bundle

ENTITLEMENTS = bundle.ROOT / "gui" / "macos" / "chennai-gui.entitlements"
KEY_VARIABLES = ("APPLE_API_KEY_PATH", "APPLE_API_KEY_ID", "APPLE_API_ISSUER")


def sign_command(path, identity, identifier=None, entitlements=None):
    """The codesign command for one file or bundle. Without an identity the signature is ad hoc."""
    command = ["codesign", "--force", "--sign", identity or "-"]
    if identity:
        command += ["--options", "runtime", "--timestamp"]
        if entitlements:
            command += ["--entitlements", entitlements]
    if identifier:
        command += ["--identifier", identifier]
    return command + [path]


def sign(application, identity):
    """Sign inside out: each program, then the bundle. Never with --deep."""
    inside = application / "Contents" / "MacOS"
    for name, identifier in ((bundle.ENGINE, "engine"), (bundle.CLI, "cli")):
        if (inside / name).is_file():
            command = sign_command(inside / name, identity, f"{bundle.IDENTIFIER}.{identifier}")
            bundle.must(command, f"signing {name}")
    for path in (inside / bundle.GUI, application):
        command = sign_command(path, identity, bundle.IDENTIFIER, ENTITLEMENTS)
        bundle.must(command, f"signing {path.name}")
    bundle.must(["codesign", "--verify", "--strict", "--verbose=2", application], "verifying the signature")


def assess(path, kind):
    """Print what Gatekeeper says. It refuses whatever is not notarized, which is not a failure here."""
    command = ["spctl", "--assess", "--verbose=4", "--type", kind]
    if kind == "open":
        command += ["--context", "context:primary-signature"]
    done = bundle.run(command + [path])
    words = " ".join((done.stderr or done.stdout).split())
    print(f"Gatekeeper on {pathlib.Path(path).name}: {words or f'status {done.returncode}'}")


def credentials(profile, environment=os.environ):
    """The arguments that sign in to the notary service."""
    if profile:
        return ["--keychain-profile", profile]
    missing = [name for name in KEY_VARIABLES if not environment.get(name)]
    if missing:
        sys.exit(f"package_gui: --notarize wants --keychain-profile or {', '.join(missing)}")
    path, key, issuer = (environment[name] for name in KEY_VARIABLES)
    return ["--key", path, "--key-id", key, "--issuer", issuer]


def submit(path, signed_in):
    """Send `path` to the notary service and wait. On a refusal its log is printed."""
    command = ["xcrun", "notarytool", "submit", path, "--wait", "--output-format", "json"]
    done = bundle.run(command + signed_in)
    try:
        answer = json.loads(done.stdout)
    except ValueError:
        answer = {}
    # notarytool can leave with 0 for a submission that was refused, so the status decides.
    if done.returncode == 0 and answer.get("status") == "Accepted":
        print(f"notarized {pathlib.Path(path).name}: submission {answer.get('id')}")
        return
    print((done.stderr or done.stdout).strip(), file=sys.stderr)
    if answer.get("id"):
        log = bundle.run(["xcrun", "notarytool", "log", answer["id"], *signed_in])
        print((log.stdout or log.stderr).strip(), file=sys.stderr)
    sys.exit(f"package_gui: {pathlib.Path(path).name} was not notarized: {answer.get('status', 'no answer')}")


def staple(path):
    name = pathlib.Path(path).name
    bundle.must(["xcrun", "stapler", "staple", path], f"stapling the ticket to {name}")
    bundle.must(["xcrun", "stapler", "validate", path], f"validating the ticket of {name}")


def notarize_app(application, signed_in):
    """A bundle is sent as a zip, and the ticket is stapled to the bundle itself."""
    with tempfile.TemporaryDirectory() as folder:
        packed = pathlib.Path(folder) / "chennai.zip"
        bundle.must(["ditto", "-c", "-k", "--keepParent", application, packed], "packing the app")
        submit(packed, signed_in)
    staple(application)


def set_times(folder, moment):
    """One time for every file, so that two builds of the same input differ as little as they can."""
    for path in [folder, *folder.rglob("*")]:
        if not path.is_symlink():
            os.utime(path, (moment, moment))


def image(application, notices, out, identity, moment):
    """A compressed disk image with the app, a link to /Applications and the notices."""
    with tempfile.TemporaryDirectory() as folder:
        stage = pathlib.Path(folder) / "chennai"
        stage.mkdir()
        shutil.copytree(application, stage / "chennai.app", symlinks=True)
        shutil.copy(notices, stage / "NOTICES.txt")
        shutil.copy(bundle.ROOT / "LICENSE", stage / "LICENSE")
        os.symlink("/Applications", stage / "Applications")
        if moment is not None:
            set_times(stage, moment)
        command = ["hdiutil", "create", "-ov", "-volname", "chennai", "-fs", "HFS+", "-format", "UDZO"]
        command += ["-imagekey", "zlib-level=9", "-srcfolder", stage, out]
        # On a busy machine hdiutil fails with "Resource busy" now and then.
        for attempt in (1, 2, 3):
            done = bundle.run(command)
            if done.returncode == 0:
                break
            if attempt == 3:
                sys.exit(f"package_gui: making the disk image failed: {done.stderr.strip()}")
    if identity:
        bundle.must(["codesign", "--force", "--sign", identity, "--timestamp", out], "signing the disk image")
    bundle.must(["hdiutil", "verify", out], "verifying the disk image")
