#!/usr/bin/env python3
"""A keychain of its own for the signing identity of a release, on a runner that is kept.

    python3 -I scripts/signing_keychain.py setup FOLDER
    python3 -I scripts/signing_keychain.py cleanup FOLDER

`setup` reads MACOS_CERTIFICATE_P12 (base64), MACOS_CERTIFICATE_PASSWORD, MACOS_SIGN_IDENTITY and,
for notarization, APPLE_API_KEY_P8, APPLE_API_KEY_ID and APPLE_API_ISSUER. It writes `identity`,
`notarize` to GITHUB_OUTPUT and APPLE_API_KEY_PATH to GITHUB_ENV. Without the certificate it does
nothing but say so. `cleanup` removes the keychain and the key, and puts back the list of keychains
that the user had. It is safe to run at any time, also twice.

No password is on a command line: the commands that take one are read by `security -i`.
"""

import base64
import os
import pathlib
import re
import secrets
import shutil
import subprocess
import sys

CERTIFICATE = ("MACOS_CERTIFICATE_P12", "MACOS_CERTIFICATE_PASSWORD", "MACOS_SIGN_IDENTITY")
NOTARY = ("APPLE_API_KEY_P8", "APPLE_API_KEY_ID", "APPLE_API_ISSUER")
KEYCHAIN = "signing.keychain-db"
SAVED = "keychains"


def run(command, input=None):
    """Run a tool and return what it did. The tests replace this."""
    return subprocess.run(command, input=input, capture_output=True, text=True)


def quoted(word):
    """`word` as `security -i` reads it."""
    escaped = word.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def security(*words, secret=False):
    """One command of `security`. One with a password in it goes through standard input."""
    if secret:
        done = run(["security", "-i"], " ".join(quoted(word) for word in words) + "\n")
    else:
        done = run(["security", *words])
    if done.returncode:
        # What the tool said is kept back when it was given a password, which it might repeat.
        said = "" if secret else f": {done.stderr.strip()}"
        sys.exit(f"signing_keychain: security {words[0]} failed with status {done.returncode}{said}")
    return done.stdout


def user_keychains():
    return re.findall(r'^\s*"(.*)"\s*$', security("list-keychains", "-d", "user"), re.MULTILINE)


def private(file, data):
    with os.fdopen(os.open(file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as out:
        out.write(data)


def tell(variable, line):
    """Add `line` to the file that GitHub Actions names, when there is one."""
    if os.environ.get(variable):
        with open(os.environ[variable], "a", encoding="utf-8") as out:
            out.write(line + "\n")


def setup(folder):
    given = {name: os.environ.get(name, "") for name in CERTIFICATE + NOTARY}
    if not all(given[name] for name in CERTIFICATE):
        print(f"not signed: {', '.join(n for n in CERTIFICATE if not given[n])} is not set")
        return
    cleanup(folder)
    folder.mkdir(mode=0o700, parents=True)
    # Saved before anything is changed, so that cleanup can put it back after any failure.
    before = user_keychains()
    private(folder / SAVED, "\n".join(before).encode())
    keychain = str(folder / KEYCHAIN)
    password = secrets.token_hex(24)
    security("create-keychain", "-p", password, keychain, secret=True)
    security("set-keychain-settings", "-lut", "7200", keychain)
    security("unlock-keychain", "-p", password, keychain, secret=True)
    certificate = folder / "certificate.p12"
    private(certificate, base64.b64decode(given["MACOS_CERTIFICATE_P12"]))
    try:
        security("import", str(certificate), "-k", keychain, "-P", given["MACOS_CERTIFICATE_PASSWORD"],
                 "-T", "/usr/bin/codesign", secret=True)
    finally:
        certificate.unlink()
    security("set-key-partition-list", "-S", "apple-tool:,apple:", "-s", "-k", password, keychain, secret=True)
    security("list-keychains", "-d", "user", "-s", keychain, *before)
    tell("GITHUB_OUTPUT", f"identity={given['MACOS_SIGN_IDENTITY']}")
    if all(given[name] for name in NOTARY):
        key = folder / "notary.p8"
        private(key, given["APPLE_API_KEY_P8"].encode())
        tell("GITHUB_ENV", f"APPLE_API_KEY_PATH={key}")
        tell("GITHUB_OUTPUT", "notarize=true")
    else:
        print(f"signed but not notarized: {', '.join(n for n in NOTARY if not given[n])} is not set")


def cleanup(folder):
    if not folder.is_dir():
        return
    saved = folder / SAVED
    if saved.is_file():
        before = [line for line in saved.read_text().splitlines() if line]
        if before:
            security("list-keychains", "-d", "user", "-s", *before)
    if (folder / KEYCHAIN).exists():
        run(["security", "delete-keychain", str(folder / KEYCHAIN)])
    shutil.rmtree(folder)


def main(words):
    if len(words) != 2 or words[0] not in ("setup", "cleanup"):
        sys.exit(__doc__)
    {"setup": setup, "cleanup": cleanup}[words[0]](pathlib.Path(words[1]).resolve())


if __name__ == "__main__":
    main(sys.argv[1:])
