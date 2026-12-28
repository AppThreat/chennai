"""Tests of package_gui.py, macos_bundle.py, macos_sign.py and signing_keychain.py. The tools of
macOS are replaced, so that they run on any system and sign nothing.

    python3 -I -m unittest discover -s scripts
"""

import base64
import contextlib
import io
import json
import os
import pathlib
import plistlib
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import macos_bundle
import macos_sign
import package_gui
import signing_keychain


def done(stdout="", stderr="", code=0):
    return subprocess.CompletedProcess([], code, stdout, stderr)


class Tools:
    """What stands in for lipo, vtool, iconutil, codesign, spctl, ditto, hdiutil and notarytool."""

    def __init__(self, notary="Accepted", minimum=None):
        self.commands = []
        self.notary = notary
        self.minimum = minimum or {}

    def __call__(self, command, **_):
        words = [str(word) for word in command]
        self.commands.append(words)
        tool = words[1] if words[0] == "xcrun" else words[0]
        if tool == "lipo":
            return done("arm64\n")
        if tool == "vtool":
            minimum = self.minimum.get(pathlib.Path(words[-1]).name, "11.0")
            return done(f"      cmd LC_BUILD_VERSION\n platform MACOS\n    minos {minimum}\n      sdk 26.2\n")
        if tool == "iconutil":
            pictures = sorted(p.name for p in pathlib.Path(words[-1]).iterdir())
            pathlib.Path(words[words.index("--output") + 1]).write_text("\n".join(pictures))
        if tool == "hdiutil" and words[1] == "create":
            stage = pathlib.Path(words[words.index("-srcfolder") + 1])
            self.image = sorted(p.relative_to(stage).as_posix() for p in stage.rglob("*"))
            pathlib.Path(words[-1]).write_bytes(b"image")
        if tool == "notarytool" and words[2] == "submit":
            return done(json.dumps({"id": "1234", "status": self.notary}))
        if tool == "notarytool":
            return done("the log: a binary is not signed")
        if tool == "spctl":
            return done(stderr="rejected\nsource=Unnotarized Developer ID\n", code=3)
        return done()

    def of(self, tool):
        return [c for c in self.commands if tool in c[:2]]


class Packaging(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = pathlib.Path(folder.name)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.folder)
        for name in ("gui", "cli", "engine"):
            (self.folder / name).write_text(name)
        notices = lambda to, target: pathlib.Path(to).write_text("notices")
        patched = mock.patch.object(package_gui, "write_notices", notices)
        patched.start()
        self.addCleanup(patched.stop)

    def package(self, *extra, tools=None):
        tools = tools or Tools()
        words = ["--target", "aarch64-apple-darwin", "--name", "app", "--binary", "gui", *extra]
        out = io.StringIO()
        with mock.patch.object(macos_bundle, "run", tools), contextlib.redirect_stdout(out):
            with contextlib.redirect_stderr(out):
                try:
                    package_gui.main(words)
                finally:
                    self.printed = out.getvalue()
        return tools

    def read(self, name):
        with tarfile.open(self.folder / "app.tar.gz") as archive:
            return archive.extractfile(f"chennai.app/Contents/{name}").read()

    def test_the_whole_bundle(self):
        tools = self.package("--cli", "cli", "--engine", "engine", tools=Tools(minimum={"engine": "15.0"}))
        with tarfile.open(self.folder / "app.tar.gz") as archive:
            modes = {entry.name: entry.mode for entry in archive if entry.isfile()}
        for program in ("chennai-gui", "chennai", "chennai-engine"):
            self.assertEqual(modes[f"chennai.app/Contents/MacOS/{program}"], 0o755)
        self.assertIn("chennai.app/Contents/Resources/LICENSE", modes)
        plist = plistlib.loads(self.read("Info.plist"))
        self.assertEqual(plist["CFBundleIdentifier"], "com.appthreat.chennai")
        self.assertEqual(plist["LSApplicationCategoryType"], "public.app-category.developer-tools")
        # The newest of what the three programs need.
        self.assertEqual(plist["LSMinimumSystemVersion"], "15.0")
        documents = plist["CFBundleDocumentTypes"][0]
        self.assertEqual((documents["CFBundleTypeRole"], documents["LSHandlerRank"]), ("Viewer", "Alternate"))
        self.assertEqual(documents["LSItemContentTypes"], ["public.folder"])
        self.assertIn("NSAppleEventsUsageDescription", plist)
        icons = self.read("Resources/chennai.icns").decode().split()
        self.assertEqual(len(icons), 10)
        self.assertEqual(plist["CFBundleIconFile"], "chennai")
        digest, name = (self.folder / "app.tar.gz.sha256").read_text().split()
        self.assertEqual((len(digest), name), (64, "app.tar.gz"))
        signed = [c for c in tools.of("codesign") if "--sign" in c]
        self.assertEqual([pathlib.Path(c[-1]).name for c in signed],
                         ["chennai-engine", "chennai", "chennai-gui", "chennai.app"])
        for command in signed:
            self.assertEqual(command[command.index("--sign") + 1], "-")
            self.assertNotIn("--options", command)
            self.assertNotIn("--deep", command)
        self.assertEqual(tools.of("notarytool"), [])
        self.assertIn("signed ad hoc", self.printed)
        self.assertIn("Gatekeeper on chennai.app: rejected", self.printed)

    def test_without_the_other_programs_it_says_so(self):
        self.package()
        self.assertIn("holds no chennai and no chennai-engine", self.printed)

    def test_a_program_of_another_architecture_is_refused(self):
        with self.assertRaisesRegex(SystemExit, "is built for arm64, not for x86_64"):
            self.package("--target", "x86_64-apple-darwin")

    def test_a_release_is_signed_notarized_and_stapled(self):
        tools = self.package("--cli", "cli", "--engine", "engine", "--image", "--identity", "Developer ID: A",
                             "--notarize", "--keychain-profile", "chennai")
        signed = [c for c in tools.of("codesign") if "--sign" in c]
        self.assertEqual([pathlib.Path(c[-1]).name for c in signed],
                         ["chennai-engine", "chennai", "chennai-gui", "chennai.app", "app.dmg"])
        for command in signed:
            self.assertIn("--timestamp", command)
            self.assertNotIn("--deep", command)
        entitled = [pathlib.Path(c[-1]).name for c in signed if "--entitlements" in c]
        self.assertEqual(entitled, ["chennai-gui", "chennai.app"])
        steps = [(c[1], c[2], pathlib.Path(c[3]).name) for c in tools.commands if c[0] == "xcrun"]
        self.assertEqual(steps, [
            ("notarytool", "submit", "chennai.zip"), ("stapler", "staple", "chennai.app"),
            ("stapler", "validate", "chennai.app"), ("notarytool", "submit", "app.dmg"),
            ("stapler", "staple", "app.dmg"), ("stapler", "validate", "app.dmg"),
        ])
        self.assertEqual(tools.image[0], "Applications")
        self.assertIn("chennai.app/Contents/MacOS/chennai-engine", tools.image)
        self.assertIn("NOTICES.txt", tools.image)
        self.assertTrue((self.folder / "app.dmg.sha256").is_file())

    def test_a_refusal_prints_the_log_and_fails(self):
        environment = {"APPLE_API_KEY_PATH": "/k.p8", "APPLE_API_KEY_ID": "ID", "APPLE_API_ISSUER": "issuer-secret"}
        tools = Tools(notary="Invalid")
        with mock.patch.dict(os.environ, environment), self.assertRaisesRegex(SystemExit, "not notarized: Invalid"):
            self.package("--identity", "A", "--notarize", tools=tools)
        self.assertIn("the log: a binary is not signed", self.printed)
        self.assertNotIn("issuer-secret", self.printed)
        self.assertEqual(tools.of("stapler"), [])

    def test_notarizing_wants_an_identity_and_credentials(self):
        with self.assertRaises(SystemExit):
            self.package("--notarize")
        with self.assertRaisesRegex(SystemExit, "APPLE_API_KEY_ID"):
            macos_sign.credentials(None, {"APPLE_API_KEY_PATH": "p"})

    def test_the_options_of_macos_are_for_macos(self):
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            package_gui.parse(["--target", "x86_64-unknown-linux-gnu", "--name", "n", "--image"])


class Keychain(unittest.TestCase):
    secrets = {
        "MACOS_CERTIFICATE_P12": base64.b64encode(b"certificate").decode(),
        "MACOS_CERTIFICATE_PASSWORD": 'pass"word',
        "MACOS_SIGN_IDENTITY": "Developer ID Application: A",
        "APPLE_API_KEY_P8": "key",
        "APPLE_API_KEY_ID": "ID",
        "APPLE_API_ISSUER": "issuer",
    }

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = pathlib.Path(folder.name) / "signing"
        self.commands, self.typed = [], []

    def tool(self, command, input=None):
        self.commands.append(command)
        self.typed.append(input or "")
        if command[1:2] == ["list-keychains"] and "-s" not in command:
            return done('    "/Users/a/Library/Keychains/login.keychain-db"\n')
        return done()

    def run_with(self, environment, word):
        out = io.StringIO()
        with mock.patch.object(signing_keychain, "run", self.tool), mock.patch.dict(os.environ, environment, clear=True):
            with contextlib.redirect_stdout(out):
                signing_keychain.main([word, str(self.folder)])
        return out.getvalue()

    def test_without_secrets_nothing_is_touched(self):
        self.assertIn("not signed", self.run_with({}, "setup"))
        self.run_with({}, "cleanup")
        self.assertEqual(self.commands, [])

    def test_no_password_is_on_a_command_line_and_the_list_is_put_back(self):
        output = self.folder.parent / "output"
        printed = self.run_with({**self.secrets, "GITHUB_OUTPUT": str(output)}, "setup")
        words = [word for command in self.commands for word in command]
        self.assertNotIn('pass"word', words)
        self.assertNotIn('pass"word', printed)
        self.assertTrue(any(r'"pass\"word"' in line for line in self.typed))
        self.assertNotIn("-p", words)
        self.assertFalse((self.folder / "certificate.p12").exists())
        self.assertEqual(output.read_text(), "identity=Developer ID Application: A\nnotarize=true\n")
        self.commands.clear()
        self.run_with({}, "cleanup")
        self.assertEqual(self.commands[0][1:], ["list-keychains", "-d", "user", "-s",
                                                "/Users/a/Library/Keychains/login.keychain-db"])
        self.assertFalse(self.folder.exists())


if __name__ == "__main__":
    unittest.main()
