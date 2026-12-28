"""chennai.app: its files, its Info.plist and its icon. Used by package_gui.py."""

import pathlib
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
IDENTIFIER = "com.appthreat.chennai"
# The programs in Contents/MacOS, the one that macOS starts first.
GUI, CLI, ENGINE = "chennai-gui", "chennai", "chennai-engine"
ARCHITECTURES = {"aarch64-apple-darwin": "arm64", "x86_64-apple-darwin": "x86_64"}

# What macOS asks a person when the app first reaches for one of these.
USAGE = {
    "NSDesktopFolderUsageDescription": "chennai reads the projects on your Desktop that you open in it.",
    "NSDocumentsFolderUsageDescription": "chennai reads the projects in your Documents folder that you open in it.",
    "NSDownloadsFolderUsageDescription": "chennai reads the projects in your Downloads folder that you open in it.",
    "NSRemovableVolumesUsageDescription": "chennai reads the projects on removable disks that you open in it.",
    "NSNetworkVolumesUsageDescription": "chennai reads the projects on network volumes that you open in it.",
    "NSAppleEventsUsageDescription": "chennai asks Ghostty to open a window or a split for your editor "
    "or for chennai in the terminal.",
}


def run(command, **options):
    """Run a tool of macOS and return what it did. The tests replace this."""
    return subprocess.run([str(word) for word in command], capture_output=True, text=True, **options)


def must(command, what):
    """Run a tool that has to succeed. The message does not repeat the command line."""
    done = run(command)
    if done.returncode:
        sys.exit(f"package_gui: {what} failed: {(done.stderr or done.stdout).strip()}")
    return done.stdout


def parts(version):
    return tuple(int(word) for word in version.split("."))


def minimum_system(program, target):
    """The oldest macOS that `program` says it runs on. It also has to be built for `target`."""
    name = pathlib.Path(program).name
    architectures = must(["lipo", "-archs", program], f"reading the architecture of {name}").split()
    wanted = ARCHITECTURES[target]
    if wanted not in architectures:
        sys.exit(f"package_gui: {name} is built for {' '.join(architectures)}, not for {wanted}")
    shown = must(["vtool", "-arch", wanted, "-show-build", program], f"reading the build version of {name}")
    # LC_BUILD_VERSION says "minos", the older LC_VERSION_MIN_MACOSX says "version".
    found = re.search(r"^\s*minos\s+([\d.]+)", shown, re.MULTILINE) or re.search(
        r"LC_VERSION_MIN_MACOSX.*?^\s*version\s+([\d.]+)", shown, re.MULTILINE | re.DOTALL
    )
    if not found:
        sys.exit(f"package_gui: {name} does not say which macOS it needs")
    return found[1]


def information(version, minimum):
    """The Info.plist of the application."""
    return {
        "CFBundleDevelopmentRegion": "en",
        "CFBundleDisplayName": "chennai",
        "CFBundleExecutable": GUI,
        "CFBundleIconFile": "chennai",
        "CFBundleIdentifier": IDENTIFIER,
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": "chennai",
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": version,
        "CFBundleVersion": version,
        "LSApplicationCategoryType": "public.app-category.developer-tools",
        "LSMinimumSystemVersion": minimum,
        "NSHighResolutionCapable": True,
        "NSHumanReadableCopyright": "Copyright (c) 2025 AppThreat",
        # Folders can be dropped on the icon and opened with "Open With". The Finder stays the
        # program that opens a folder.
        "CFBundleDocumentTypes": [
            {
                "CFBundleTypeName": "Folder",
                "CFBundleTypeRole": "Viewer",
                "LSHandlerRank": "Alternate",
                "LSItemContentTypes": ["public.folder"],
            }
        ],
        **USAGE,
    }


def icon(to):
    """Make the .icns from the PNG files that are kept, so that no renderer is needed."""
    pictures = ROOT / "gui" / "assets" / "icon"
    with tempfile.TemporaryDirectory() as folder:
        set_folder = pathlib.Path(folder) / "chennai.iconset"
        set_folder.mkdir()
        for points in (16, 32, 128, 256, 512):
            shutil.copy(pictures / f"icon-{points}.png", set_folder / f"icon_{points}x{points}.png")
            shutil.copy(pictures / f"icon-{points * 2}.png", set_folder / f"icon_{points}x{points}@2x.png")
        must(["iconutil", "--convert", "icns", "--output", to, set_folder], "making the icon")


def lay_out(folder, target, version, programs, notices):
    """Make `folder`/chennai.app from the programs, a dict of the names above to files."""
    application = folder / "chennai.app"
    contents = application / "Contents"
    (contents / "MacOS").mkdir(parents=True)
    (contents / "Resources").mkdir()
    minimum = []
    for name, file in programs.items():
        minimum.append(minimum_system(file, target))
        shutil.copy(file, contents / "MacOS" / name)
        (contents / "MacOS" / name).chmod(0o755)
    shutil.copy(notices, contents / "Resources" / "NOTICES.txt")
    shutil.copy(ROOT / "LICENSE", contents / "Resources" / "LICENSE")
    icon(contents / "Resources" / "chennai.icns")
    with open(contents / "Info.plist", "wb") as out:
        # The app needs what the most demanding of its programs needs.
        plistlib.dump(information(version, max(minimum, key=parts)), out)
    return application
