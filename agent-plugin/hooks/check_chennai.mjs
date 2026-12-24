// SessionStart hook: say so when chennai is missing or older than this plugin.
//
// It runs `chennai --version` and nothing else, and it never installs anything. A version that
// cannot be read is accepted, because a wrapper script may print something else. It needs Node.js,
// which chennai is installed with.

import { spawnSync } from "node:child_process";
import { accessSync, constants, readFileSync, statSync } from "node:fs";
import { delimiter, isAbsolute, join } from "node:path";
import { fileURLToPath } from "node:url";

const MANIFEST = fileURLToPath(new URL("../.claude-plugin/plugin.json", import.meta.url));
const INSTALL = "Install it with: npm install -g @appthreat/chennai";
const IS_WINDOWS = process.platform === "win32";

function numbers(text) {
  const match = /(\d+)\.(\d+)\.(\d+)/.exec(text ?? "");
  return match ? match.slice(1).map(Number) : null;
}

function isOlder(found, wanted) {
  const at = found.findIndex((n, i) => n !== wanted[i]);
  return at !== -1 && found[at] < wanted[at];
}

/** The chennai of an absolute directory of PATH, so that one in the project is never started. */
function findChennai() {
  const names = IS_WINDOWS ? ["chennai.exe", "chennai.cmd"] : ["chennai"];
  for (const dir of (process.env.PATH ?? "").split(delimiter).filter(isAbsolute)) {
    for (const name of names) {
      const file = join(dir, name);
      try {
        accessSync(file, constants.X_OK);
        if (statSync(file).isFile()) return file;
      } catch {}
    }
  }
  return null;
}

function versionOf(file) {
  const options = { encoding: "utf8", timeout: 5000, windowsHide: true };
  if (!file.endsWith(".cmd")) return spawnSync(file, ["--version"], options).stdout;
  // Only cmd.exe can start a batch file, and it looks into the current directory first by default.
  const env = { ...process.env, NoDefaultCurrentDirectoryInExePath: "1" };
  return spawnSync(`"${file}" --version`, { ...options, env, shell: true }).stdout;
}

function warning() {
  const file = findChennai();
  if (!file) return `The chennai plugin needs the chennai command, which is not on PATH. ${INSTALL}`;
  const wanted = numbers(JSON.parse(readFileSync(MANIFEST, "utf8")).version);
  const found = numbers(versionOf(file));
  if (found && wanted && isOlder(found, wanted)) {
    return `chennai ${found.join(".")} is older than its plugin, so some skills will not work. ${INSTALL}`;
  }
  return null;
}

const message = warning();
if (message) console.log(JSON.stringify({ systemMessage: message }));
