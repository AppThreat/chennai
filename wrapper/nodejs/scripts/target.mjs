// Which machine a program is made for, so that a package cannot get the one of another.

import fs from "node:fs";

/** The system and processor that a program is made for, read from its header. */
export function programTarget(file) {
  const bytes = fs.readFileSync(file).subarray(0, 4096);
  if (bytes.length < 64) return null;
  if (bytes.readUInt32BE(0) === 0x7f454c46) {
    const cpu = { 62: "x64", 183: "arm64" }[bytes.readUInt16LE(18)];
    // A program for glibc names its loader.
    return { os: "linux", cpu, libc: bytes.includes("ld-linux") ? "glibc" : undefined };
  }
  if (bytes.readUInt32LE(0) === 0xfeedfacf) {
    const cpu = { 0x01000007: "x64", 0x0100000c: "arm64" }[bytes.readUInt32LE(4)];
    return { os: "darwin", cpu };
  }
  if (bytes.toString("latin1", 0, 2) === "MZ") {
    const at = bytes.readUInt32LE(60);
    if (at + 6 > bytes.length) return null;
    const cpu = { 0x8664: "x64", 0xaa64: "arm64" }[bytes.readUInt16LE(at + 4)];
    return { os: "win32", cpu };
  }
  return null;
}

/** Why a program does not run where a package is installed, or null. */
export function mismatch(pkg, target) {
  if (!pkg.os || !pkg.cpu) return null;
  if (!target) return "it is not a program";
  // Windows on arm64 runs programs for x64.
  const cpus = pkg.os.includes("win32") ? [...pkg.cpu, "x64"] : pkg.cpu;
  if (pkg.libc?.includes("musl") && target.libc === "glibc") return "it needs glibc";
  if (pkg.os.includes(target.os) && cpus.includes(target.cpu)) return null;
  return `it is for ${target.os} on ${target.cpu ?? "another processor"}`;
}
