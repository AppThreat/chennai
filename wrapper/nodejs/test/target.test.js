import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { mismatch, programTarget } from "../scripts/target.mjs";

function header(fill) {
  const bytes = Buffer.alloc(512);
  fill(bytes);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "chennai-target-"));
  const file = path.join(dir, "program");
  fs.writeFileSync(file, bytes);
  try {
    return programTarget(file);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const elf = (cpu, loader = "") => header((b) => {
  b.writeUInt32BE(0x7f454c46, 0);
  b.writeUInt16LE(cpu, 18);
  b.write(loader, 128);
});
const mach = (cpu) => header((b) => {
  b.writeUInt32LE(0xfeedfacf, 0);
  b.writeUInt32LE(cpu, 4);
});
const windows = (cpu) => header((b) => {
  b.write("MZ", 0);
  b.writeUInt32LE(128, 60);
  b.writeUInt16LE(cpu, 132);
});

describe("the program of a package", () => {
  const intelMac = { os: ["darwin"], cpu: ["x64"] };
  const armMusl = { os: ["linux"], cpu: ["arm64"], libc: ["musl"] };
  const armWindows = { os: ["win32"], cpu: ["arm64"] };

  it("runs where the package is installed", () => {
    assert.equal(mismatch(intelMac, mach(0x01000007)), null);
    assert.equal(mismatch(armMusl, elf(183)), null);
    assert.equal(mismatch(armWindows, windows(0x8664)), null);
    assert.equal(mismatch(armWindows, windows(0xaa64)), null);
    assert.equal(mismatch({}, elf(62)), null);
  });

  it("is refused when it is for another machine", () => {
    assert.match(mismatch(intelMac, mach(0x0100000c)), /darwin on arm64/);
    assert.match(mismatch(armMusl, elf(62)), /linux on x64/);
    assert.equal(mismatch(armMusl, elf(183, "/lib/ld-linux-aarch64.so.1")), "it needs glibc");
    assert.match(mismatch({ os: ["win32"], cpu: ["x64"] }, windows(0xaa64)), /win32 on arm64/);
    assert.equal(mismatch(intelMac, header(() => {})), "it is not a program");
  });
});
