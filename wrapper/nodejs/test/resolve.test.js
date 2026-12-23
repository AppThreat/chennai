import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { resolveChennaiProvider, getLinuxLibc } from "../packages/chennai/resolve.js";

describe("resolveChennaiProvider", () => {
  it("resolves darwin arm64 to native", () => {
    const r = resolveChennaiProvider({ platform: "darwin", arch: "arm64" });
    assert.equal(r.preferredPkg, "@appthreat/chennai-darwin-arm64");
    assert.equal(r.kind, "native");
  });

  it("resolves darwin x64 to jar fallback", () => {
    const r = resolveChennaiProvider({ platform: "darwin", arch: "x64" });
    assert.equal(r.preferredPkg, "@appthreat/chennai-darwin-amd64");
    assert.equal(r.kind, "jar");
  });

  it("resolves linux x64 glibc to native", () => {
    const r = resolveChennaiProvider({ platform: "linux", arch: "x64", libc: "glibc" });
    assert.equal(r.preferredPkg, "@appthreat/chennai-linux-amd64");
    assert.equal(r.kind, "native");
  });

  it("resolves linux x64 musl to native musl", () => {
    const r = resolveChennaiProvider({ platform: "linux", arch: "x64", libc: "musl" });
    assert.equal(r.preferredPkg, "@appthreat/chennai-linux-amd64-musl");
    assert.equal(r.kind, "native");
  });

  it("resolves linux arm64 glibc to native", () => {
    const r = resolveChennaiProvider({ platform: "linux", arch: "arm64", libc: "glibc" });
    assert.equal(r.preferredPkg, "@appthreat/chennai-linux-arm64");
    assert.equal(r.kind, "native");
  });

  it("resolves linux arm64 musl to jar fallback", () => {
    const r = resolveChennaiProvider({ platform: "linux", arch: "arm64", libc: "musl" });
    assert.equal(r.preferredPkg, "@appthreat/chennai-linux-arm64-musl");
    assert.equal(r.kind, "jar");
  });

  it("resolves win32 x64 to native", () => {
    const r = resolveChennaiProvider({ platform: "win32", arch: "x64" });
    assert.equal(r.preferredPkg, "@appthreat/chennai-windows-amd64");
    assert.equal(r.kind, "native");
  });

  it("resolves win32 arm64 to jar fallback", () => {
    const r = resolveChennaiProvider({ platform: "win32", arch: "arm64" });
    assert.equal(r.preferredPkg, "@appthreat/chennai-windows-arm64");
    assert.equal(r.kind, "jar");
  });

  it("resolves unknown platform to jar fallback", () => {
    const r = resolveChennaiProvider({ platform: "freebsd", arch: "x64" });
    assert.equal(r.preferredPkg, "@appthreat/chennai-jar");
    assert.equal(r.kind, "jar");
  });
});

describe("locateChennaiBinary", () => {
  it("finds the batch file of the Java engine on Windows", async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "chennai-resolve-"));
    try {
      const scope = path.join(root, "node_modules", "@appthreat");
      const own = path.join(scope, "chennai");
      const other = path.join(scope, "chennai-windows-arm64");
      fs.mkdirSync(own, { recursive: true });
      fs.mkdirSync(path.join(other, "bin"), { recursive: true });
      fs.mkdirSync(path.join(other, "plugins", "bin"), { recursive: true });
      fs.copyFileSync(new URL("../packages/chennai/resolve.js", import.meta.url), path.join(own, "resolve.js"));
      fs.writeFileSync(path.join(own, "package.json"), '{"type":"module","version":"2.0.0"}');
      fs.writeFileSync(path.join(other, "bin", "chennai.exe"), "x");
      for (const file of ["chennai-engine", "chennai-engine.bat"]) {
        fs.writeFileSync(path.join(other, "plugins", "bin", file), "x");
      }
      const { locateChennaiBinary } = await import(pathToFileURL(path.join(own, "resolve.js")).href);
      const found = locateChennaiBinary({ platform: "win32", arch: "arm64" });
      assert.equal(path.basename(found.enginePath), "chennai-engine.bat");
      assert.equal(path.basename(found.binPath), "chennai.exe");
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("package names", () => {
  it("every provider is a package that is published with this one", () => {
    const own = JSON.parse(fs.readFileSync(new URL("../packages/chennai/package.json", import.meta.url), "utf8"));
    for (const platform of ["darwin", "linux", "win32"]) {
      for (const arch of ["x64", "arm64"]) {
        for (const libc of platform === "linux" ? ["glibc", "musl"] : [undefined]) {
          const { preferredPkg } = resolveChennaiProvider({ platform, arch, libc });
          assert.ok(own.optionalDependencies[preferredPkg], preferredPkg);
        }
      }
    }
  });
});
