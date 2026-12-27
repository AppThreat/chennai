// Lets Node.js run the TypeScript of the project at /src as it is, without a build. It finds
// imports that name no extension, reads `paths` of tsconfig.json and loads JSON files. The
// project's own `typescript` package translates the code, so that imports of types alone
// disappear. Without it Node.js removes the types itself.
//   node --experimental-transform-types --import /repro/load-ts.mjs /repro/test.mjs
// A file /repro/stand-in/<package>.js (or .cjs, .mjs) takes the place of that package everywhere.
import fs from "node:fs";
import { createRequire, registerHooks } from "node:module";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = "/src";
const STAND_INS = "/repro/stand-in";
const ENDINGS = ["", ".ts", ".tsx", ".mts", ".cts", ".js", ".mjs", ".cjs", ".json", "/index.ts", "/index.tsx", "/index.js"];

function options() {
  try {
    const text = fs.readFileSync(path.join(ROOT, "tsconfig.json"), "utf8");
    // Comments and trailing commas are allowed there, and `//` and `/*` also stand in texts.
    const plain = text
      .replace(/("(?:\\.|[^"\\])*")|\/\/[^\n]*|\/\*[\s\S]*?\*\//g, (_, quoted) => quoted ?? "")
      .replace(/,(\s*[}\]])/g, "$1");
    return JSON.parse(plain).compilerOptions ?? {};
  } catch {
    return {};
  }
}
const OPTIONS = options();
const ALIASES = Object.entries(OPTIONS.paths ?? {}).map(([name, targets]) => ({
  name: name.replace(/\*$/, ""),
  open: name.endsWith("*"),
  targets: targets.map((t) => path.resolve(ROOT, OPTIONS.baseUrl ?? ".", t.replace(/\*$/, ""))),
}));

const require = createRequire(path.join(ROOT, "package.json"));
function compiler() {
  try {
    return require("typescript");
  } catch {
    return undefined;
  }
}
const TS = compiler();
const COMMONJS = /^commonjs$/i.test(OPTIONS.module ?? "");

/** Whether a file belongs to the project, and not to one of its packages. */
const isOwn = (url) => url?.startsWith("file:") && !url.includes("/node_modules/");

const isFile = (name) => fs.statSync(name, { throwIfNoEntry: false })?.isFile() ?? false;

function find(base) {
  const names = ENDINGS.map((ending) => base + ending);
  // TypeScript writes `./a.js` for `./a.ts`.
  if (/\.[cm]?js$/.test(base)) names.unshift(base.replace(/js$/, "ts"));
  return names.find(isFile);
}

registerHooks({
  resolve(specifier, context, next) {
    if (!/^(\.{0,2}\/|node:|file:)/.test(specifier)) {
      const stand = [".js", ".cjs", ".mjs"].map((e) => path.join(STAND_INS, specifier + e)).find(isFile);
      if (stand) return { url: pathToFileURL(stand).href, shortCircuit: true };
    }
    if (context.parentURL && !isOwn(context.parentURL)) return next(specifier, context);
    const bases = [];
    if (/^\.{0,2}\//.test(specifier)) {
      const from = context.parentURL?.startsWith("file:") ? path.dirname(fileURLToPath(context.parentURL)) : ROOT;
      bases.push(path.resolve(from, specifier));
    } else {
      for (const { name, open, targets } of ALIASES) {
        if (open ? specifier.startsWith(name) : specifier === name) {
          bases.push(...targets.map((target) => path.join(target, specifier.slice(name.length))));
        }
      }
    }
    for (const base of bases) {
      const found = find(base);
      if (found) return { url: pathToFileURL(found).href, shortCircuit: true };
    }
    return next(specifier, context);
  },
  load(url, context, next) {
    if (!isOwn(url)) return next(url, context);
    if (url.endsWith(".json") && context.importAttributes?.type !== "json" && !context.conditions.includes("require")) {
      const text = JSON.stringify(JSON.parse(fs.readFileSync(fileURLToPath(url), "utf8")));
      return { format: "module", source: `export default ${text};`, shortCircuit: true };
    }
    if (TS && /\.[cm]?tsx?$/.test(url)) {
      const { outputText } = TS.transpileModule(fs.readFileSync(fileURLToPath(url), "utf8"), {
        fileName: fileURLToPath(url),
        compilerOptions: {
          module: COMMONJS ? TS.ModuleKind.CommonJS : TS.ModuleKind.ESNext,
          target: TS.ScriptTarget.ES2022,
          jsx: TS.JsxEmit.ReactJSX,
          esModuleInterop: true,
          experimentalDecorators: OPTIONS.experimentalDecorators,
          emitDecoratorMetadata: OPTIONS.emitDecoratorMetadata,
        },
      });
      return { format: COMMONJS ? "commonjs" : "module", source: outputText, shortCircuit: true };
    }
    return next(url, context);
  },
});
