// Gives inputs to the `fuzz` function of a harness, in Node and with nothing but Node.
//
//   node driver.mjs HARNESS FILE...                              each file once
//   node driver.mjs HARNESS --search CORPUS FAILED SECONDS SEED  inputs that reach new code. The one
//                                                                that is tried is in /tmp/input/
//
// What follows a `~` in the name of a file of CORPUS and FAILED is the name that the reader gets to see.
//
// A harness exports `fuzz(data, path)`, as one for Jazzer.js does. An error that a reader throws is its
// answer to a damaged file. A TypeError, a RangeError and the like are not meant, so they end the
// program, and so does what `watch` sees: a changed prototype, or a command, a file or a host that the
// input named.

import { createRequire, syncBuiltinESMExports } from "node:module";
import { isMainThread, parentPort, Worker, workerData } from "node:worker_threads";
import { pathToFileURL } from "node:url";
import { basename, resolve } from "node:path";

const require = createRequire(import.meta.url);
const fs = require("node:fs");
const { mkdirSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync, writeSync } = fs;

/** A name that is nowhere else. The inputs that are searched have it in paths, commands and addresses. */
const MARK = "chennai-mark";
const MOST = 1 << 20;
const say = (text) => writeSync(2, `${text}\n`);

// ---------------------------------------------------------------------------
// The clock, in a thread of its own, because the other one may hang
// ---------------------------------------------------------------------------

/** Says where the program is when an input takes too long. */
async function clock() {
  const { Session } = await import("node:inspector");
  const { shared, limit, stop } = workerData;
  const now = new Int32Array(shared);
  const session = new Session();
  session.connectToMainThread();
  parentPort.postMessage("ready");
  let [seen, since] = [0, Date.now()];
  setInterval(() => {
    const at = Atomics.load(now, 0);
    if (at !== seen || at === 0) {
      [seen, since] = [at, Date.now()];
      return;
    }
    if (Date.now() - since < limit) return;
    since = Number.POSITIVE_INFINITY;
    const end = (stack) => {
      say(`Still running:\n${stack}`);
      if (stop) process.kill(process.pid, "SIGKILL");
    };
    const late = setTimeout(() => end(""), 1000);
    session.post("Runtime.evaluate", { expression: "new Error().stack" }, (_error, answer) => {
      clearTimeout(late);
      // The first two lines are of this question.
      end(String(answer?.result?.value ?? "").split("\n").slice(2).join("\n"));
    });
  }, 20);
}

async function startClock(limit, stop) {
  const shared = new SharedArrayBuffer(4);
  const worker = new Worker(new URL(import.meta.url), { workerData: { shared, limit, stop } });
  await new Promise((done, fail) => worker.once("message", done).once("error", fail));
  worker.unref();
  const now = new Int32Array(shared);
  let count = 0;
  return { begin: () => Atomics.store(now, 0, (count = (count % 0x7ffffff0) + 1)), end: () => Atomics.store(now, 0, 0) };
}

// ---------------------------------------------------------------------------
// What an input must not do
// ---------------------------------------------------------------------------

class Seen extends Error {
  name = "CHECK FAILED";
}

/** Returns a function that throws when something was seen since it was last called. */
function watch() {
  let seen = null;
  const note = (what) => {
    const found = new Seen(what);
    // What a harness does itself, such as laying out the files of an input, is not done by the project.
    const caller = found.stack.split("\n").find((l) => l.includes("file:///") && !l.includes(import.meta.url));
    if (!caller?.includes("file:///work/target/")) seen ??= found;
  };
  const before = (module, names, look) => {
    for (const name of names) {
      const own = module[name];
      if (typeof own !== "function") continue;
      module[name] = Object.defineProperties(function (...args) {
        try {
          look(name, args);
        } catch {
          // What was given is not what the function takes. It says so itself.
        }
        return new.target ? Reflect.construct(own, args) : Reflect.apply(own, this, args);
      }, Object.getOwnPropertyDescriptors(own));
    }
  };
  const short = (text) => JSON.stringify(String(text).slice(0, 120));

  const shell = (text) => {
    // Inside of single quotes a shell takes everything as it is.
    const open = String(text).replace(/'[^']*'/g, "''");
    if (new RegExp(`(?:^|[;&|\`\\n(])\\s*${MARK}`).test(open)) note(`the input gets a command run by a shell: ${short(text)}`);
  };
  const program = (_name, [file, args, options]) => {
    const list = Array.isArray(args) ? args : [];
    const how = Array.isArray(args) ? options : args;
    if (how?.shell) return shell([file, ...list].join(" "));
    if (basename(String(file)).includes(MARK)) note(`the input names the program that is started: ${short(file)}`);
    const ends = list.indexOf("--");
    const option = (ends < 0 ? list : list.slice(0, ends)).find((a) => String(a).startsWith(`--${MARK}`));
    if (option) note(`the input gives an option to the program ${short(file)}: ${short(option)}`);
  };
  const processes = require("node:child_process");
  before(processes, ["exec", "execSync"], (_name, [text]) => shell(text));
  before(processes, ["spawn", "spawnSync", "execFile", "execFileSync"], program);

  const roots = ["/tmp", "/work/src", "/work/target", process.cwd()];
  const outside = (path) => {
    const at = resolve(path instanceof URL ? path.pathname : String(path));
    return at.includes(MARK) && !roots.some((r) => at === r || at.startsWith(`${r}/`));
  };
  const reads = ["open", "openSync", "readFile", "readFileSync", "readdir", "readdirSync", "createReadStream", "cp", "cpSync", "copyFile", "copyFileSync"];
  const writes = ["writeFile", "writeFileSync", "appendFile", "appendFileSync", "mkdir", "mkdirSync", "rm", "rmSync", "unlink", "unlinkSync", "createWriteStream", "symlink", "symlinkSync"];
  const look = (what) => (name, args) => {
    // What is written is no path.
    const path = args.slice(0, /^(cp|copyFile|symlink)/.test(name) ? 2 : 1).find((a) => (typeof a === "string" || a instanceof URL) && outside(a));
    if (path) note(`the input gets a file outside of the project ${what}: ${short(path)}`);
  };
  for (const module of [fs, fs.promises]) {
    before(module, reads, look("read"));
    before(module, writes, look("changed"));
  }
  const host = (_name, args) => {
    const named = args.find((a) => typeof a === "string") ?? args[0]?.host;
    if (String(named).includes(MARK)) note(`the input names the host that is asked: ${short(named)}`);
  };
  before(require("node:dns"), ["lookup", "resolve", "resolve4", "resolve6"], host);
  before(require("node:net"), ["connect", "createConnection"], host);
  syncBuiltinESMExports();

  const plain = [Object, Array, Function, String, Number, Boolean, RegExp, Map, Set, Promise, Error].map((c) => [c.name, c.prototype]);
  const keys = (of) => Reflect.ownKeys(of);
  const known = plain.map(([, of]) => new Map(keys(of).map((k) => [k, Object.getOwnPropertyDescriptor(of, k)])));
  const prototypes = () => {
    plain.forEach(([name, of], n) => {
      for (const key of keys(of)) {
        const [was, is] = [known[n].get(key), Object.getOwnPropertyDescriptor(of, key)];
        if (was && was.value === is.value && was.get === is.get) continue;
        note(`the input changes ${name}.prototype: ${short(key)}`);
        // So that the next input is judged by itself.
        if (was) Object.defineProperty(of, key, was);
        else delete of[key];
      }
    });
  };
  return () => {
    prototypes();
    const what = seen;
    seen = null;
    if (what) throw what;
  };
}

const sources = new Map();

/** Whether the code itself makes this error, as in `throw new RangeError("too short")`. */
function isMade(error) {
  const frame = String(error.stack).split("\n").find((l) => /^\s+at /.test(l)) ?? "";
  const place = frame.match(/(file:\/\/[^\s)]+|\/[^\s():]+):(\d+):(\d+)\)?$/);
  if (!place) return false;
  const [, file, line, column] = place;
  if (!sources.has(file)) {
    let lines = [];
    try {
      lines = readFileSync(file.startsWith("file:") ? new URL(file) : file, "utf8").split("\n");
    } catch {
      // It is no file, and then the error counts.
    }
    sources.set(file, lines);
  }
  return new RegExp(`^(new\\s+)?${error.constructor.name}\\b`).test((sources.get(file)[line - 1] ?? "").slice(column - 1));
}

/** The write that went past a limit of the container, also where the reader made another error of it. */
function fullDisk(error) {
  for (let at = error, n = 0; at && n < 8; at = at.cause, n += 1) {
    if (at.code === "EFBIG" || at.code === "ENOSPC") return at;
  }
  return null;
}

/** Whether an error is a defect, and not what a reader says about a damaged file. */
function isDefect(error) {
  if (error instanceof Seen || error?.name === "CheckFailed") return true;
  if (!(error instanceof Error)) return false;
  return ["TypeError", "RangeError", "ReferenceError", "EvalError", "InternalError", "AssertionError"].includes(error.constructor.name)
    && (error.constructor.name === "AssertionError" || !isMade(error));
}

const stackOf = (error) => {
  const first = `${error.name === "CheckFailed" ? "CHECK FAILED" : error.name}: ${String(error.message).split("\n")[0]}`;
  const frames = String(error.stack).split("\n").filter((l) => /^\s+at /.test(l));
  return [first, ...frames].join("\n");
};

// ---------------------------------------------------------------------------
// The two ways to run
// ---------------------------------------------------------------------------

async function load(harness) {
  const module = await import(pathToFileURL(harness).href);
  const fuzz = module.fuzz ?? module.default?.fuzz ?? module.default;
  if (typeof fuzz !== "function") {
    say(`${harness} exports no function 'fuzz'`);
    process.exit(3);
  }
  return fuzz;
}

async function main() {
  Error.stackTraceLimit = 40;
  // For a harness that checks something itself: `check(ok, "what is wrong")`.
  globalThis.check = (ok, what) => {
    if (!ok) throw Object.assign(new Error(what), { name: "CheckFailed" });
  };
  const [harness, ...rest] = process.argv.slice(2);
  const limit = Number(process.env.CHENNAI_INPUT_MS) || 2000;
  const settled = watch();
  let fault = null;
  // An error in a callback has no one to answer to.
  let alone = false;
  process.on("uncaughtException", (error) => {
    alone = true;
    end(error);
  });
  process.on("unhandledRejection", (error) => {
    fault ??= error;
    alone = true;
  });
  const end = (error) => {
    const nobody = alone ? "no caller can catch this error" : "the function threw this error to its caller";
    say(`Uncaught ${stackOf(error instanceof Error ? error : new Error(String(error)))}\n\nNode.js ${process.version}\nchennai: ${nobody}`);
    process.exit(70);
  };
  // What is loaded before this is not counted.
  const coverage = rest[0] === "--search" ? await startCoverage() : null;
  // Before the harness, which may go to another folder and remove it.
  const searches = rest[0] === "--search";
  const clock = searches ? await startClock(limit, true) : await startClock(Math.max(limit * 0.8, limit - 400), false);
  const fuzz = await load(harness);
  // What a reader says about an input is for the one who writes the harness, and not for a search.
  const tells = !searches;
  const once = async (data, path) => {
    alone = false;
    try {
      const given = fuzz(data, path);
      if (typeof given?.then === "function") await given;
      if (fault) throw fault;
    } catch (error) {
      const full = fullDisk(error);
      if (full) return full;
      if (isDefect(error)) return error;
      if (tells) say(`refused: ${String(error?.message ?? error).slice(0, 300)}`);
    } finally {
      fault = null;
    }
    try {
      settled();
    } catch (error) {
      return error;
    }
    return null;
  };

  if (searches) {
    await search(once, coverage, clock, rest.slice(1), limit);
    process.exit(0);
  }
  for (const path of rest) {
    const data = readFileSync(path);
    say(`Running: ${path}`);
    clock.begin();
    const error = await once(data, path);
    clock.end();
    if (error) end(error);
  }
  process.exit(process.exitCode ?? 0);
}

// ---------------------------------------------------------------------------
// The search
// ---------------------------------------------------------------------------

function random(seed) {
  let a = seed >>> 0;
  return (below) => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return Math.floor((((t ^ (t >>> 14)) >>> 0) / 4294967296) * below);
  };
}

const DANGEROUS = [
  "__proto__", "constructor", "prototype", "constructor.prototype", '{"__proto__":{"polluted":1}}', "toString", "hasOwnProperty",
  `/${MARK}`, `../../../../../../../../../../${MARK}`, `/work/src/../../${MARK}`, `$(${MARK})`, `\`${MARK}\``, `;${MARK};`, `|${MARK}`,
  `\n${MARK}\n`, `--${MARK}=1`, `https://${MARK}.invalid/`, `git+ssh://${MARK}.invalid/a.git`, MARK, `';${MARK};'`, `";${MARK};"`,
  "\u0000", "\ufeff", "\u2028", "\r\n", "9007199254740993", "-1", "1e999", "NaN", "null", "undefined", "[]", "{}", '""',
];

/** The texts that the code of the project compares its input with. */
function words(scripts) {
  const out = new Set();
  for (const script of scripts) {
    let text;
    try {
      text = readFileSync(script, "utf8");
    } catch {
      continue;
    }
    for (const [, , word] of text.slice(0, 1 << 20).matchAll(/(["'`])((?:(?!\1)[^\\\n$]){1,40})\1/g)) out.add(word);
    if (out.size > 4000) break;
  }
  return [...out].map((w) => Buffer.from(w));
}

/** Returns a function that says which code ran for the first time. */
async function startCoverage() {
  const { Session } = await import("node:inspector");
  const session = new Session();
  session.connect();
  const post = (method, params) => {
    let answer;
    session.post(method, params, (error, given) => {
      if (error) throw error;
      answer = given;
    });
    return answer;
  };
  post("Profiler.enable");
  post("Profiler.startPreciseCoverage", { callCount: false, detailed: true });
  return () => post("Profiler.takePreciseCoverage").result;
}

async function search(once, coverage, clock, [corpus, failed, seconds, seed], limit) {
  const until = Date.now() + Number(seconds) * 1000;
  const below = random(Number(seed));
  const pick = (list) => list[below(list.length)];
  mkdirSync(corpus, { recursive: true });
  mkdirSync(failed, { recursive: true });
  const names = readdirSync(corpus).sort();
  const all = names.map((n) => readFileSync(`${corpus}/${n}`));
  // The name goes with the bytes.
  const named = new WeakMap(all.map((bytes, n) => [bytes, names[n].includes("~") ? names[n].slice(names[n].indexOf("~") + 1) : ""]));
  const as = (bytes, name) => {
    if (name) named.set(bytes, name);
    return bytes;
  };
  const nameOf = (bytes) => named.get(bytes) ?? "";
  const suffix = (bytes) => (nameOf(bytes) ? `~${nameOf(bytes)}` : "");
  all.splice(0, all.length, ...all.filter((b) => b.length <= MOST));
  if (!all.length) all.push(Buffer.from("{}"));

  let count = 0;
  const keep = (folder, name, bytes) => {
    writeFileSync(`${folder}/.new`, bytes);
    renameSync(`${folder}/.new`, `${folder}/${name}`);
  };
  const ways = new Map();
  let took = 0;
  // It is still there when the clock, or a lack of memory, ends this process.
  const ending = process.env.CHENNAI_ENDING ?? "";
  mkdirSync("/tmp/input", { recursive: true });
  let path = "";
  const run = async (bytes) => {
    count += 1;
    const name = nameOf(bytes);
    const next = `/tmp/input/${name && name.endsWith(ending) ? name : `input${ending}`}`;
    if (path && path !== next) rmSync(path, { force: true });
    path = next;
    writeFileSync(path, bytes);
    const start = performance.now();
    clock.begin();
    // A copy, because the reader may change it.
    const error = await once(Buffer.from(bytes), path);
    clock.end();
    took = performance.now() - start;
    if (!error) return false;
    const way = stackOf(error).split("\n").slice(1, 4).join("|") || error.message;
    const times = (ways.get(way) ?? 0) + 1;
    ways.set(way, times);
    if (times <= 3) keep(failed, `f${process.pid}-${ways.size}-${times}${suffix(bytes)}`, bytes);
    return true;
  };
  const quiet = (work) => {
    // What the harness prints for its records is of no use here.
    const write = process.stdout.write;
    process.stdout.write = () => true;
    return work().finally(() => {
      process.stdout.write = write;
    });
  };

  await quiet(async () => {
    for (const bytes of all) await run(bytes);
    let places = 0;
    const own = (url) => url.startsWith("file:///work/") && !url.endsWith("/driver.mjs") && !url.includes("/work/target/");
    const scripts = new Set();
    const reached = new Map();
    // Counts the parts of functions that ran for the first time. Node names every part that ran since it
    // was last asked, and what did not run inside of one that did.
    const isNew = () => {
      const before = places;
      for (const { url, scriptId, functions } of coverage()) {
        if (!own(url)) continue;
        if (!url.includes("/node_modules/")) scripts.add(new URL(url).pathname);
        for (const { ranges } of functions) {
          const [{ startOffset: from, endOffset: to }] = ranges;
          const ran = new Uint8Array(to - from);
          for (const r of ranges) ran.fill(r.count ? 1 : 0, r.startOffset - from, r.endOffset - from);
          const key = `${scriptId}:${from}:${to}`;
          const known = reached.get(key);
          let inside = false;
          for (let at = 0; at < ran.length; at++) {
            const first = ran[at] === 1 && known?.[at] !== 1;
            if (first && !inside) places += 1;
            inside = first;
            if (first && known) known[at] = 1;
          }
          if (!known) reached.set(key, ran);
        }
      }
      return places > before;
    };
    isNew();
    const known = [...DANGEROUS.map((d) => Buffer.from(d)), ...words(scripts)];
    const change = (bytes) => {
      let out = bytes;
      for (let n = 1 + below(4); n > 0; n--) {
        const at = below(out.length + 1);
        const to = Math.min(out.length, at + 1 + below(pick([4, 32, 256])));
        const join = (...parts) => {
          out = Buffer.concat(parts);
        };
        switch (below(9)) {
          case 0: join(out.subarray(0, at), out.subarray(to)); break;
          case 1: join(out.subarray(0, at), pick(known), out.subarray(at)); break;
          case 2: {
            // A word takes the place of a word.
            const text = out.toString("latin1");
            const found = [...text.slice(at, at + 400).matchAll(/[\w.@/-]+/g)];
            if (!found.length) break;
            const word = pick(found.slice(0, 8));
            join(out.subarray(0, at + word.index), pick(known), out.subarray(at + word.index + word[0].length));
            break;
          }
          case 3: join(out.subarray(0, to), out.subarray(at, to), out.subarray(to)); break;
          case 4: {
            const other = pick(all);
            const from = below(other.length + 1);
            join(out.subarray(0, at), other.subarray(from, from + 1 + below(400)), out.subarray(at));
            break;
          }
          case 5: {
            const lines = out.toString("latin1").split("\n");
            const line = below(lines.length);
            if (below(2)) lines.splice(line, 1);
            else lines.splice(below(lines.length + 1), 0, lines[line]);
            out = Buffer.from(lines.join("\n"), "latin1");
            break;
          }
          case 6: join(out.subarray(0, at), Buffer.from(pick(["{", "}", "[", "]", "(", ")", '"', "'", "<", ">", ",", ":", "=", "\n", " ", "#", "\\", "/", "@", "-"])), out.subarray(at)); break;
          case 7: if (out.length) { out = Buffer.from(out); out[at % out.length] = below(256); } break;
          default: join(out.subarray(0, at), Buffer.alloc(pick([2, 30, 1000]), out.subarray(at, to).length ? out.subarray(at, to) : "a"), out.subarray(at));
        }
      }
      return as(out.subarray(0, MOST), nameOf(bytes));
    };
    // A part of an input many times over. The time has to grow with the length and not faster.
    const stretch = async () => {
      const bytes = pick(all);
      const at = below(bytes.length + 1);
      const part = below(3) ? bytes.subarray(at, at + 1 + below(pick([2, 12, 80]))) : pick(known);
      const unit = part.length ? part : Buffer.from(pick([" ", "a", "(", "[", "\n", "<", "\\", "/", ".", "0"]));
      const [before, after] = [bytes.subarray(0, at), pick([bytes.subarray(at), Buffer.from("\u0000"), Buffer.alloc(0)])];
      const of = (size) => as(Buffer.concat([before, Buffer.alloc(Math.max(size, unit.length), unit), after]), nameOf(bytes));
      if (before.length + after.length > MOST / 2) return;
      let size = 8 << 10;
      await run(of(size));
      let last = took;
      // Four times the length in more than eight times the time, twice in a row, is worth following to
      // the end.
      while (size < MOST / 2 && last > 1 && Date.now() < until) {
        size *= 4;
        if (await run(of(Math.min(size, MOST - before.length - after.length)))) break;
        if (took < last * 7 && took < limit / 4) break;
        last = took;
      }
    };
    let told = 0;
    while (Date.now() < until) {
      for (let n = 0; n < 40 && Date.now() < until; n++) {
        if (below(12) === 0) {
          await stretch();
          continue;
        }
        const bytes = change(pick(all.length > 20 && below(2) ? all.slice(-20) : all));
        const fails = await run(bytes);
        if (isNew() && !fails && bytes.length < 64 << 10) {
          all.push(bytes);
          keep(corpus, `c${process.pid}-${all.length}${suffix(bytes)}`, bytes);
        }
      }
      if (Date.now() - told > 1000) {
        told = Date.now();
        say(`#${count} cov: ${places} corp: ${all.length}`);
      }
    }
    say(`#${count} cov: ${places} corp: ${all.length}`);
  });
}

if (isMainThread) {
  await main();
} else {
  await clock();
}
