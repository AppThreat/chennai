// Stands in for the `sqlite3` package, whose driver is built for the host and not for the container.
// It has the parts that Sequelize, Knex and plain callers use, on the SQLite of Node.js. The
// databases are empty and in memory, and connections to the same file share one.
const { DatabaseSync } = require("node:sqlite");

const plain = (v) => (typeof v === "boolean" ? Number(v) : v instanceof Date ? v.toISOString() : v);
const bound = (params) => Object.fromEntries(Object.entries(params).map(([name, v]) => [name, plain(v)]));

/** The arguments of a statement, from a list, an object of names or a single value. */
function values(params) {
  if (params === undefined || params === null) return [];
  if (Array.isArray(params)) return params.map(plain);
  if (typeof params !== "object") return [plain(params)];
  return Object.keys(params).length ? [bound(params)] : [];
}

const open = new Map();
class Database {
  constructor(name, mode, done) {
    if (!open.has(name)) open.set(name, new DatabaseSync(":memory:"));
    this.db = open.get(name);
    const ready = typeof mode === "function" ? mode : done;
    setImmediate(() => ready?.call(this, null));
  }
  go(sql, params, done, method) {
    if (typeof params === "function") {
      done = params;
      params = undefined;
    }
    let error = null;
    let rows;
    let info = {};
    try {
      const statement = this.db.prepare(sql);
      if (method === "run") info = statement.run(...values(params));
      else rows = statement.all(...values(params)).map((row) => ({ ...row }));
    } catch (e) {
      error = e;
    }
    setImmediate(() => {
      const self = { sql, lastID: Number(info.lastInsertRowid ?? 0), changes: Number(info.changes ?? 0) };
      done?.call(self, error, method === "get" ? rows?.[0] : rows);
    });
    return this;
  }
  all(sql, params, done) {
    return this.go(sql, params, done, "all");
  }
  run(sql, params, done) {
    return this.go(sql, params, done, "run");
  }
  get(sql, params, done) {
    return this.go(sql, params, done, "get");
  }
  exec(sql, done) {
    let error = null;
    try {
      this.db.exec(sql);
    } catch (e) {
      error = e;
    }
    setImmediate(() => done?.call(this, error));
    return this;
  }
  serialize(work) {
    work?.();
  }
  parallelize(work) {
    work?.();
  }
  close(done) {
    setImmediate(() => done?.call(this, null));
  }
}
module.exports = { Database, OPEN_READONLY: 1, OPEN_READWRITE: 2, OPEN_CREATE: 4, verbose: () => module.exports };
