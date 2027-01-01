// Reads the list of files of a package.

const NAME = /^[\w.-]+$/;

/**
 * Returns the files and the settings that are listed in `text`.
 *
 * @param {string} text
 */
export function parseFiles(text) {
  const lines = text.split("\n");
  const count = /^folders (\d{1,10})$/.exec(lines[0] ?? "");
  if (!count) {
    throw new Error("not a package list");
  }
  const size = Number(count[1]);
  if (size > lines.length - 1) {
    // Made on purpose, so it is an answer and no defect.
    throw new RangeError("the list of folders ends early");
  }
  const folders = lines.slice(1, size + 1);
  const files = [];
  const settings = Object.create(null);
  for (const line of lines.slice(size + 1).filter(Boolean)) {
    const [kind, first, second] = line.split(" ");
    if (kind === "file") {
      if (!NAME.test(second)) {
        throw new Error(`${second} is no name`);
      }
      if (!/^\d+$/.test(first) || Number(first) >= size) {
        throw new Error(`there is no folder ${first}`);
      }
      files.push(`${folders[Number(first)].trimEnd()}/${second}`);
    } else if (kind === "set") {
      if (first === undefined || second === undefined) {
        throw new Error("a setting needs a name and a value");
      }
      const path = first.split(".");
      const last = path.pop();
      let at = settings;
      for (const part of path) {
        if (!Object.hasOwn(at, part)) {
          at[part] = Object.create(null);
        }
        at = at[part];
        if (typeof at !== "object") {
          throw new Error(`${part} has a value and no settings`);
        }
      }
      at[last] = second;
    } else {
      throw new Error(`the kind ${kind} is unknown`);
    }
  }
  return { files, settings };
}
