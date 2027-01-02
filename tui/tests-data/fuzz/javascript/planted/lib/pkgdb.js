// Reads the list of files of a package.

const NAME = /^(\w+[.-]?)+$/;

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
  const folders = new Array(size).fill("");
  for (let n = 0; n < size && n + 1 < lines.length; n++) {
    folders[n] = lines[n + 1];
  }
  const files = [];
  const settings = {};
  for (const line of lines.slice(size + 1).filter(Boolean)) {
    const [kind, first, second] = line.split(" ");
    if (kind === "file") {
      if (!NAME.test(second)) {
        throw new Error(`${second} is no name`);
      }
      files.push(`${folders[first].trimEnd()}/${second}`);
    } else if (kind === "set") {
      const path = first.split(".");
      const last = path.pop();
      let at = settings;
      for (const part of path) {
        at[part] ??= {};
        at = at[part];
      }
      at[last] = second;
    } else {
      return { files, settings };
    }
  }
  return { files, settings };
}
