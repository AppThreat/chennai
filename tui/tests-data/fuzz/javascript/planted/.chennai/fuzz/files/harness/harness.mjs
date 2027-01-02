// Gives an input to parseFiles, and prints the files that it finds.
import { parseFiles } from "../../src/lib/pkgdb.js";

export function fuzz(data) {
  const { files } = parseFiles(data.toString());
  for (const file of files) {
    console.log(`record ${file}`);
  }
  console.log("ok");
}
