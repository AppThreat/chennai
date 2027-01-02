// Writes valid files and files with one suspected defect each.
import { writeFileSync } from "node:fs";

const [seeds, cases] = process.argv.slice(2);
const write = (folder, name, lines, records = []) => {
  writeFileSync(`${folder}/${name}`, lines.join("\n"));
  if (records.length) writeFileSync(`${folder}/${name}.records`, records.join("\n"));
};
const valid = ["folders 2", "/bin", "/etc", "file 0 ls", "set color.link blue", "file 1 hosts.conf", "set width 80", ""];
const records = ["/bin/ls", "/etc/hosts.conf"];
const changed = (at, line) => valid.map((l, n) => (n === at ? line : l));

write(seeds, "two-folders.txt", valid, records);
write(seeds, "empty.txt", ["folders 0", ""]);
write(cases, "control.txt", valid, records);
write(cases, "folder-missing.txt", changed(3, "file 7 ls"));
write(cases, "name-slow.txt", changed(3, `file 0 ${"a".repeat(40)}!`));
write(cases, "folders-many.txt", ["folders 99999999", ""]);
write(cases, "kind-unknown.txt", changed(3, "link 0 ls"), ["/etc/hosts.conf"]);
write(cases, "set-prototype.txt", changed(4, "set __proto__.link blue"));
