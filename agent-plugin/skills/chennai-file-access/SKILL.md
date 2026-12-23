---
name: chennai-file-access
description: "Hunts for weaknesses in how a program handles files: path traversal, archive extraction outside the target directory, unsafe uploads, symbolic links, temporary files and files served from the wrong place. Use when the user asks about path traversal, zip slip, file upload or download security."
---

# Hunt for unsafe file handling

Read [../../reference/safety.md](../../reference/safety.md) first and follow its rules. [../../reference/tools.md](../../reference/tools.md) lists the tools.

1. Find the operations with `callsites`: open, read, write, delete, move, send file, extract, include. Ask `flows` for each, since a file name can come from a route, a form, an archive entry or a database.
2. Read how the path is made. These checks look right and are not:
   - removing `../` once, or checking before the text is decoded
   - joining with an absolute path, which in many languages discards the base directory
   - a prefix comparison without a separator, so that `/data/user1` also allows `/data/user10`
   - comparing the path before symbolic links are resolved, or resolving a path that does not exist yet
   A sound check resolves the full path and then compares it with the base by path component.
3. For archives, read what is done with each entry: its name, links in it, the number of entries and the size after unpacking. Whether the library itself refuses unsafe entries depends on its version, so check that version.
4. For uploads, follow the file from its name and type to where it is stored and how it is served again. Look for a place where it could be executed or shown as HTML.
5. For temporary files, look for predictable names in shared directories, and for a check followed by a separate use.
6. Call `report_finding` with the file operation as `sink_call`, and say whether the attacker reads, writes or deletes, and as which user the program runs.
