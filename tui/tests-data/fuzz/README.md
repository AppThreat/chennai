# Samples for `chennai fuzz`

Each language has a reader of one small format twice: `planted` has four defects and `sound` has none.
A file has the letters `PKG1`, the number of folders and the offset of the first page (both 32 bits,
lowest byte first), the folders (a length byte and the text), and pages. A page has the offset of the
next page or 0, a 16 bit number of entries, and the entries: a type byte, which is 1 for a file, a
signed 32 bit index of the folder, a length byte and the name.

The defects of `planted` are a negative folder index that is used (a crash), a page that is its own next
page (a hang), a number of folders that is believed (memory), and an entry of an unknown type that ends
the list without an error (lost records). `tests/fuzz.rs` runs both.

The languages with a driver of chennai (`python`, `php`, `ruby`, `java`, `kotlin`, `scala`, `dotnet`,
`fsharp` and `visualbasic`) read a list in text: `folders 2`, the folders, and then lines such as
`file 0 ls`, `next 5`, which goes on at that line, and `owner root`. Their `planted` has the same four
defects, and a fifth: the name behind `owner` gets to a shell.
