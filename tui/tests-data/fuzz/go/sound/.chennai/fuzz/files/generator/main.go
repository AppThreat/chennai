// Writes valid files and files with one suspected defect each.
package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
)

type entry struct {
	kind   byte
	folder int32
	name   string
}

func build(folders []string, pages [][]entry) []byte {
	le := binary.LittleEndian
	out := append([]byte("PKG1"), make([]byte, 8)...)
	le.PutUint32(out[4:], uint32(len(folders)))
	for _, f := range folders {
		out = append(append(out, byte(len(f))), f...)
	}
	link := 8
	for _, page := range pages {
		le.PutUint32(out[link:], uint32(len(out)))
		link = len(out)
		out = append(out, 0, 0, 0, 0)
		out = le.AppendUint16(out, uint16(len(page)))
		for _, e := range page {
			out = append(out, e.kind)
			out = le.AppendUint32(out, uint32(e.folder))
			out = append(append(out, byte(len(e.name))), e.name...)
		}
	}
	return out
}

func records(folders []string, pages [][]entry) (out string) {
	for _, page := range pages {
		for _, e := range page {
			if e.folder >= 0 && int(e.folder) < len(folders) {
				out += fmt.Sprintln(folders[e.folder] + "/" + e.name)
			}
		}
	}
	return
}

func write(path string, data []byte, records string) {
	if os.WriteFile(path, data, 0o644) != nil || records != "" && os.WriteFile(path+".records", []byte(records), 0o644) != nil {
		os.Exit(1)
	}
}

func main() {
	seeds, cases := os.Args[1], os.Args[2]
	folders := []string{"/bin", "/etc"}
	good := func() [][]entry {
		return [][]entry{{{1, 0, "ls"}, {1, 1, "hosts"}}, {{1, 0, "cat"}}}
	}
	valid := build(folders, good())
	write(filepath.Join(seeds, "two-pages.bin"), valid, records(folders, good()))
	write(filepath.Join(seeds, "empty.bin"), build(nil, nil), "")
	write(filepath.Join(cases, "control.bin"), valid, records(folders, good()))

	pages := good()
	pages[0][1].folder = -1
	write(filepath.Join(cases, "folder-negative.bin"), build(folders, pages), "")
	pages = good()
	pages[0][1].kind = 7
	write(filepath.Join(cases, "type-unknown.bin"), build(folders, pages), records(folders, good()))

	change := func(name string, at int, value uint32) {
		data := append([]byte{}, valid...)
		binary.LittleEndian.PutUint32(data[at:], value)
		write(filepath.Join(cases, name), data, "")
	}
	change("folders-many.bin", 4, 0x7fffffff)
	change("page-outside.bin", 8, uint32(len(valid)))
	// The last page is empty and is its own next page.
	data := build(folders, append(good(), []entry{}))
	last := len(data) - 6
	binary.LittleEndian.PutUint32(data[last:], uint32(last))
	write(filepath.Join(cases, "page-loop.bin"), data, "")
	write(filepath.Join(cases, "short.bin"), valid[:len(valid)-1], "")
}
