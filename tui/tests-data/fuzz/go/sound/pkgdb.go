// Package pkgdb reads the list of files of a package.
package pkgdb

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Entry is a file with its folder.
type Entry struct{ Folder, Name string }

var errShort = errors.New("the data ends early")

type reader struct {
	data []byte
	at   int
	err  error
}

func (r *reader) take(n int) []byte {
	if r.err != nil || n < 0 || n > len(r.data)-r.at {
		r.err = errShort
		return make([]byte, 8)
	}
	r.at += n
	return r.data[r.at-n : r.at]
}

func (r *reader) number() uint32 { return binary.LittleEndian.Uint32(r.take(4)) }

func (r *reader) text() string {
	n := int(r.take(1)[0])
	if r.err != nil {
		return ""
	}
	t := r.take(n)
	if r.err != nil {
		return ""
	}
	return string(t)
}

// ParseFiles returns the files that are listed in data.
func ParseFiles(data []byte) ([]Entry, error) {
	r := &reader{data: data}
	if string(r.take(4)) != "PKG1" {
		return nil, errors.New("not a package list")
	}
	count, page := r.number(), r.number()
	if r.err != nil || uint64(count) > uint64(len(data)-r.at) {
		return nil, errShort
	}
	var folders []string
	for i := uint32(0); i < count; i++ {
		folders = append(folders, r.text())
	}
	if r.err != nil {
		return nil, r.err
	}
	var entries []Entry
	seen := map[uint32]bool{}
	for page != 0 {
		if seen[page] {
			return nil, errors.New("the pages go in a circle")
		}
		seen[page] = true
		if int64(page) >= int64(len(data)) {
			return nil, errShort
		}
		r.at = int(page)
		next := r.number()
		left := int(binary.LittleEndian.Uint16(r.take(2)))
		for ; left > 0; left-- {
			kind := r.take(1)[0]
			index := int32(r.number())
			name := r.text()
			if r.err != nil {
				return nil, r.err
			}
			if kind != 1 {
				return nil, fmt.Errorf("an entry has the unknown type %d", kind)
			}
			if index < 0 || int(index) >= len(folders) {
				return nil, fmt.Errorf("there is no folder %d", index)
			}
			entries = append(entries, Entry{folders[index], name})
		}
		if r.err != nil {
			return nil, r.err
		}
		page = next
	}
	return entries, nil
}
