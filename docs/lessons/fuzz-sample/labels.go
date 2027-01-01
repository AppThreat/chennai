// Package labels reads the labels of parcels from a file that customers upload.
package labels

import "errors"

// A Label is a field of a parcel: a kind, such as 'N' for the name, and its text.
type Label struct {
	Kind byte
	Text string
}

// ErrFormat is returned for a file that holds no labels.
var ErrFormat = errors.New("labels: not a file of labels")

// Parse reads a file of labels. It begins with "LBL1". Each label is its kind, its length in
// one byte, and its text. A kind of 0 is padding: its length says how many bytes to skip.
func Parse(data []byte) ([]Label, error) {
	if len(data) < 4 || string(data[:4]) != "LBL1" {
		return nil, ErrFormat
	}
	var labels []Label
	at := 4
	for at < len(data) {
		kind := data[at]
		if kind == 0 {
			at += int(data[at+1])
			continue
		}
		length := int(data[at+1])
		labels = append(labels, Label{Kind: kind, Text: string(data[at+2 : at+2+length])})
		at += 2 + length
	}
	return labels, nil
}
