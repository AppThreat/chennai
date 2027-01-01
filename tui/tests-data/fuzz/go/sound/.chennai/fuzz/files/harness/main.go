// Gives each file named on the command line to ParseFiles, and prints the files that it finds.
package main

import (
	"fmt"
	"os"

	"example.com/pkgdb"
)

func main() {
	for _, path := range os.Args[1:] {
		data, err := os.ReadFile(path)
		if err != nil {
			os.Exit(3)
		}
		fmt.Fprintln(os.Stderr, "Running:", path)
		entries, err := pkgdb.ParseFiles(data)
		for _, e := range entries {
			fmt.Printf("record %s/%s\n", e.Folder, e.Name)
		}
		if err == nil {
			fmt.Println("ok")
		}
	}
}
