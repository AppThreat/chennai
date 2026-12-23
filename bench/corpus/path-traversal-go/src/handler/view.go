package handler

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
)

func ViewHandler(baseDir string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userPath := r.URL.Query().Get("path")
		fullPath := filepath.Join(baseDir, userPath)

		data, err := os.ReadFile(fullPath)
		if err != nil {
			http.Error(w, "File not found", http.StatusNotFound)
			return
		}

		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "%s", data)
	}
}
