package handler

import (
	"io"
	"net/http"
	"os"
)

// ViewHandler serves static files based on a user-supplied path parameter.
func ViewHandler(baseDir string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userPath := r.URL.Query().Get("path")

		// OpenInRoot refuses any path, or symbolic link, that leaves baseDir.
		file, err := os.OpenInRoot(baseDir, userPath)
		if err != nil {
			http.Error(w, "File not found", http.StatusNotFound)
			return
		}
		defer file.Close()

		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if _, err := io.Copy(w, file); err != nil {
			return
		}
	}
}
