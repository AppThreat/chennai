package handler

import (
	"io"
	"net/http"
	"os"
)

func ViewHandler(baseDir string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userPath := r.URL.Query().Get("path")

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
