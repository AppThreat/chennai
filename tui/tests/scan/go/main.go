package main

import (
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

var db *sql.DB

const files = "/srv/files"

func ping(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	out, _ := exec.Command("sh", "-c", "ping -c 1 "+host).Output() // scan: command-injection
	_ = out
}

func pingList(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	out, _ := exec.Command("ping", "-c", "1", host).Output()
	_ = out
}

func user(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	rows, err := db.Query("SELECT * FROM users WHERE name = '" + name + "'") // scan: sql-injection
	_, _ = rows, err
}

func userBound(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	rows, err := db.Query("SELECT * FROM users WHERE name = ?", name)
	_, _ = rows, err
}

func file(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	data, _ := os.ReadFile(filepath.Join(files, name)) // scan: path-traversal
	_ = data
}

func fileChecked(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	path := filepath.Join(files, name)
	if !strings.HasPrefix(path, files+"/") {
		return
	}
	data, _ := os.ReadFile(path)
	_ = data
}

func fetch(w http.ResponseWriter, r *http.Request) {
	address := r.URL.Query().Get("url")
	answer, err := http.Get(address) // scan: ssrf
	_, _ = answer, err
}

func hello(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	fmt.Fprintf(w, "<h1>Hello %s</h1>", name) // scan: cross-site-scripting
}

func helloText(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	fmt.Fprintf(w, "Hello %s", name)
}

func redirect(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	http.Redirect(w, r, next, http.StatusFound) // scan: open-redirect
}

func redirectItem(w http.ResponseWriter, r *http.Request) {
	item := r.URL.Query().Get("item")
	http.Redirect(w, r, "/items/"+item, http.StatusFound)
}

func main() {
	http.HandleFunc("/ping", ping)
	http.HandleFunc("/ping-list", pingList)
	http.HandleFunc("/user", user)
	http.HandleFunc("/user-bound", userBound)
	http.HandleFunc("/file", file)
	http.HandleFunc("/file-checked", fileChecked)
	http.HandleFunc("/fetch", fetch)
	http.HandleFunc("/go-known", goKnown)
	http.HandleFunc("/go-any", goAny)
	http.HandleFunc("/hello", hello)
	http.HandleFunc("/hello-text", helloText)
	http.HandleFunc("/redirect", redirect)
	http.HandleFunc("/redirect-item", redirectItem)
	_ = http.ListenAndServe(":8080", nil)
}
