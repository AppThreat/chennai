package main

import (
	"net/http"
	"text/template"
)

var pages = template.Must(template.ParseFiles("templates/hello.tmpl"))

func hello(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	pages.ExecuteTemplate(w, "hello.tmpl", map[string]any{"Name": name, "Items": r.Form["item"], "Motto": "<b>go</b>"})
}
