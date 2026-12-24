package main

import (
	"html/template"
	"net/http"
)

var funcs = template.FuncMap{"markup": func(s string) template.HTML { return template.HTML(s) }}
var pages = template.Must(template.New("p").Funcs(funcs).ParseFiles("page.gohtml"))

func page(w http.ResponseWriter, r *http.Request) {
	pages.ExecuteTemplate(w, "page.gohtml", struct{ Q, T string }{})
	data := Data{Q: r.FormValue("q"), T: "<b>t</b>"}
	pages.ExecuteTemplate(w, "page.gohtml", data)
}
