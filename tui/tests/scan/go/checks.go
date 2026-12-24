package main

import (
	"net/http"
	"slices"
)

var pages = []string{"/home", "/orders"}

func knownPage(r *http.Request) string {
	page := r.URL.Query().Get("page")
	if slices.Contains(pages, page) {
		return page
	}
	return "/home"
}

func anyPage(r *http.Request) string {
	page := r.URL.Query().Get("page")
	if slices.Contains(pages, page) {
		return "/home"
	}
	return page
}

func goKnown(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, knownPage(r), http.StatusFound)
}

func goAny(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, anyPage(r), http.StatusFound) // scan: open-redirect
}
