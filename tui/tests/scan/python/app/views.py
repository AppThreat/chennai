import os
import pickle
import sqlite3
import subprocess

import ldap
import ldap.filter
import requests
from flask import Flask, make_response, redirect, render_template_string, request, send_file
from lxml import etree
from markupsafe import escape

app = Flask(__name__)
UPLOADS = "/srv/uploads"


@app.route("/ping")
def ping():
    host = request.args.get("host")
    command = "ping -c 1 " + host
    return subprocess.check_output(command, shell=True)  # scan: command-injection


@app.route("/ping-list")
def ping_list():
    host = request.args.get("host")
    return subprocess.check_output(["ping", "-c", "1", host])


@app.route("/user")
def user():
    name = request.args.get("name")
    db = sqlite3.connect("app.db")
    cursor = db.cursor()
    cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")  # scan: sql-injection
    return str(cursor.fetchall())


@app.route("/user-bound")
def user_bound():
    name = request.args.get("name")
    db = sqlite3.connect("app.db")
    cursor = db.cursor()
    cursor.execute("SELECT * FROM users WHERE name = ?", (name,))
    return str(cursor.fetchall())


@app.route("/user-number")
def user_number():
    number = int(request.args.get("id"))
    db = sqlite3.connect("app.db")
    cursor = db.cursor()
    cursor.execute(f"SELECT * FROM users WHERE id = {number}")
    return str(cursor.fetchall())


@app.route("/file")
def read_file():
    name = request.args.get("name")
    with open(os.path.join(UPLOADS, name)) as f:  # scan: path-traversal
        return f.read()


@app.route("/file-checked")
def read_file_checked():
    name = request.args.get("name")
    path = os.path.realpath(os.path.join(UPLOADS, name))
    if not path.startswith(UPLOADS + os.sep):
        return "no", 404
    with open(path) as f:
        return f.read()


@app.route("/fetch")
def fetch():
    url = request.args.get("url")
    return requests.get(url, timeout=5).text  # scan: ssrf


@app.route("/fetch-item")
def fetch_item():
    item = request.args.get("item")
    return requests.get(f"https://api.example.com/items/{item}", timeout=5).text


@app.route("/hello")
def hello():
    name = request.args.get("name")
    return render_template_string("<h1>Hello " + name + "</h1>")  # scan: template-injection


@app.route("/hello-variable")
def hello_variable():
    name = request.args.get("name")
    return render_template_string("<h1>Hello {{ name }}</h1>", name=name)


@app.route("/banner")
def banner():
    text = request.args.get("text")
    return make_response("<div>" + text + "</div>")  # scan: cross-site-scripting


@app.route("/banner-escaped")
def banner_escaped():
    text = escape(request.args.get("text"))
    return make_response("<div>" + text + "</div>")


@app.route("/load", methods=["POST"])
def load():
    data = request.get_data()
    return str(pickle.loads(data))  # scan: unsafe-deserialization


@app.route("/xml", methods=["POST"])
def xml():
    data = request.get_data()
    return etree.fromstring(data).tag  # scan: xml-external-entity


@app.route("/xml-closed", methods=["POST"])
def xml_closed():
    data = request.get_data()
    parser = etree.XMLParser(resolve_entities=False)
    return etree.fromstring(data, parser).tag


@app.route("/person")
def person():
    name = request.args.get("name")
    query = "(uid=" + name + ")"
    return str(ldap.initialize("ldap://localhost").search_s("dc=example", ldap.SCOPE_SUBTREE, query))  # not reported: atom has no tag for this call


@app.route("/person-escaped")
def person_escaped():
    name = ldap.filter.escape_filter_chars(request.args.get("name"))
    query = "(uid=" + name + ")"
    return str(ldap.initialize("ldap://localhost").search_s("dc=example", ldap.SCOPE_SUBTREE, query))


@app.route("/calc")
def calc():
    formula = request.args.get("formula")
    return str(eval(formula))  # scan: code-injection


@app.route("/go")
def go():
    target = request.args.get("next")
    # atom has no tag for this call, so no path to it is listed.
    return redirect(target)


@app.route("/go-item")
def go_item():
    item = request.args.get("item")
    return redirect("/items/" + item)
