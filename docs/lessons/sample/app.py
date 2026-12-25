"""A small web service with weaknesses on purpose, for the chennai lessons. Do not deploy it."""

import os

import requests
import yaml
from flask import Flask, request

import audit
import helpers
import store

app = Flask(__name__)


@app.route("/ping")
def ping():
    return helpers.ping(request.args.get("host"))


@app.route("/print")
def print_page():
    return helpers.print_page(int(request.args.get("page")))


@app.route("/report")
def report():
    with open(os.path.join("reports", request.args.get("name"))) as handle:
        return handle.read()


@app.route("/user")
def user():
    return store.find_user(request.args.get("id"))


@app.route("/login", methods=["POST"])
def login():
    audit.write("login of " + request.form["name"])
    return store.fingerprint(request.form["password"])


@app.route("/preview")
def preview():
    return requests.get(request.args.get("url"), timeout=5).text


@app.route("/settings", methods=["POST"])
def settings():
    return str(yaml.load(request.data, Loader=yaml.Loader))
