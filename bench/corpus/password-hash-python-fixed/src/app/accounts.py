import hashlib
import hmac
import sqlite3

from flask import Flask, abort, request

app = Flask(__name__)


def database():
    return sqlite3.connect("accounts.db")


def digest(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=2**26).hex()


@app.route("/login", methods=["POST"])
def login():
    name = request.form["name"]
    row = database().execute("SELECT salt, digest FROM accounts WHERE name = ?", (name,)).fetchone()
    if row is None or not hmac.compare_digest(digest(request.form["password"], row[0]), row[1]):
        abort(401)
    return "welcome"
