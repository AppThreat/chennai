import sqlite3
from functools import wraps

from flask import Flask, abort, request, session

app = Flask(__name__)


def login_required(view):
    @wraps(view)
    def inner(*args, **kwargs):
        if "uid" not in session:
            abort(401)
        return view(*args, **kwargs)

    return inner


def db():
    return sqlite3.connect("shop.db")


@app.route("/checkout", methods=["POST"])
@login_required
def checkout():
    total = float(request.json["price"]) * int(request.json["qty"])
    c = db()
    c.execute("UPDATE users SET balance = balance - ? WHERE id = ?", (total, session["uid"]))
    c.commit()
    return "ok"
