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
    quantity = int(request.json["qty"])
    if not 0 < quantity <= 100:
        abort(400)
    c = db()
    row = c.execute("SELECT price FROM items WHERE id = ?", (int(request.json["item"]),)).fetchone()
    if row is None:
        abort(404)
    total = row[0] * quantity
    paid = c.execute(
        "UPDATE users SET balance = balance - ? WHERE id = ? AND balance >= ?",
        (total, session["uid"], total),
    )
    if paid.rowcount != 1:
        abort(402)
    c.commit()
    return "ok"
