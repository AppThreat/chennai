import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)


def db():
    return sqlite3.connect("shop.db")


def quote(value):
    return value.replace("'", "''")


@app.route("/item")
def item():
    item_id = quote(request.args["id"])
    return jsonify(db().execute("SELECT * FROM items WHERE id = " + item_id).fetchall())
