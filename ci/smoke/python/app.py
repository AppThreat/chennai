import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)
grüße = "Grüße, 世界"


def lookup(name):
    cursor = sqlite3.connect("db").cursor()
    cursor.execute("SELECT * FROM users WHERE name = '" + name + "'")
    return cursor.fetchall()


@app.route("/users")
def users():
    name = request.args.get("name")
    return str(lookup(name))


@app.route("/ping")
def ping():
    host = request.args.get("host")
    subprocess.call("ping " + host, shell=True)
    return grüße
