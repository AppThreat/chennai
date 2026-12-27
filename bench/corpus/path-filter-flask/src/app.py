import os
from functools import wraps

from flask import Flask, abort, request, session

app = Flask(__name__)
BASE = "/srv/files"


def login_required(view):
    @wraps(view)
    def inner(*args, **kwargs):
        if "uid" not in session:
            abort(401)
        return view(*args, **kwargs)

    return inner


def clean_path(name):
    return name.replace("../", "")


@app.route("/file")
@login_required
def file():
    name = clean_path(request.args["name"])
    return open(os.path.join(BASE, name)).read()
