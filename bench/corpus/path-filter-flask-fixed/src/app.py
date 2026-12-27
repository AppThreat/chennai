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


@app.route("/file")
@login_required
def file():
    path = os.path.realpath(os.path.join(BASE, request.args["name"]))
    if not path.startswith(BASE + os.sep):
        abort(403)
    return open(path).read()
