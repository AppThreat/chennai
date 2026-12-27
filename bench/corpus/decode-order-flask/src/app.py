from functools import wraps
from urllib.parse import unquote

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


@app.route("/doc")
@login_required
def doc():
    name = request.args["name"]
    if ".." in name:
        abort(400)
    return open(BASE + "/" + unquote(name)).read()
