import re
import subprocess
from functools import wraps

from flask import Flask, abort, request, session

app = Flask(__name__)
HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}")


def login_required(view):
    @wraps(view)
    def inner(*args, **kwargs):
        if "uid" not in session:
            abort(401)
        return view(*args, **kwargs)

    return inner


@app.route("/ping")
@login_required
def ping():
    host = request.args["host"]
    if not HOST.fullmatch(host):
        abort(400)
    return subprocess.check_output(["ping", "-c1", host])
