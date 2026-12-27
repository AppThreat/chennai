import re
from functools import wraps

import requests
from flask import Flask, abort, request, session

app = Flask(__name__)
ADDRESS = re.compile(r"https://([a-z0-9-]+\.)*example\.com(/[A-Za-z0-9._~/-]*)?")


def login_required(view):
    @wraps(view)
    def inner(*args, **kwargs):
        if "uid" not in session:
            abort(401)
        return view(*args, **kwargs)

    return inner


@app.route("/fetch")
@login_required
def fetch():
    url = request.args["url"]
    if not ADDRESS.fullmatch(url):
        abort(403)
    return requests.get(url, allow_redirects=False).text
