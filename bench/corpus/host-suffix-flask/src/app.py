from functools import wraps
from urllib.parse import urlparse

import requests
from flask import Flask, abort, request, session

app = Flask(__name__)


def login_required(view):
    @wraps(view)
    def inner(*args, **kwargs):
        if "uid" not in session:
            abort(401)
        return view(*args, **kwargs)

    return inner


def allowed_host(url):
    return urlparse(url).hostname.endswith("example.com")


@app.route("/fetch")
@login_required
def fetch():
    url = request.args["url"]
    if not allowed_host(url):
        abort(403)
    return requests.get(url).text
