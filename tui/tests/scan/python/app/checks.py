from flask import Flask, redirect, request, url_for

from .targets import PAGES, is_local_address, local_address, logged_address, unblocked_address

app = Flask(__name__)


@app.route("/back")
def back():
    return redirect(local_address("next"))


@app.route("/back-logged")
def back_logged():
    return redirect(logged_address("next"))  # scan: open-redirect


@app.route("/back-unblocked")
def back_unblocked():
    return redirect(unblocked_address("next"))  # scan: open-redirect


@app.route("/page")
def page():
    target = PAGES.get(request.args.get("page"), "/home")
    return redirect(target)


@app.route("/leave")
def leave():
    target = request.args.get("next")
    if not is_local_address(target):
        return "no", 400
    return redirect(target)


@app.route("/leave-other")
def leave_other():
    target = request.args.get("next")
    referrer = request.args.get("from")
    if not is_local_address(referrer):
        return "no", 400
    return redirect(target)  # scan: open-redirect


@app.route("/leave-late")
def leave_late():
    target = request.args.get("next")
    response = redirect(target)  # scan: open-redirect
    if not is_local_address(target):
        return "no", 400
    return response


def forward(address):
    return redirect(address)


def forward_any(address):
    return redirect(address)  # scan: open-redirect


@app.route("/done")
def done():
    forward(url_for("page", note=request.args.get("note")))
    return forward_any(url_for("page"))


@app.route("/done-there")
def done_there():
    forward(url_for("back"))
    return forward_any(request.args.get("next"))


# The framework calls the function too, so the call with a fixed value says nothing.
@app.route("/visit/<path:address>")
def visit(address):
    return redirect(address)  # scan: open-redirect


@app.route("/visit-home")
def visit_home():
    return visit("/home")


# Only the name is one of a conversion to a number.
def time(value):
    return value


@app.route("/later")
def later():
    return redirect(time(request.args["next"]))  # scan: open-redirect
