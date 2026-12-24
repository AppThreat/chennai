from flask import Flask, render_template, request
from markupsafe import escape

app = Flask(__name__)


@app.route("/search")
def search():
    query = request.args.get("q", "")
    return render_template("search.html", query=query, safe_query=escape(query), title="Search <b>here</b>")


@app.route("/comments")
def comments():
    rows = Comment.objects.filter(page=1)
    return render_template("comments.html", comments=rows)
