from flask import Flask, request, render_template_string

app = Flask(__name__)

@app.route("/search")
def search():
    query = request.args.get("q", "")
    html = render_template_string(
        "<h1>Search Results</h1>"
        "<p>You searched for: {{ query|safe }}</p>",
        query=query,
    )
    return html

@app.route("/results")
def results():
    query = request.args.get("q", "")
    return render_template_string(
        "<h1>Search Results</h1>"
        "<p>You searched for: {{ query }}</p>",
        query=query,
    )
