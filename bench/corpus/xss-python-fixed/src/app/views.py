from flask import Flask, request, render_template_string

app = Flask(__name__)

@app.route("/search")
def search():
    """Search endpoint that shows the search term."""
    query = request.args.get("q", "")
    return render_template_string(
        "<h1>Search Results</h1>"
        "<p>You searched for: {{ query }}</p>",
        query=query,
    )
