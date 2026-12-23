import subprocess

from flask import Flask, request
from openai import OpenAI

app = Flask(__name__)
client = OpenAI()

PROMPT = "You help with files. Answer with one shell command and nothing else."


@app.route("/ask", methods=["POST"])
def ask():
    question = request.get_json()["question"]
    reply = client.chat.completions.create(
        model="gpt-5",
        messages=[{"role": "system", "content": PROMPT}, {"role": "user", "content": question}],
    )
    command = reply.choices[0].message.content
    output = subprocess.check_output(command, shell=True, text=True)
    return {"command": command, "output": output}
