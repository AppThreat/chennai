import hashlib
import random
import secrets
import subprocess

import requests
from flask import Flask, request
from openai import OpenAI

app = Flask(__name__)
client = OpenAI()


def store(password, salt):
    return hashlib.sha1(salt + password.encode()).hexdigest()  # scan: weak-password-hash


def store_slowly(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=1).hex()


def file_checksum(body):
    return hashlib.md5(body).hexdigest()


def reset_token():
    token = "".join(random.choice("abcdef0123456789") for _ in range(32))  # scan: predictable-secret
    return token


def reset_token_strong():
    token = secrets.token_hex(16)
    return token


def balance(account):
    return requests.get("https://bank.example/" + account, verify=False).json()  # scan: certificate-check-off


def balance_checked(account):
    return requests.get("https://bank.example/" + account, timeout=5).json()


@app.route("/ask", methods=["POST"])
def ask():
    reply = client.chat.completions.create(model="m", messages=[{"role": "user", "content": request.get_json()["q"]}])
    command = reply.choices[0].message.content
    return subprocess.check_output(command, shell=True, text=True)  # scan: command-injection


@app.route("/ask-only", methods=["POST"])
def ask_only():
    reply = client.chat.completions.create(model="m", messages=[{"role": "user", "content": request.get_json()["q"]}])
    return {"command": reply.choices[0].message.content}


if __name__ == "__main__":
    app.run(debug=True)  # scan: debug-server
