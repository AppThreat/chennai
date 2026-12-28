import requests
from flask import Flask, request
from pymongo import MongoClient

app = Flask(__name__)
app.secret_key = "correct-horse-battery"  # scan: hardcoded-secret
users = MongoClient().shop.users


@app.route("/mirror")
def mirror():
    return requests.request("GET", request.args["url"]).text  # scan: ssrf


# What is made of the answer comes after fixed text, which says nothing about the address.
@app.route("/proxied")
def proxied():
    return "https://api.example.com/ says " + requests.get(request.args["url"]).text  # scan: ssrf


@app.route("/find", methods=["POST"])
def find():
    return str(users.find_one({"name": request.json["name"]}))  # scan: nosql-injection


@app.route("/find-text")
def find_text():
    return str(users.find_one({"name": request.args["name"]}))
