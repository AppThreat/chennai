"""Weak values that get to a call through a name, and values that only look weak."""
import asyncio
import hashlib
import os
import random

import jwt
import requests
from Crypto.Cipher import AES, DES as Old

CHECK = False
MODE = AES.MODE_ECB
SAFE_MODE = AES.MODE_GCM
system = random.SystemRandom()


def status(url):
    return requests.get(url, verify=CHECK)  # scan: certificate-check-off


def status_by_setting(url):
    return requests.get(url, verify=os.environ.get("CA_FILE", True))


def claims(text):
    options = {"verify_signature": False}
    return jwt.decode(text, options=options)  # scan: token-not-verified


def claims_checked(text, key):
    return jwt.decode(text, key, algorithms=["ES256"], options={"verify_signature": True})


def seal(key, data):
    return AES.new(key, MODE).encrypt(data)  # scan: weak-cipher


def seal_old(key, data):
    return Old.new(key).encrypt(data)  # scan: weak-cipher


def seal_well(key, data):
    return AES.new(key, SAFE_MODE).encrypt(data)


def digest(password):
    data = password.encode()
    return hashlib.sha256(data).hexdigest()  # scan: weak-password-hash


def digest_in_parts(password):
    state = hashlib.md5()
    state.update(password.encode())  # scan: weak-password-hash
    return state.hexdigest()


def digest_of_page(page):
    text = "how to choose a password"
    print(text)
    return hashlib.md5(page.encode()).hexdigest()


def limit_password_attempts(email):
    return hashlib.sha1(email.encode()).hexdigest()


def session_token():
    return "".join(system.choice("abcdef") for _ in range(32))


def main():
    asyncio.run(work(), debug=True)
