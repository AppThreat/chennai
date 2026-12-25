import hashlib
import sqlite3


def find_user(user_id):
    connection = sqlite3.connect("shop.db")
    query = "SELECT name, mail FROM users WHERE id = '" + user_id + "'"
    return str(connection.execute(query).fetchall())


def fingerprint(password):
    return hashlib.md5(password.encode()).hexdigest()
