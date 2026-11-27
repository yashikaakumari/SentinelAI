"""Deliberately insecure code for trying out SentinelAI. Never deploy it."""
import hashlib
import pickle
import subprocess

from flask import Flask, request

app = Flask(__name__)
DB_PASSWORD = "demo-only-password-123"


@app.route("/user")
def user(cursor):
    query = "SELECT * FROM users WHERE name = '" + request.args["name"] + "'"
    cursor.execute(query)
    return str(cursor.fetchall())


@app.route("/ping")
def ping():
    return subprocess.check_output("ping -c 1 " + request.args["host"], shell=True)


@app.route("/load", methods=["POST"])
def load():
    return str(pickle.loads(request.data))


def password_hash(password):
    return hashlib.md5(password.encode()).hexdigest()


if __name__ == "__main__":
    app.run(debug=True)
