"""FIXED version: parameterized query (variant 4, passenger search by last name)."""
from flask import Flask, abort, jsonify, request

from injection.db import make_db

app = Flask(__name__)
db = make_db()

QUERY = "SELECT id, email, phone, miles_balance FROM passengers WHERE last_name = ?"


@app.route("/internal/support/passengers")
def search_passengers():
    last_name = request.args.get("last_name")
    if not last_name or len(last_name) > 100:
        abort(400)                                   # input validation (not the injection defence)
    rows = db.execute(QUERY, (last_name,)).fetchall()  # SQL text and data are sent separately
    return jsonify(rows)
