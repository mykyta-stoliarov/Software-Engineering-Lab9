"""VULNERABLE version (variant 4): support tool searches passengers by last name.

Kept only to demonstrate the SQL injection. Do not deploy.
"""
from flask import Flask, jsonify, request

from injection.db import make_db

app = Flask(__name__)
db = make_db()


@app.route("/internal/support/passengers")
def search_passengers():
    last_name = request.args.get("last_name")
    query = f"SELECT id, email, phone, miles_balance FROM passengers " \
            f"WHERE last_name = '{last_name}'"          # <-- INJECTION: user input becomes SQL code
    rows = db.execute(query).fetchall()
    return jsonify(rows)
