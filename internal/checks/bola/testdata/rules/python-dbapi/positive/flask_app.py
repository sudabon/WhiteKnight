"""Fixture: a Flask handler that fetches a row with a DB-API cursor without an owner check."""

import sqlite3

from flask import Flask, jsonify

app = Flask(__name__)


@app.route("/invoices/<int:invoice_id>")
def get_invoice(invoice_id):
    cur = sqlite3.connect("app.db").cursor()
    cur.execute("SELECT id, total FROM invoices WHERE id = :id", {"id": invoice_id})
    return jsonify(cur.fetchone())
