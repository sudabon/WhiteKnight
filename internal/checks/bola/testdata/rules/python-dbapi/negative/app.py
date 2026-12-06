"""Fixture: FastAPI handlers with an owner check or without a path-parameter source."""

import psycopg
from fastapi import Depends, FastAPI, Query

app = FastAPI()


def connect():
    return psycopg.connect("")


def require_token():
    return {"id": 1}


# Code comparison after the fetch.
@app.get("/orders/{id}")
def get_order(id: str, principal: dict = Depends(require_token)):
    with connect() as conn:
        order = conn.execute("SELECT id, user_id, item FROM orders WHERE id = %s", (int(id),)).fetchone()
    if order is None or order["user_id"] != principal["id"]:
        return {"error": "not_found"}
    return {"id": order["id"], "item": order["item"]}


# Only the dependency-injected principal and a query parameter reach the fetch.
@app.get("/shops/{shop}/profile")
def get_profile(shop: str, principal: dict = Depends(require_token), q: str = Query("")):
    with connect() as conn:
        user = conn.execute("SELECT id, name FROM users WHERE id = %s AND name LIKE %s", (principal["id"], q)).fetchone()
    return {"shop": shop, "id": user[0], "name": user[1]}


# Query condition.
@app.get("/invoices/{id}")
def get_invoice(id: int, principal: dict = Depends(require_token)):
    with connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT id, total FROM invoices WHERE id = %(id)s AND tenant_id = %(tenant)s", {"id": id, "tenant": principal["id"]})
        return cur.fetchone()
