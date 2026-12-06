"""Fixture: FastAPI handlers that fetch rows by a path parameter without an owner check."""

import psycopg
from fastapi import Depends, FastAPI, Path

app = FastAPI()


def connect():
    return psycopg.connect("")


def require_token():
    return {"id": 1}


@app.get("/orders/{id}")
def get_order(id: str, principal: dict = Depends(require_token)):
    with connect() as conn:
        order = conn.execute(
            "SELECT o.id, o.item FROM orders o JOIN users u ON u.id = o.user_id WHERE o.id = %s",
            (int(id),),
        ).fetchone()
    return {"id": order[0], "item": order[1]}


@app.get("/carts/{cart_id}")
def get_cart(cart_id: int = Path(...)):
    with connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT id, owner FROM carts WHERE id = %s", (cart_id,))
        cart = cur.fetchone()
    # A comparison against a literal is not an owner check.
    if cart["owner"] is None:
        return {"id": cart["id"]}
    return {"id": cart["id"], "owner": cart["owner"]}
