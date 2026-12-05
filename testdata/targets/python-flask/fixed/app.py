"""Customer orders and a product search."""

import logging
import os
import re

from flask import Flask, jsonify, request
from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError

ORDER_ID = re.compile(r"^[1-9][0-9]{0,8}$")

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("ordersapi")

engine = create_engine(os.environ.get("DATABASE_URL", "").replace("postgres://", "postgresql+psycopg://", 1))

with engine.connect() as startup:
    tokens = {
        row.api_token: {"id": row.id, "name": row.name, "role": row.role}
        for row in startup.execute(text("SELECT id, name, role, api_token FROM users"))
    }

app = Flask(__name__)
app.json.sort_keys = False


def error(status: int, code: str):
    return jsonify(error=code), status


def authenticate():
    header = request.headers.get("Authorization", "")
    return tokens.get(header[len("Bearer "):]) if header.startswith("Bearer ") else None


@app.errorhandler(404)
def handle_not_found(_err):
    return error(404, "not_found")


@app.errorhandler(Exception)
def handle_internal(err):
    # Details go to the log only.
    log.error("%s %s: %s", request.method, request.path, err)
    return error(500, "internal")


@app.get("/healthz")
def healthz():
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except SQLAlchemyError as err:
        log.warning("health check: %s", err)
        return error(503, "unavailable")
    return jsonify(status="ok")


@app.get("/orders/<int:id>")
def get_order(id: int):
    principal = authenticate()
    if principal is None:
        return error(401, "unauthorized")
    if not ORDER_ID.match(str(id)):
        return error(400, "bad_request")
    with engine.connect() as conn:
        order = conn.execute(
            text(
                "SELECT o.id, u.name AS owner, o.user_id, o.item, o.quantity, o.total_cents"
                " FROM orders o JOIN users u ON u.id = o.user_id WHERE o.id = :id AND o.user_id = :uid"
            ),
            {"id": id, "uid": principal["id"]},
        ).first()
    if order is None:
        return error(404, "not_found")
    return jsonify(
        id=order.id, owner=order.owner, item=order.item, quantity=order.quantity, total_cents=order.total_cents
    )


@app.get("/products/search")
def search_products():
    category = request.args.get("category", "")
    if not category:
        return error(400, "bad_request")
    with engine.connect() as conn:
        rows = conn.execute(
            text("SELECT id, name, category, price_cents FROM products WHERE category = :category ORDER BY id"),
            {"category": category},
        ).all()
    return jsonify([{"id": p.id, "name": p.name, "category": p.category, "price_cents": p.price_cents} for p in rows])
