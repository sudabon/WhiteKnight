"""Fixture: Flask handlers whose SQLAlchemy access carries the owner condition."""

from flask import Flask, g, jsonify
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session

from .models import Invoice, Order, Shipment

app = Flask(__name__)
engine = create_engine("sqlite://")


# Query condition.
@app.get("/orders/<int:id>")
def get_order(id: int):
    with engine.connect() as conn:
        order = conn.execute(
            text("SELECT o.id, o.item FROM orders o" " WHERE o.id = :id AND o.user_id = :uid"),
            {"id": id, "uid": g.user.id},
        ).first()
    return jsonify(id=order.id, item=order.item)


# ORM filter with keyword arguments.
@app.get("/invoices/<int:id>")
def get_invoice(id: int):
    with Session(engine) as session:
        invoice = session.query(Invoice).filter_by(id=id, owner_id=g.user.id).one()
    return jsonify(id=invoice.id)


# ORM condition written as a comparison.
@app.get("/shipments/<int:id>")
def get_shipment(id: int):
    with Session(engine) as session:
        shipment = session.scalars(select(Shipment).where(Shipment.id == id, Shipment.TenantId == g.user.tenant_id)).first()
    return jsonify(id=shipment.id)


# Code comparison with "is not".
@app.get("/orders/<int:id>/items")
def get_items(id: int):
    with Session(engine) as session:
        order = session.get(Order, id)
    if order.owner is not g.user:
        return jsonify(error="not_found"), 404
    return jsonify(items=order.items)
