"""Fixture: Flask handlers that fetch rows with SQLAlchemy without an owner check."""

from flask import Flask, jsonify
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session

from .models import Invoice, Order, Shipment

app = Flask(__name__)
engine = create_engine("sqlite://")


@app.get("/orders/<int:id>")
def get_order(id: int):
    with engine.connect() as conn:
        order = conn.execute(
            text("SELECT o.id, o.item FROM orders o WHERE o.id = :id"),
            {"id": id},
        ).first()
    return jsonify(id=order.id, item=order.item)


@app.get("/invoices/<int:id>")
def get_invoice(id: int):
    with Session(engine) as session:
        invoice = session.get(Invoice, id)
    return jsonify(id=invoice.id, owner=invoice.owner)


@app.get("/shipments/<int:id>")
def get_shipment(id: int):
    with Session(engine) as session:
        shipment = session.query(Shipment).filter(Shipment.id == id).first()
        orders = session.scalars(select(Order).where(Order.id == shipment.order_id)).all()
    return jsonify(id=shipment.id, orders=len(orders))
