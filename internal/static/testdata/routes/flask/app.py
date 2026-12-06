from flask import Blueprint, Flask

app = Flask(__name__)
bp = Blueprint("orders", __name__, url_prefix="/orders")


@bp.route("/<int:order_id>")
def get_order(order_id: int):
    return {"id": order_id}


@bp.route("/batch", methods=["POST", "PUT"])
def batch_orders():
    return {"ok": True}


app.register_blueprint(bp, url_prefix="/api")


@app.get("/healthz")
def healthz():
    return {"status": "ok"}
