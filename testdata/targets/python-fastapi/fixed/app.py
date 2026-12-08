"""Customer orders and a product search."""

import logging
import os
import re
import time
from contextlib import asynccontextmanager

import psycopg
from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row
from starlette.exceptions import HTTPException as StarletteHTTPException

ORDER_ID = re.compile(r"^[1-9][0-9]{0,8}$")
DATABASE_URL = os.environ.get("DATABASE_URL", "")

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("ordersapi")

tokens: dict[str, dict] = {}


class Unauthorized(Exception):
    """The bearer token is missing or unknown."""


def connect() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL, connect_timeout=2, row_factory=dict_row)


def load_tokens() -> None:
    """Reads the users once at startup, waiting for the database."""
    deadline = time.monotonic() + 60
    while True:
        try:
            with connect() as conn:
                for row in conn.execute("SELECT id, name, role, api_token FROM users"):
                    tokens[row["api_token"]] = {"id": row["id"], "name": row["name"], "role": row["role"]}
            return
        except psycopg.Error as err:
            if time.monotonic() > deadline:
                raise
            log.warning("waiting for the database: %s", err)
            time.sleep(1)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    load_tokens()
    yield


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


def error(status: int, code: str) -> JSONResponse:
    return JSONResponse({"error": code}, status_code=status)


@app.exception_handler(Unauthorized)
async def handle_unauthorized(_request: Request, _exc: Unauthorized) -> JSONResponse:
    return error(401, "unauthorized")


@app.exception_handler(RequestValidationError)
async def handle_validation(_request: Request, _exc: RequestValidationError) -> JSONResponse:
    return error(400, "bad_request")


@app.exception_handler(StarletteHTTPException)
async def handle_http(_request: Request, exc: StarletteHTTPException) -> JSONResponse:
    if exc.status_code == 404:
        return error(404, "not_found")
    if exc.status_code == 405:
        return error(405, "method_not_allowed")
    if exc.status_code < 500:
        return error(400, "bad_request")
    return error(500, "internal")


@app.exception_handler(Exception)
async def handle_internal(request: Request, exc: Exception) -> JSONResponse:
    # Details go to the log only.
    log.error("%s %s: %s", request.method, request.url.path, exc)
    return error(500, "internal")


def require_token(request: Request) -> dict:
    header = request.headers.get("authorization", "")
    principal = tokens.get(header[len("Bearer "):]) if header.startswith("Bearer ") else None
    if principal is None:
        raise Unauthorized()
    return principal


@app.get("/healthz")
def healthz():
    try:
        with connect() as conn:
            conn.execute("SELECT 1")
    except psycopg.Error as err:
        log.warning("health check: %s", err)
        return error(503, "unavailable")
    return {"status": "ok"}


@app.get("/orders/{id}")
def get_order(id: str, principal: dict = Depends(require_token)):
    if not ORDER_ID.match(id):
        return error(400, "bad_request")
    with connect() as conn:
        order = conn.execute(
            "SELECT o.id, u.name AS owner, o.user_id, o.item, o.quantity, o.total_cents"
            " FROM orders o JOIN users u ON u.id = o.user_id WHERE o.id = %s",
            (int(id),),
        ).fetchone()
    if order is None:
        return error(404, "not_found")
    if order["user_id"] != principal["id"]:
        return error(404, "not_found")
    return {
        "id": order["id"],
        "owner": order["owner"],
        "item": order["item"],
        "quantity": order["quantity"],
        "total_cents": order["total_cents"],
    }


@app.get("/products/search")
def search_products(category: str | None = None):
    if not category:
        return error(400, "bad_request")
    with connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT id, name, category, price_cents FROM products WHERE category = %s ORDER BY id", (category,))
        rows = cur.fetchall()
    return [
        {"id": p["id"], "name": p["name"], "category": p["category"], "price_cents": p["price_cents"]}
        for p in rows
    ]
