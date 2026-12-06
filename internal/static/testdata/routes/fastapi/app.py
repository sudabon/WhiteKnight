from fastapi import APIRouter, FastAPI

app = FastAPI()
router = APIRouter(prefix="/v1")


@router.get("/orders/{order_id}")
def get_order(order_id: str):
    return {"id": order_id}


app.include_router(router, prefix="/api")


@app.post("/items")
async def create_item():
    return {"created": True}
