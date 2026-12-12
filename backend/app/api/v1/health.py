from fastapi import APIRouter, Depends
from sqlalchemy import text

from app.api.deps import DB, PUBLIC, require
from app.core.errors import AppError

router = APIRouter(prefix="/health", tags=["health"])


@router.get("/live", dependencies=[Depends(require(PUBLIC))])
def live() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/ready", dependencies=[Depends(require(PUBLIC))])
def ready(db: DB) -> dict[str, str]:
    try:
        db.execute(text("SELECT 1"))
    except Exception as e:
        raise AppError(503, "not_ready", "Database unavailable.") from e
    return {"status": "ok"}
