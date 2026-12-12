import json
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse

from app.api.deps import DB, PUBLIC, require
from app.core.config import get_settings
from app.core.errors import AppError
from app.services import mcp
from app.services.rbac import Principal

router = APIRouter(tags=["mcp"])


async def _body(request: Request) -> Any:
    try:
        return json.loads(await request.body())
    except ValueError:
        return None


def _serve(principal: Principal, db: Any, message: Any, admin: bool) -> Response:
    if not principal.via_api_key:
        raise AppError(401, "api_key_required", "MCP requires an API key (Authorization: Bearer).")
    if message is None:
        return JSONResponse(mcp._error(None, mcp.PARSE_ERROR, "parse error"), status_code=400)
    if isinstance(message, list):
        return JSONResponse(mcp._error(None, mcp.INVALID_REQUEST, "batches are not supported"), status_code=400)
    answer = mcp.handle(principal.for_mcp("mcp:admin" if admin else "mcp:use"), db, message, admin)
    if answer is None:
        return Response(status_code=202)
    return JSONResponse(answer)


@router.post("/mcp")
def mcp_user(db: DB, p: Annotated[Principal, Depends(require("mcp:use"))], message: Annotated[Any, Depends(_body)]) -> Response:
    if not get_settings().mcp_enabled:
        raise AppError(404, "not_found", "Not found.")
    return _serve(p, db, message, admin=False)


@router.post("/mcp/admin")
def mcp_admin(db: DB, p: Annotated[Principal, Depends(require("mcp:admin"))], message: Annotated[Any, Depends(_body)]) -> Response:
    if not get_settings().mcp_admin_enabled:
        raise AppError(404, "not_found", "Not found.")
    return _serve(p, db, message, admin=True)


@router.get("/mcp", dependencies=[Depends(require(PUBLIC))])
@router.get("/mcp/admin", dependencies=[Depends(require(PUBLIC))])
def mcp_get() -> Response:
    # No server-initiated stream: the spec allows answering 405 here.
    return Response(status_code=405, headers={"Allow": "POST"})
