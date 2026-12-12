"""HTTP middleware: request id, body size limit, CSRF, security headers, access log."""

import logging
import time
import uuid
from collections.abc import Awaitable, Callable

from fastapi import FastAPI, Request, Response

from app.core.config import get_settings
from app.core.errors import error_response
from app.core.request_context import set_request_id, set_user_id

log = logging.getLogger("app.access")
UNSAFE = {"POST", "PUT", "PATCH", "DELETE"}

SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def csrf_problem(request: Request) -> str | None:
    """CSRF defence for cookie-authenticated requests.

    - Origin, when the browser sends it, must be one of BACKEND_ALLOWED_ORIGINS (also blocks DNS
      rebinding on /mcp).
    - Unless the request carries a Bearer API key and no session cookie, it must have
      X-Requested-With: XMLHttpRequest. A cross-site page cannot add that header without a CORS
      preflight, which this API never approves.
    """
    origin = request.headers.get("origin")
    if origin is not None and origin not in get_settings().allowed_origins:
        return "origin not allowed"
    bearer = request.headers.get("authorization", "")[:7].lower() == "bearer "
    if bearer and "__Host-session" not in request.cookies:
        return None
    if request.headers.get("x-requested-with") != "XMLHttpRequest":
        return "missing X-Requested-With"
    return None


def install(app: FastAPI) -> None:
    @app.middleware("http")
    async def security(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        request_id = str(uuid.uuid4())
        set_request_id(request_id)
        set_user_id("-")
        started = time.perf_counter()
        length = request.headers.get("content-length")
        if length is not None and (not length.isdigit() or int(length) > get_settings().max_body_bytes):
            response: Response = error_response(413, "payload_too_large", "Request body too large.")
        elif request.method in UNSAFE and (problem := csrf_problem(request)):
            log.warning("csrf check failed", extra={"reason": problem, "path": request.url.path})
            response = error_response(403, "csrf_failed", "Request refused (cross-site request protection).")
        else:
            response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        response.headers["X-Request-ID"] = request_id
        log.info(
            "request",
            extra={
                "method": request.method,
                "path": request.url.path,
                "status": response.status_code,
                "duration_ms": round((time.perf_counter() - started) * 1000, 1),
                "user_id": getattr(request.state, "user_id", "-"),
            },
        )
        return response
