"""Application entry point: python -m uvicorn app.main:app"""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.routing import APIRoute, iter_route_contexts

from app.api import mcp, middleware
from app.api.deps import declared_permission
from app.api.v1 import router as v1_router
from app.core import crypto, errors
from app.core.config import get_settings
from app.core.db import session_factory
from app.core.logging import configure_logging
from app.services import settings_store
from app.services.bootstrap import ensure_admin

log = logging.getLogger("app")


def api_routes(app: FastAPI) -> list[tuple[str, set[str], APIRoute]]:
    """Every API route with its effective path (FastAPI keeps included routers lazily)."""
    found: list[tuple[str, set[str], APIRoute]] = []
    for ctx in iter_route_contexts(app.routes):
        route = ctx.original_route
        if isinstance(route, APIRoute):
            found.append((ctx.path or route.path, set(ctx.methods or route.methods or ()), route))
    return found


def check_routes(app: FastAPI) -> None:
    """Deny by default: a route that declares no permission (or several) stops the startup."""
    routes = api_routes(app)
    if not routes:
        raise RuntimeError("no API route found: the permission check cannot run")
    for path, methods, route in routes:
        if len(declared_permission(route)) != 1:
            raise RuntimeError(f"route {sorted(methods)} {path} must declare exactly one permission")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    crypto.master_key()  # fail fast without a usable master key
    if not crypto.self_test():
        raise RuntimeError("encryption self-test failed")
    with session_factory()() as db:
        ensure_admin(db)
        settings_store.load(db)
        db.commit()
    log.info("started", extra={"environment": get_settings().environment})
    yield


def create_app(run_lifespan: bool = True) -> FastAPI:
    settings = get_settings()
    configure_logging()
    app = FastAPI(
        title="Skeledenn",
        lifespan=lifespan if run_lifespan else None,
        openapi_url="/api/openapi.json" if settings.openapi_enabled else None,
        docs_url="/api/docs" if settings.openapi_enabled else None,
        redoc_url=None,
    )
    errors.install(app)
    middleware.install(app)
    app.include_router(v1_router)
    app.include_router(mcp.router)
    check_routes(app)
    return app


app = create_app()
