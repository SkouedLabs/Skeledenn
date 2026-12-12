"""Deny by default: every route declares one permission, and none answers an anonymous caller."""

import re

import pytest
from fastapi import APIRouter, FastAPI

from app.api.deps import PUBLIC, declared_permission
from app.main import api_routes, check_routes, create_app

APP = create_app(run_lifespan=False)
PROTECTED = [(sorted(m)[0], path) for path, m, route in api_routes(APP) if declared_permission(route) != [PUBLIC]]


def test_every_route_declares_exactly_one_permission() -> None:
    routes = api_routes(APP)
    assert len(routes) > 20
    for path, _, route in routes:
        assert len(declared_permission(route)) == 1, path


def test_startup_refuses_an_undeclared_route() -> None:
    app = FastAPI()
    router = APIRouter()

    @router.get("/open")
    def open_route() -> dict[str, str]:
        return {}

    app.include_router(router)
    with pytest.raises(RuntimeError, match="must declare exactly one permission"):
        check_routes(app)


@pytest.mark.parametrize(("method", "path"), PROTECTED)
def test_protected_routes_reject_anonymous(client, method: str, path: str) -> None:  # type: ignore[no-untyped-def]
    url = re.sub(r"\{[^}]+\}", "00000000-0000-0000-0000-000000000000", path)
    response = client.request(method, url, json={})
    assert response.status_code == 401, response.text
    assert response.json()["error"]["code"] == "unauthenticated"


def test_security_headers(client) -> None:  # type: ignore[no-untyped-def]
    response = client.get("/api/v1/health/live")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Cache-Control"] == "no-store"
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
    assert response.headers["X-Request-ID"]


def test_openapi_disabled_by_default(client) -> None:  # type: ignore[no-untyped-def]
    assert client.get("/api/openapi.json").status_code == 404
    assert client.get("/api/docs").status_code == 404
