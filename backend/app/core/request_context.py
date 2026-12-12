"""Per-request values available to logs and error responses."""

from contextvars import ContextVar

_request_id: ContextVar[str] = ContextVar("request_id", default="-")
_user_id: ContextVar[str] = ContextVar("user_id", default="-")


def current_request_id() -> str:
    return _request_id.get()


def set_request_id(value: str) -> None:
    _request_id.set(value)


def current_user_id() -> str:
    return _user_id.get()


def set_user_id(value: str) -> None:
    _user_id.set(value)
