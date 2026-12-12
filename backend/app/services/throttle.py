"""Failed-attempt throttling for login and MFA, per account and per client address.

In memory: valid for one backend process. Several replicas need a shared store (PostgreSQL table
or Redis); see docs/security/threat-model.md.
"""

import threading
import time
from collections import deque

from app.core.errors import AppError

WINDOW_SECONDS = 15 * 60
LIMITS = {"user": 5, "ip": 30, "mfa": 5}


class Throttle:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._failures: dict[str, deque[float]] = {}

    def _recent(self, key: str, now: float) -> deque[float]:
        entries = self._failures.setdefault(key, deque())
        while entries and entries[0] < now - WINDOW_SECONDS:
            entries.popleft()
        return entries

    def check(self, keys: list[str]) -> None:
        now = time.monotonic()
        with self._lock:
            for key in keys:
                kind = key.split(":", 1)[0]
                entries = self._recent(key, now)
                if len(entries) >= LIMITS[kind]:
                    retry = int(entries[0] + WINDOW_SECONDS - now) + 1
                    raise AppError(
                        429,
                        "too_many_attempts",
                        "Too many failed attempts. Try again later.",
                        {"Retry-After": str(retry)},
                    )

    def fail(self, keys: list[str]) -> None:
        now = time.monotonic()
        with self._lock:
            for key in keys:
                self._recent(key, now).append(now)

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._failures.clear()


throttle = Throttle()
