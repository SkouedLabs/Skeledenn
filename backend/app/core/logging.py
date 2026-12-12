"""JSON logs on stdout, one object per line, with the request id.

Never log: passwords, tokens, API keys, session ids, TOTP secrets or codes, decrypted values,
LLM prompts or answers. Log identifiers and outcomes instead.
"""

import json
import logging
import re
import sys
from datetime import UTC, datetime

from app.core.request_context import current_request_id, current_user_id

_STANDARD = set(vars(logging.makeLogRecord({})).keys()) | {"message", "asctime"}
# Last line of defence if a secret ever reaches a log call.
_REDACT = re.compile(r"(sat_[A-Za-z0-9_-]{20,}|enc:v1:[A-Za-z0-9+/=]+|Bearer\s+\S+)")


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry: dict[str, object] = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname.lower(),
            "logger": record.name,
            "msg": _REDACT.sub("[redacted]", record.getMessage()),
            "request_id": current_request_id(),
            "user_id": current_user_id(),
        }
        for key, value in vars(record).items():
            if key not in _STANDARD and not key.startswith("_"):
                entry[key] = value
        if record.exc_info:
            entry["exc"] = _REDACT.sub("[redacted]", self.formatException(record.exc_info))
        return json.dumps(entry, default=str)


def configure_logging(level: str = "INFO") -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(level)
    for name in ("uvicorn", "uvicorn.error"):
        logging.getLogger(name).handlers = []
        logging.getLogger(name).propagate = True
    # Access logs come from our middleware, with the request id and the user.
    logging.getLogger("uvicorn.access").disabled = True
