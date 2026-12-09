from __future__ import annotations

import json
import logging
import logging.handlers
import socket
import sys
import time
from pathlib import Path
from typing import Any

from aegis.errors import redact_urls

# Module loggers are named aegis.<module>; configuring this parent gives all of them
# the same JSON handlers and level.
PACKAGE_LOGGER = "aegis"
LOG_FILE_MAX_BYTES = 10 * 1024 * 1024
LOG_FILE_BACKUPS = 3


def log_safe(value: object) -> str:
    """`value` as text that cannot start a new log line: CR and LF become visible escapes.

    The JSON formatter already escapes them in what it writes; this keeps request-supplied
    text single-line for any other handler too.
    """
    return str(value).replace("\r", "\\r").replace("\n", "\\n")


class JsonFormatter(logging.Formatter):
    def __init__(self, service: str = "aegis") -> None:
        super().__init__()
        self.service = service

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created)),
            "level": record.levelname.lower(),
            "service": getattr(record, "service", self.service),
            "host": socket.gethostname(),
            "message": redact_urls(record.getMessage()),
        }
        for key in ("request_id", "route", "status", "duration_ms", "fault", "dependency"):
            value = getattr(record, key, None)
            if value is not None:
                payload[key] = value
        if record.exc_info:
            payload["exception"] = redact_urls(self.formatException(record.exc_info))
        return json.dumps(payload, separators=(",", ":"))


class QueryRedactingFilter(logging.Filter):
    """
    Hide the query string of chosen paths in uvicorn's access log.

    The access log records the whole request line, and the OIDC callback's query holds the
    authorization code and state. Attach it to the "uvicorn.access" logger.
    """

    def __init__(self, paths: frozenset[str] | set[str]) -> None:
        super().__init__()
        self.paths = frozenset(paths)

    def filter(self, record: logging.LogRecord) -> bool:
        # uvicorn logs (client, method, path with query, HTTP version, status).
        args = record.args
        if isinstance(args, tuple) and len(args) == 5 and isinstance(args[2], str):
            path, _, query = args[2].partition("?")
            if query and path.rstrip("/") in self.paths:
                record.args = (*args[:2], f"{path}?[redacted]", *args[3:])
        return True


def configure_logging(service: str, log_path: str | None = None) -> logging.Logger:
    """
    Log JSON to stdout, and to a rotating file when a path is given.

    Returns the logger named after the service. The same handlers are attached to the
    "aegis" parent logger, so module loggers (incidents, supervisor, remediation,
    agent) are formatted, labelled with this service and written at INFO too.
    """
    formatter = JsonFormatter(service)
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stdout)]
    if log_path:
        Path(log_path).parent.mkdir(parents=True, exist_ok=True)
        handlers.append(
            logging.handlers.RotatingFileHandler(
                log_path, maxBytes=LOG_FILE_MAX_BYTES, backupCount=LOG_FILE_BACKUPS
            )
        )
    logger = logging.getLogger(service)
    for target in (logger, logging.getLogger(PACKAGE_LOGGER)):
        target.setLevel(logging.INFO)
        target.handlers.clear()
        for handler in handlers:
            handler.setFormatter(formatter)
            target.addHandler(handler)
    logger.propagate = False
    return logger
