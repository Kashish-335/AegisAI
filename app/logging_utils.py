"""Structured secret-safe JSON logging and correlation ID propagation."""
from __future__ import annotations

import contextvars
import json
import logging
import re
import time
import uuid
from contextlib import contextmanager
from typing import Any

_CORRELATION_ID: contextvars.ContextVar[str | None] = contextvars.ContextVar("aegis_correlation_id", default=None)
_ORG_ID: contextvars.ContextVar[int | None] = contextvars.ContextVar("aegis_org_id", default=None)

_CORR_RE = re.compile(r"^[A-Za-z0-9._\-]{1,64}$")

_SENSITIVE_KEY_RE = re.compile(
    r"(password|passwd|secret|token|api_key|apikey|authorization|x-admin-key|x-siem-key|x-api-key|jwt|credential|private_key)",
    re.I,
)
_SECRET_VALUE_PATTERNS = [
    re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*", re.I),
    re.compile(r"\bagk_[A-Za-z0-9_\-]{8,}"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"\bgsk_[A-Za-z0-9_\-]{16,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"(postgres(?:ql)?|redis|mysql|amqp)://[^:\s]+:[^@\s]+@", re.I),
]


def sanitize_correlation_id(raw: str | None) -> str:
    if raw and _CORR_RE.match(raw.strip()):
        return raw.strip()
    return uuid.uuid4().hex


def get_correlation_id() -> str | None:
    return _CORRELATION_ID.get()


def set_correlation_id(cid: str | None) -> contextvars.Token:
    return _CORRELATION_ID.set(cid)


def get_log_org_id() -> int | None:
    return _ORG_ID.get()


def set_log_org_id(org_id: int | None) -> contextvars.Token:
    return _ORG_ID.set(org_id)


@contextmanager
def correlation_context(correlation_id: str | None = None, org_id: int | None = None):
    cid = sanitize_correlation_id(correlation_id) if correlation_id is not None else (get_correlation_id() or uuid.uuid4().hex)
    tok_c = _CORRELATION_ID.set(cid)
    tok_o = _ORG_ID.set(org_id if org_id is not None else get_log_org_id())
    try:
        yield cid
    finally:
        _ORG_ID.reset(tok_o)
        _CORRELATION_ID.reset(tok_c)


def redact_secrets_in_text(text: str) -> str:
    out = text
    for pat in _SECRET_VALUE_PATTERNS:
        if pat.pattern.startswith("(postgres"):
            out = pat.sub(r"\1://[REDACTED]:[REDACTED]@", out)
        elif "Bearer" in pat.pattern:
            out = pat.sub("Bearer [REDACTED]", out)
        else:
            out = pat.sub("[REDACTED]", out)
    return out


def sanitize_data(value: Any, *, key_hint: str = "", depth: int = 0) -> Any:
    if depth > 6:
        return "[TRUNCATED]"
    if key_hint and _SENSITIVE_KEY_RE.search(key_hint):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {str(k): sanitize_data(v, key_hint=str(k), depth=depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [sanitize_data(v, key_hint=key_hint, depth=depth + 1) for v in value]
    if isinstance(value, str):
        return redact_secrets_in_text(value)
    return value


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": round(time.time(), 3),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_secrets_in_text(record.getMessage()),
        }
        cid = getattr(record, "correlation_id", None) or get_correlation_id()
        if cid:
            payload["correlation_id"] = cid
        org_id = getattr(record, "org_id", None)
        if org_id is None:
            org_id = get_log_org_id()
        if org_id is not None:
            payload["org_id"] = org_id
        extra = getattr(record, "structured_extra", None)
        if isinstance(extra, dict) and extra:
            payload["extra"] = sanitize_data(extra)
        if record.exc_info:
            payload["exc_type"] = record.exc_info[0].__name__ if record.exc_info[0] else "Exception"
        return json.dumps(payload, default=str)


def get_logger(name: str = "aegisai") -> logging.Logger:
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(JsonFormatter())
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False
    return logger


def log_event(logger: logging.Logger, level: int, message: str, **extra: Any) -> None:
    logger.log(level, message, extra={"structured_extra": extra})
