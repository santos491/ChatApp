"""
Rate limiting centralizado: payloads HTTP 429 estándar y alertas por abuso.

Almacenamiento configurable vía RATE_LIMIT_STORAGE_URI (memory:// o redis://).
"""

import logging
import re
from datetime import datetime, timezone
from typing import Callable, Optional

from starlette.requests import Request

# SEG-AUTH-02: pattern that matches a Python object repr, e.g.
# "<slowapi.wrappers.Limit object at 0xffff4f32c850>"
_OBJECT_REPR_RE = re.compile(r"<[^>]+object at 0x[0-9a-fA-F]+>")


def _sanitize_limit_value(raw) -> str:
    """Convert a rate-limit value to a safe scalar string (SEG-AUTH-02).

    Accepts an int, a plain string, or a slowapi Limit / RateLimitItem object.
    Returns a clean numeric-or-rate string; never exposes Python object repr.
    """
    if isinstance(raw, int):
        return str(raw)
    if isinstance(raw, str):
        # Reject anything that looks like a Python object repr
        if _OBJECT_REPR_RE.search(raw) or ("<" in raw and "object at" in raw):
            return "unknown"
        return raw
    # Try to extract the inner RateLimitItem (slowapi Limit wraps it in .limit)
    inner = getattr(raw, "limit", None)
    if inner is not None:
        candidate = str(inner)  # e.g. "10 per 1 minute"
        if not _OBJECT_REPR_RE.search(candidate) and "object at" not in candidate:
            return candidate
    # Fallback: str() of the object itself
    candidate = str(raw)
    if _OBJECT_REPR_RE.search(candidate) or "object at" in candidate:
        return "unknown"
    return candidate

logger = logging.getLogger(__name__)

SECURITY_EVENT_RATE_LIMIT_EXCEEDED = "SECURITY_EVENT_RATE_LIMIT_EXCEEDED"

RATE_LIMIT_MESSAGE = (
    "Has excedido el límite de peticiones permitidas. Por favor, reintenta más tarde."
)


def build_rate_limit_payload(
    retry_after_seconds: int,
    *,
    scope: str = "api",
) -> dict:
    """Cuerpo JSON uniforme para respuestas HTTP 429."""
    return {
        "error": "too_many_requests",
        "message": RATE_LIMIT_MESSAGE,
        "retry_after_seconds": max(0, int(retry_after_seconds)),
        "scope": scope,
    }


def build_rate_limit_headers(
    *,
    retry_after_seconds: int,
    limit: int | str = "unknown",
    remaining: int = 0,
    reset: Optional[int] = None,
) -> dict:
    if reset is None:
        reset = int(datetime.now(timezone.utc).timestamp()) + max(1, retry_after_seconds)
    # SEG-AUTH-02: always sanitize the limit value before embedding it in a header
    safe_limit = _sanitize_limit_value(limit)
    return {
        "Retry-After": str(max(0, int(retry_after_seconds))),
        "X-RateLimit-Limit": safe_limit,
        "X-RateLimit-Remaining": str(remaining),
        "X-RateLimit-Reset": str(reset),
    }


def log_rate_limit_abuse(
    db,
    *,
    request: Request,
    scope: str,
    client_ip: str,
    actor_username: Optional[str] = None,
    actor_user_id: Optional[str] = None,
    detail: Optional[str] = None,
) -> None:
    """Registra alerta de abuso cuando se activa un límite de tasa."""
    path = request.url.path
    user_agent = (request.headers.get("User-Agent") or "")[:512]
    username = actor_username or "anonymous"

    try:
        db.log_access_event(
            username=username,
            resource=f"rate_limit:{scope}",
            action=f"rate_limit_exceeded:{path}",
            allowed=False,
            client_ip=client_ip,
        )
        if actor_user_id and hasattr(db, "log_security_audit_event"):
            db.log_security_audit_event(
                event_type=SECURITY_EVENT_RATE_LIMIT_EXCEEDED,
                actor_user_id=actor_user_id,
                actor_username=username,
                status="FAILURE",
                ip_address=client_ip,
                user_agent=user_agent,
                details=detail or scope,
            )
    except Exception as exc:
        logger.error("No se pudo registrar alerta de rate limit: %s", exc)

    logger.warning(
        "RATE_LIMIT_ABUSE | scope=%s | path=%s | ip=%s | user=%s | detail=%s",
        scope,
        path,
        client_ip,
        username,
        detail,
    )


def make_composite_key(
    request: Request,
    *,
    client_ip_getter: Callable[[Request], str],
    user_id_getter: Callable[[Request], Optional[str]],
    prefix: str = "api",
) -> str:
    """Clave compuesta IP + user_id para ventanas de rate limiting."""
    ip = client_ip_getter(request)
    user_id = user_id_getter(request)
    if user_id:
        return f"{prefix}:{ip}:user:{user_id}"
    return f"{prefix}:{ip}:anon"
