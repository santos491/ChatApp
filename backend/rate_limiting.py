"""
Rate limiting centralizado: payloads HTTP 429 estándar y alertas por abuso.

Almacenamiento configurable vía RATE_LIMIT_STORAGE_URI (memory:// o redis://).
"""

import logging
from datetime import datetime, timezone
from typing import Callable, Optional

from starlette.requests import Request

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
    return {
        "Retry-After": str(max(0, int(retry_after_seconds))),
        "X-RateLimit-Limit": str(limit),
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
