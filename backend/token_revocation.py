"""
Revocación server-side de JWT (B-02).

Almacena jti (o huella del token) en Redis con TTL = tiempo restante de expiración.
Fallback en memoria para desarrollo sin Redis.
"""

from __future__ import annotations

import hashlib
import logging
import os
import time
from datetime import datetime, timezone
from typing import Optional

logger = logging.getLogger(__name__)

_REDIS_PREFIX = "jwt:revoked:"
_memory_revoked: dict[str, float] = {}
_redis_client = None
_redis_unavailable_logged = False


def _storage_uri() -> str:
    return (
        os.getenv("JWT_REVOKE_STORAGE_URI")
        or os.getenv("RATE_LIMIT_STORAGE_URI")
        or "memory://"
    )


def _get_redis():
    global _redis_client, _redis_unavailable_logged
    uri = _storage_uri()
    if not uri.startswith("redis://") and not uri.startswith("rediss://"):
        return None
    if _redis_client is not None:
        return _redis_client
    try:
        import redis

        _redis_client = redis.from_url(uri, decode_responses=True)
        _redis_client.ping()
        return _redis_client
    except Exception as exc:
        if not _redis_unavailable_logged:
            logger.warning(
                "Redis no disponible para revocación JWT (%s); usando caché en memoria.",
                exc,
            )
            _redis_unavailable_logged = True
        return None


def _token_fingerprint(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _revocation_key(jti: Optional[str], raw_token: str) -> str:
    if jti:
        return f"{_REDIS_PREFIX}{jti}"
    return f"{_REDIS_PREFIX}fp:{_token_fingerprint(raw_token)}"


def _ttl_seconds(expires_at: datetime) -> int:
    remaining = int((expires_at - datetime.now(timezone.utc)).total_seconds())
    return max(1, remaining)


def _memory_is_revoked(key: str) -> bool:
    exp = _memory_revoked.get(key)
    if exp is None:
        return False
    if exp <= time.time():
        _memory_revoked.pop(key, None)
        return False
    return True


def _memory_revoke(key: str, ttl: int) -> None:
    _memory_revoked[key] = time.time() + ttl


def revoke(jti: Optional[str], raw_token: str, expires_at: datetime) -> None:
    """Marca un JWT como revocado hasta su expiración natural."""
    if not raw_token:
        return
    key = _revocation_key(jti, raw_token)
    ttl = _ttl_seconds(expires_at)
    client = _get_redis()
    if client is not None:
        try:
            client.setex(key, ttl, "1")
            logger.info("JWT revocado server-side (jti=%s, ttl=%ds)", jti or "legacy", ttl)
            return
        except Exception as exc:
            logger.error("No se pudo revocar JWT en Redis: %s", exc)
    _memory_revoke(key, ttl)
    logger.info("JWT revocado en memoria (jti=%s, ttl=%ds)", jti or "legacy", ttl)


def is_revoked(jti: Optional[str], raw_token: str) -> bool:
    """True si el token fue invalidado por logout server-side."""
    if not raw_token:
        return False
    key = _revocation_key(jti, raw_token)
    client = _get_redis()
    if client is not None:
        try:
            return bool(client.exists(key))
        except Exception as exc:
            logger.error("No se pudo consultar denylist JWT en Redis: %s", exc)
    return _memory_is_revoked(key)
