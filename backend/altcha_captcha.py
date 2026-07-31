"""Integración ALTCHA (https://altcha.org/) — generación y verificación de retos HMAC."""

from __future__ import annotations

import logging
import os

from altcha import create_challenge, verify_solution

logger = logging.getLogger(__name__)

_APP_ENV = os.getenv("APP_ENV", "production").lower()
ALTCHA_HMAC_KEY = (os.getenv("ALTCHA_HMAC_KEY") or "").strip()
ALTCHA_SKIP_VERIFY = os.getenv("ALTCHA_SKIP_VERIFY", "").lower() in ("1", "true", "yes", "on")

ALTCHA_CLIENT_MESSAGES = frozenset({
    "Verificación anti-bot requerida.",
    "Verificación anti-bot inválida o expirada. Inténtelo de nuevo.",
    "Verificación anti-bot expirada. Inténtelo de nuevo.",
    "Verificación anti-bot no disponible. Contacte al administrador.",
})


def _is_non_production_env() -> bool:
    return _APP_ENV in ("development", "dev", "local", "test")


def _is_placeholder_key(key: str) -> bool:
    lowered = key.lower()
    return not key or lowered.startswith("replace-with-") or "change-me" in lowered


def should_bypass_altcha(payload: str | None) -> bool:
    """Omite verificación en desarrollo/pruebas cuando está configurado explícitamente."""
    if ALTCHA_SKIP_VERIFY:
        if not _is_non_production_env():
            logger.warning("ALTCHA_SKIP_VERIFY activo fuera de desarrollo")
        else:
            logger.info("ALTCHA omitido: ALTCHA_SKIP_VERIFY activo (APP_ENV=%s)", _APP_ENV)
        return True
    if _is_non_production_env() and (_is_placeholder_key(ALTCHA_HMAC_KEY) or not ALTCHA_HMAC_KEY):
        logger.info(
            "ALTCHA omitido: ALTCHA_HMAC_KEY no configurada o es placeholder (APP_ENV=%s)",
            _APP_ENV,
        )
        return True
    return False


def validate_altcha_production_config() -> None:
    """Alerta en arranque si producción no tiene clave HMAC real."""
    if _is_non_production_env():
        return
    if _is_placeholder_key(ALTCHA_HMAC_KEY):
        logger.warning(
            "Producción: configure ALTCHA_HMAC_KEY con un secreto aleatorio de al menos 32 caracteres."
        )


def build_altcha_challenge() -> dict:
    if not ALTCHA_HMAC_KEY or _is_placeholder_key(ALTCHA_HMAC_KEY):
        raise RuntimeError("ALTCHA_HMAC_KEY no configurada")
    # Probabilistic PoW (no fixed counter): solvable in the browser in ~1s.
    # Passing counter forces deterministic mode with a high counter (5k–10k) and a
    # 16-byte key prefix, which browsers cannot brute-force before the widget timeout.
    challenge = create_challenge(
        algorithm="PBKDF2/SHA-256",
        cost=5_000,
        hmac_secret=ALTCHA_HMAC_KEY,
    )
    return challenge.to_dict()


async def verify_altcha(payload: str | None, client_ip: str) -> tuple[bool, str]:
    """Verifica el payload base64 del widget ALTCHA. Retorna (éxito, mensaje_de_error)."""
    normalized = (payload or "").strip()

    if should_bypass_altcha(normalized or None):
        return True, ""

    if not normalized:
        return False, "Verificación anti-bot requerida."

    if not ALTCHA_HMAC_KEY or _is_placeholder_key(ALTCHA_HMAC_KEY):
        logger.error(
            "ALTCHA_HMAC_KEY no configurada o es placeholder en APP_ENV=%s (IP hash=%s)",
            _APP_ENV,
            client_ip[:8] if client_ip else "unknown",
        )
        return False, "Verificación anti-bot no disponible. Contacte al administrador."

    result = verify_solution(normalized, ALTCHA_HMAC_KEY)
    if result.verified:
        return True, ""

    if result.expired:
        logger.warning("ALTCHA expirado (IP hash=%s)", client_ip[:8] if client_ip else "unknown")
        return False, "Verificación anti-bot expirada. Inténtelo de nuevo."

    logger.warning("ALTCHA rechazado en %s (IP hash=%s)", _APP_ENV, client_ip[:8] if client_ip else "unknown")
    return False, "Verificación anti-bot inválida o expirada. Inténtelo de nuevo."
