"""
Política CORS estricta (RECON-04).

Carga orígenes explícitos desde entorno y evita emitir
Access-Control-Allow-Credentials sin un Access-Control-Allow-Origin válido.
"""

from __future__ import annotations

import logging
import os
from typing import Iterable

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

logger = logging.getLogger(__name__)

_DEFAULT_DEV_ORIGINS = ("http://localhost:3000", "http://localhost:5173")
_CORS_ALLOW_METHODS = ("GET", "POST", "PUT", "DELETE", "OPTIONS")
_CORS_ALLOW_HEADERS = ("Content-Type", "Authorization")


def load_allowed_cors_origins() -> list[str]:
    """
    Resuelve la whitelist CORS desde variables de entorno.

    Prioridad:
      1. FRONTEND_URL (un solo origen explícito de despliegue)
      2. ALLOWED_CORS_ORIGINS o ALLOWED_ORIGINS (lista separada por comas)
      3. Defaults de desarrollo local
    """
    frontend_url = (os.getenv("FRONTEND_URL") or "").strip()
    if frontend_url:
        return [frontend_url]

    raw = (os.getenv("ALLOWED_CORS_ORIGINS") or os.getenv("ALLOWED_ORIGINS") or "").strip()
    if raw:
        origins = [origin.strip() for origin in raw.split(",") if origin.strip()]
    else:
        origins = list(_DEFAULT_DEV_ORIGINS)

    if "*" in origins:
        logger.warning(
            "ALLOWED_ORIGINS contiene '*'. Con allow_credentials=True los navegadores "
            "rechazan la combinación; use dominios explícitos en producción."
        )
    return origins


def _validate_origins_for_credentials(origins: Iterable[str]) -> None:
    normalized = [origin.strip() for origin in origins if origin.strip()]
    if not normalized:
        raise RuntimeError("La whitelist CORS no puede estar vacía.")
    if "*" in normalized:
        raise RuntimeError(
            "No se permite ALLOWED_ORIGINS='*' junto con allow_credentials=True (RECON-04)."
        )


def strip_orphan_cors_credentials(response: Response) -> None:
    """
    RECON-04: elimina Access-Control-Allow-Credentials si no hay Allow-Origin.
    Debe invocarse en el middleware más externo (último en procesar la respuesta).
    """
    if response.headers.get("access-control-allow-origin"):
        return
    for key in list(response.headers.keys()):
        if key.lower() == "access-control-allow-credentials":
            del response.headers[key]
            break


class CorsCredentialsGuardMiddleware(BaseHTTPMiddleware):
    """Middleware externo que aplica strip_orphan_cors_credentials tras CORSMiddleware."""

    async def dispatch(self, request: Request, call_next) -> Response:
        response = await call_next(request)
        strip_orphan_cors_credentials(response)
        return response


def configure_cors(app: FastAPI, allowed_origins: list[str] | None = None) -> list[str]:
    """Registra CORSMiddleware con whitelist explícita desde entorno."""
    origins = list(allowed_origins or load_allowed_cors_origins())
    _validate_origins_for_credentials(origins)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=True,
        allow_methods=list(_CORS_ALLOW_METHODS),
        allow_headers=list(_CORS_ALLOW_HEADERS),
    )
    logger.info("CORS configurado para orígenes: %s", ", ".join(origins))
    return origins
