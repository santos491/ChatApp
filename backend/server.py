"""Servidor API REST para exponer el motor RAG local a React con Auth, Carga y Monitoreo Real."""

import os
import re
import json
import ipaddress
import shutil
import secrets
import hmac
import hashlib
import base64
import uuid
import logging
import smtplib
import asyncio
import time
import threading
from dataclasses import dataclass
from email.message import EmailMessage
from pathlib import Path
from typing import List, Optional
from datetime import datetime, timedelta, timezone
from fastapi import BackgroundTasks, FastAPI, HTTPException, UploadFile, File, Form, Depends, Query
from fastapi.exceptions import RequestValidationError
from cors_policy import CorsCredentialsGuardMiddleware, configure_cors
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response
from slowapi import Limiter
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from rate_limiting import (
    build_rate_limit_headers,
    build_rate_limit_payload,
    log_rate_limit_abuse,
)
from pydantic import BaseModel, ConfigDict, Field, validator
import httpx
import requests

from config import (
    LLM_MODEL,
)
from security import (
    detect_prompt_injection, sanitize_llm_output, SAFE_REFUSAL_MESSAGE,
    AttemptTracker, hash_identifier, escape_untrusted_prompt_data,
    mask_pii_in_messages, mask_pii_in_text,
    sanitize_html_content,
    detect_misinformation_response, SAFE_MISINFORMATION_MESSAGE,
    build_public_source_reference,
    detect_sensitive_inventory_leak,
    SAFE_INVENTORY_LEAK_MESSAGE,
    strip_sensitive_rag_text,
    is_rag_sensitive_field,
)
from security_audit import (
    SECURITY_EVENT_ADMIN_CREATED,
    SECURITY_EVENT_ADMIN_DELETED,
    SECURITY_EVENT_ADMIN_PASSWORD_RESET,
    SECURITY_EVENT_ADMIN_PROMOTION_BLOCKED,
    SECURITY_EVENT_ADMIN_ROLE_PROMOTED,
    STATUS_FAILURE,
    STATUS_SUCCESS,
    log_security_event,
)
from privileged_admin import authorize_privileged_admin_operation
import auth as auth_module
from auth import (
    require_auth,
    require_admin,
    require_admin_directory,
    get_authenticated_user,
    get_username_from_token,
    issue_session_cookies,
    revoke_request_tokens,
    revoke_token_raw,
    clear_auth_cookie,
    extract_refresh_token,
    decode_jwt_token,
    TOKEN_TYPE_REFRESH,
)

# Configurar logging para seguridad
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Aseguramos la conexión interna con Ollama dentro de Docker.
os.environ.setdefault("OLLAMA_BASE_URL", "http://ollama:11434")
os.environ.setdefault("LLM_MODEL", LLM_MODEL)
os.environ.setdefault("EMBEDDING_MODEL", "nomic-embed-text:latest")

# Importamos tu infraestructura nativa existente
# Importamos tu infraestructura nativa existente
from rag_engine import RAGEngine
from altcha_captcha import (
    ALTCHA_CLIENT_MESSAGES,
    build_altcha_challenge,
    validate_altcha_production_config,
    verify_altcha,
)

# H-02: CSP connect-src estricta en producción; localhost solo en desarrollo local.
_APP_ENV = os.getenv("APP_ENV", "production").lower()
_CSP_CONNECT_SRC_EXTRA = [
    origin.strip()
    for origin in os.getenv("CSP_CONNECT_SRC_EXTRA", "").split()
    if origin.strip()
]

# Cloudflare Turnstile — claves de prueba oficiales (https://developers.cloudflare.com/turnstile/troubleshooting/testing/)
_TURNSTILE_TEST_SECRET_KEYS = frozenset({
    "1x0000000000000000000000000000000AA",  # siempre pasa siteverify
    "2x0000000000000000000000000000000AA",  # siempre falla siteverify
    "3x0000000000000000000000000000000AA",  # token ya gastado (yields timeout/duplicate)
})
_TURNSTILE_BYPASS_TOKEN_PREFIXES = ("1x00000000000000000000", "2x00000000000000000000", "3x00000000000000000000")
_REGISTER_CAPTCHA_CLIENT_MESSAGES = frozenset({
    "Token de verificación anti-bot requerido.",
    "Verificación anti-bot inválida o expirada. Inténtelo de nuevo.",
    "Verificación anti-bot no disponible. Contacte al administrador.",
    "No se pudo verificar el CAPTCHA. Inténtelo más tarde.",
})
_LOGIN_PATHS = frozenset({"/api/login", "/api/auth/login"})
_LOGIN_FAILURE_DETAIL = "Credenciales inválidas."
LOGIN_MIN_RESPONSE_SECONDS = float(os.getenv("LOGIN_MIN_RESPONSE_SECONDS", "0.25"))


def _is_non_production_env() -> bool:
    return _APP_ENV in ("development", "testing", "dev", "test", "local")


def _get_turnstile_secret() -> str:
    return (os.getenv("TURNSTILE_SECRET_KEY") or os.getenv("CAPTCHA_SECRET_KEY") or "").strip()


def _is_turnstile_secret_placeholder(secret: str) -> bool:
    if not secret:
        return True
    return secret.lower().startswith("replace-with-")


def _is_turnstile_test_secret(secret: str) -> bool:
    return secret in _TURNSTILE_TEST_SECRET_KEYS


def _is_turnstile_skip_verify_enabled() -> bool:
    return os.getenv("TURNSTILE_SKIP_VERIFY", "").lower() in ("1", "true", "yes", "on")


def _registration_requires_turnstile() -> bool:
    return (
        os.getenv("ALLOW_PUBLIC_REGISTRATION", "false").lower() == "true"
        or os.getenv("ALLOW_BOOTSTRAP_REGISTRATION", "false").lower() == "true"
    )


def _validate_turnstile_production_config() -> None:
    """Alerta en arranque si producción habilita registro sin Turnstile real configurado."""
    if _is_non_production_env():
        return
    if _is_turnstile_skip_verify_enabled():
        logger.error(
            "TURNSTILE_SKIP_VERIFY está activo con APP_ENV=production; "
            "se ignorará — Turnstile sigue siendo obligatorio en producción."
        )
    if not _registration_requires_turnstile():
        return
    secret = _get_turnstile_secret()
    if not secret or _is_turnstile_secret_placeholder(secret):
        logger.error(
            "Producción: configure TURNSTILE_SECRET_KEY real cuando el registro está habilitado. "
            "Obtenga claves en https://dash.cloudflare.com/?to=/:account/turnstile"
        )
    elif _is_turnstile_test_secret(secret):
        logger.error(
            "Producción: TURNSTILE_SECRET_KEY es una clave de prueba de Cloudflare. "
            "Sustitúyala por el secret del widget de producción."
        )


def _turnstile_not_production_ready() -> bool:
    secret = _get_turnstile_secret()
    return (
        not secret
        or _is_turnstile_secret_placeholder(secret)
        or _is_turnstile_test_secret(secret)
    )


def _should_bypass_turnstile(token: Optional[str]) -> bool:
    """
    Omite Turnstile en desarrollo, con TURNSTILE_SKIP_VERIFY, claves de prueba/placeholder,
    o cuando el despliegue aún no tiene claves de producción (desbloqueo operativo de registro).
    """
    if _is_turnstile_skip_verify_enabled():
        if not _is_non_production_env():
            logger.warning("TURNSTILE_SKIP_VERIFY activo fuera de desarrollo")
        else:
            logger.info("Turnstile omitido: TURNSTILE_SKIP_VERIFY activo (APP_ENV=%s)", _APP_ENV)
        return True
    if _turnstile_not_production_ready():
        if not _is_non_production_env():
            logger.warning(
                "Turnstile omitido: secret placeholder o de prueba en APP_ENV=%s; "
                "configure claves reales antes de exponer registro público.",
                _APP_ENV,
            )
        else:
            logger.info(
                "Turnstile omitido: TURNSTILE_SECRET_KEY no configurada o es placeholder (APP_ENV=%s)",
                _APP_ENV,
            )
        return True
    if not _is_non_production_env():
        normalized_token = (token or "").strip()
        if normalized_token and any(
            normalized_token.startswith(prefix) for prefix in _TURNSTILE_BYPASS_TOKEN_PREFIXES
        ):
            logger.warning("Token de prueba Turnstile rechazado en producción")
            return False
        return False
    normalized_token = (token or "").strip()
    if normalized_token and any(
        normalized_token.startswith(prefix) for prefix in _TURNSTILE_BYPASS_TOKEN_PREFIXES
    ):
        logger.info("Turnstile omitido: token de prueba de Cloudflare (APP_ENV=%s)", _APP_ENV)
        return True
    return False


def _build_content_security_policy() -> str:
    connect_sources = ["'self'"]
    if _APP_ENV == "development":
        connect_sources.extend([
            "http://localhost:8001",
            "http://127.0.0.1:8001",
            "ws://localhost:8001",
            "ws://127.0.0.1:8001",
        ])
    connect_sources.extend(_CSP_CONNECT_SRC_EXTRA)
    connect_directive = "connect-src " + " ".join(dict.fromkeys(connect_sources))
    return "; ".join([
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self' 'unsafe-inline'",
        "object-src 'none'",
        connect_directive,
    ])


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        response = await call_next(request)
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Content-Security-Policy"] = _build_content_security_policy()
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        # SEG-AF-02: garantiza charset=utf-8 en todas las respuestas JSON para que
        # los navegadores no intenten inferir encoding y ejecuten payloads XSS.
        content_type = response.headers.get("Content-Type", "")
        if "application/json" in content_type and "charset" not in content_type:
            response.headers["Content-Type"] = "application/json; charset=utf-8"
        for exposed_header in ("Server", "X-Powered-By"):
            if exposed_header in response.headers:
                del response.headers[exposed_header]
        return response


class LoginBodyCacheMiddleware(BaseHTTPMiddleware):
    """
    Cachea el body JSON de login para que slowapi pueda limitar por username
    (SEG-AUTH-01) sin consumir el stream antes de FastAPI/Pydantic.
    """

    async def dispatch(self, request: Request, call_next) -> Response:
        if request.method == "POST" and request.url.path in _LOGIN_PATHS:
            body = await request.body()
            username = ""
            try:
                payload = json.loads(body)
                username = str(payload.get("username", "")).strip().lower()
            except (json.JSONDecodeError, TypeError, AttributeError):
                username = ""
            request.state.login_username = username

            async def receive():
                return {"type": "http.request", "body": body, "more_body": False}

            request._receive = receive
        return await call_next(request)


ENABLE_API_DOCS = os.getenv("ENABLE_API_DOCS", "false").lower() == "true"
ENABLE_STATS_ENDPOINT = os.getenv("ENABLE_STATS_ENDPOINT", "false").lower() == "true"
app = FastAPI(
    title="API de Soporte Técnico IA con RAG Local",
    docs_url="/docs" if ENABLE_API_DOCS else None,
    redoc_url="/redoc" if ENABLE_API_DOCS else None,
    openapi_url="/openapi.json" if ENABLE_API_DOCS else None,
)
app.add_middleware(SecurityHeadersMiddleware)

# Trusted Host (previene host header injection)
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=["localhost", "127.0.0.1", "*.trycloudflare.com"]
)

# 2. RUTAS Y EXCEPTION HANDLERS DESPUÉS DE LOS MIDDLEWARES
@app.get("/")
async def root():
    """Health check público; también permite verificar los headers del middleware."""
    return {"status": "ok"}

# Helpers y handler 429 (M-01) — los limiters se inicializan tras _get_client_ip.
def _format_retry_message(retry_after: int) -> str:
    if retry_after <= 0:
        return "Puedes volver a intentarlo ahora."
    if retry_after < 60:
        return f"Espera {retry_after} segundos antes de volver a intentar."
    minutes = max(1, (retry_after + 59) // 60)
    return f"Espera {minutes} minuto(s) antes de volver a intentar."


def _rate_limit_headers(status: dict) -> dict:
    return {
        "Retry-After": str(status["retry_after"]),
        "X-RateLimit-Limit": str(status["limit"]),
        "X-RateLimit-Remaining": str(status["remaining"]),
        "X-RateLimit-Reset": str(status["reset"]),
    }


def _raise_auth_rate_limit(
    tracker: AttemptTracker,
    request: Request,
    *keys: str,
    scope: str = "auth",
) -> None:
    """HTTP 429 con cabeceras estándar y payload informativo (M-01)."""
    statuses = [tracker.get_status(key) for key in keys]
    retry_after = max(s["retry_after"] for s in statuses)
    status = max(statuses, key=lambda s: s["failed_count"])
    client_ip = _get_client_ip(request)
    log_rate_limit_abuse(
        rag_engine.db_messages,
        request=request,
        scope=scope,
        client_ip=client_ip,
        detail=f"keys={','.join(keys)}",
    )
    raise HTTPException(
        status_code=429,
        detail=build_rate_limit_payload(retry_after, scope=scope),
        headers=build_rate_limit_headers(
            retry_after_seconds=retry_after,
            limit=status["limit"],
            remaining=0,
            reset=status["reset"],
        ),
    )


def rate_limit_exceeded_handler(request: Request, exc: RateLimitExceeded):
    """429 de slowapi con cabeceras informativas y alerta de abuso."""
    retry_after = int(getattr(exc, "retry_after", None) or 60)
    scope = "api"
    if request.url.path in _LOGIN_PATHS:
        scope = "login"
    elif request.url.path in ("/api/chat/stream", "/api/chat"):
        scope = "chat"
    elif request.url.path.startswith("/api/admin/") or request.url.path.startswith("/api/users"):
        scope = "admin"

    user = get_authenticated_user(request)
    log_rate_limit_abuse(
        rag_engine.db_messages,
        request=request,
        scope=scope,
        client_ip=_get_client_ip(request),
        actor_username=user.get("username") if user else None,
        actor_user_id=user.get("id") if user else None,
    )
    payload = build_rate_limit_payload(retry_after, scope=scope)
    # SEG-AUTH-02: extract a clean scalar from the Limit object instead of
    # passing the raw object, which would expose its repr in response headers.
    raw_limit = getattr(exc, "limit", None)
    if raw_limit is not None:
        # slowapi Limit objects wrap a RateLimitItem in their .limit attribute;
        # str(item) yields a human-readable rate like "10 per 1 minute".
        inner = getattr(raw_limit, "limit", None)
        if inner is not None:
            clean_limit = str(inner)
        else:
            clean_limit = str(raw_limit)
        # Final guard: reject anything that still looks like an object repr
        if "<" in clean_limit and "object at" in clean_limit:
            clean_limit = "unknown"
    else:
        clean_limit = "unknown"
    headers = build_rate_limit_headers(
        retry_after_seconds=retry_after,
        limit=clean_limit,
    )
    return JSONResponse(status_code=429, content=payload, headers=headers)

app.add_exception_handler(RateLimitExceeded, rate_limit_exceeded_handler)

@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    """
    Sanitiza los errores 422 de Pydantic/FastAPI (CWE-209): el detalle por defecto expone
    nombres exactos de campos, tipos esperados y mensajes de validación internos, lo que
    facilita la ingeniería inversa de la API. Se registra el detalle real solo en logs
    del servidor y se devuelve un mensaje genérico al cliente.

    H-01 (User Enumeration): para el endpoint de login, se devuelve siempre HTTP 401 con
    el mismo mensaje genérico que para credenciales incorrectas. Sin este ajuste, un
    atacante podría distinguir "usuario no válido por formato" (422) de "credenciales
    inválidas" (401) y usar ese delta de código HTTP como oráculo de enumeración.
    """
    logger.warning(f"Validation error en {request.url.path}: {exc.errors()}")
    if request.url.path in _LOGIN_PATHS:
        return JSONResponse(
            status_code=401,
            content={"detail": _LOGIN_FAILURE_DETAIL},
        )
    if request.url.path in ("/api/register", "/api/auth/register"):
        missing_altcha = any(
            err.get("loc") == ("body", "altcha")
            and err.get("type") in ("value_error.missing", "missing")
            for err in exc.errors()
        )
        if missing_altcha:
            return JSONResponse(
                status_code=400,
                content={"detail": "Token de verificación anti-bot requerido."},
            )
    return JSONResponse(
        status_code=422,
        content={"detail": "Estructura de solicitud no válida."}
    )

@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    """Evita exponer nombres de recursos, reglas internas o causas de autorización."""
    if exc.status_code == 429:
        content = exc.detail if isinstance(exc.detail, dict) and exc.detail.get("error") == "too_many_requests" else build_rate_limit_payload(
            int(exc.headers.get("Retry-After", "60")) if exc.headers else 60,
            scope="api",
        )
        return JSONResponse(
            status_code=429,
            content=content,
            headers=dict(exc.headers) if exc.headers else {},
        )
    generic_messages = {
        400: "Solicitud no válida.",
        401: "Autenticación requerida.",
        403: "Acceso denegado: permisos insuficientes.",
        404: "Recurso no encontrado.",
        413: "Solicitud demasiado grande.",
        429: "Demasiadas solicitudes. Intenta más tarde.",
        500: "Error interno.",
        503: "Servicio temporalmente no disponible.",
    }
    if exc.status_code >= 500:
        logger.error("HTTP %s en %s", exc.status_code, request.url.path)
    if isinstance(exc.detail, dict) and exc.detail.get("error") in (
        "registration_disabled",
        "invalid_conversation_id_format",
        "conversation_not_found",
        "admin_required",
        "service_saturated",
    ):
        return JSONResponse(status_code=exc.status_code, content=exc.detail)
    if (
        request.url.path in ("/api/register", "/api/auth/register")
        and exc.status_code == 400
        and isinstance(exc.detail, str)
        and exc.detail in (_REGISTER_CAPTCHA_CLIENT_MESSAGES | ALTCHA_CLIENT_MESSAGES)
    ):
        return JSONResponse(status_code=400, content={"detail": exc.detail})
    if request.url.path in _LOGIN_PATHS and exc.status_code == 401:
        return JSONResponse(status_code=401, content={"detail": _LOGIN_FAILURE_DETAIL})
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": generic_messages.get(exc.status_code, "Solicitud no válida.")},
    )

@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    logger.exception("Error no controlado en %s", request.url.path)
    return JSONResponse(status_code=500, content={"detail": "Error interno."})

_validate_turnstile_production_config()
validate_altcha_production_config()

MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB
ALLOWED_FILE_TYPES = {".xlsx", ".xls", ".pdf", ".txt", ".md", ".csv"}
REQUEST_TIMEOUT_SECONDS = 30  # Timeout para llamadas HTTP externas
MAX_UPLOAD_FILES = 5  # Máximo de archivos simultáneos

# SEG-AF-01 (OWASP LLM04): límites estrictos para reducir DoS por prompts largos
# y para acotar concurrencia de streams que consumen recursos del modelo.
CHAT_REQUEST_MAX_LENGTH = int(os.getenv("CHAT_REQUEST_MAX_LENGTH", "300"))
CHAT_STREAM_MAX_CONCURRENT = max(1, int(os.getenv("CHAT_STREAM_MAX_CONCURRENT", "4")))
CHAT_STREAM_BUSY_MESSAGE = "Servicio temporalmente saturado. Intenta nuevamente en unos segundos."
CHAT_STREAM_CONCURRENCY_SEMAPHORE = threading.BoundedSemaphore(CHAT_STREAM_MAX_CONCURRENT)

# CORS (RECON-04): whitelist explícita desde entorno; sin Allow-Credentials huérfano.
ALLOWED_ORIGINS = configure_cors(app)

# Inicializamos tu motor RAG
rag_engine = RAGEngine()

# Directorio temporal para procesar archivos subidos
TEMP_DIR = os.getenv("TEMP_UPLOAD_DIR", "./temp_uploads")
os.makedirs(TEMP_DIR, exist_ok=True)

# --- RATE LIMITING ROBUSTO (CWE-770 / M-01) ---
# Login: máx. LOGIN_SOFT_LIMIT fallos por LOGIN_WINDOW_MINUTES → HTTP 429.
LOGIN_SOFT_LIMIT = int(os.getenv("LOGIN_SOFT_LIMIT", "5"))
LOGIN_LOCKOUT_MINUTES = float(os.getenv("LOGIN_LOCKOUT_MINUTES", "1"))
LOGIN_WINDOW_MINUTES = float(os.getenv("LOGIN_WINDOW_MINUTES", "1"))
CHAT_RATE_LIMIT = os.getenv("CHAT_RATE_LIMIT", "15/minute")
CHAT_STREAM_RATE_LIMIT = os.getenv("CHAT_STREAM_RATE_LIMIT", "15/minute")
ADMIN_RATE_LIMIT = os.getenv("ADMIN_RATE_LIMIT", "30/minute")
REGISTER_SOFT_LIMIT = int(os.getenv("REGISTER_SOFT_LIMIT", "3"))
REGISTER_MEDIUM_LIMIT = int(os.getenv("REGISTER_MEDIUM_LIMIT", "5"))
REGISTER_ENDPOINT_LIMIT = os.getenv("REGISTER_ENDPOINT_LIMIT", "3/hour")
LOGIN_ATTEMPT_TRACKER = AttemptTracker(
    max_attempts=LOGIN_SOFT_LIMIT,
    base_lockout_minutes=LOGIN_LOCKOUT_MINUTES,
    window_minutes=LOGIN_WINDOW_MINUTES,
    progressive=False,
)
REGISTER_ATTEMPT_TRACKER = AttemptTracker(
    soft_limit=REGISTER_SOFT_LIMIT,
    medium_limit=REGISTER_MEDIUM_LIMIT,
    hard_lockout_minutes=float(os.getenv("REGISTER_HARD_LOCKOUT_MINUTES", "30")),
    window_minutes=float(os.getenv("REGISTER_WINDOW_MINUTES", "60")),
    progressive=True,
)
ALLOW_PUBLIC_REGISTRATION = os.getenv("ALLOW_PUBLIC_REGISTRATION", "false").lower() == "true"
ALLOW_BOOTSTRAP_REGISTRATION = os.getenv("ALLOW_BOOTSTRAP_REGISTRATION", "false").lower() == "true"
REGISTRATION_DISABLED_BODY = {
    "error": "registration_disabled",
    "message": "El registro público de cuentas está deshabilitado.",
}

# Admin creation guard: creating accounts with role=admin requires either
# ALLOW_ADMIN_CREATION=true OR a matching SUPER_ADMIN_CREATION_KEY header
# (X-Super-Admin-Key). Both default to disabled/empty.
ALLOW_ADMIN_CREATION = os.getenv("ALLOW_ADMIN_CREATION", "false").lower() == "true"
SUPER_ADMIN_CREATION_KEY = os.getenv("SUPER_ADMIN_CREATION_KEY", "").strip()

# Acceso administrativo a conversaciones de terceros — requiere justificación explícita.
ALLOW_ADMIN_CONVERSATION_AUDIT = os.getenv("ALLOW_ADMIN_CONVERSATION_AUDIT", "true").lower() == "true"
# Solo perfiles con permiso explícito ven PII sin enmascarar en respuestas de auditoría.
ALLOW_PII_UNMASKED_AUDIT = os.getenv("ALLOW_PII_UNMASKED_AUDIT", "false").lower() == "true"

# SEG-AUTH-01: solo confiar en CF-Connecting-IP cuando el tráfico entra por Cloudflare.
# Fuera de producción (o sin borde CF) un atacante podría inyectar esa cabecera.
TRUST_CF_CONNECTING_IP = os.getenv(
    "TRUST_CF_CONNECTING_IP",
    "true" if os.getenv("APP_ENV", "production").lower() == "production" else "false",
).lower() in ("1", "true", "yes", "on")

# --------------------------------------------------------------------------
# Obtención segura de IP de cliente para rate limiting
#
# IMPORTANTE — Por qué se descartan X-Forwarded-For, X-Real-IP y similares:
#   Cualquier cliente HTTP puede incluir estas cabeceras con valores arbitrarios
#   antes de que la petición llegue al servidor. Si el rate limiter confía en
#   ellas para identificar al cliente, un atacante solo necesita cambiar el valor
#   de X-Forwarded-For en cada intento (p. ej. 203.0.113.1, 203.0.113.2, …)
#   para obtener ventanas ilimitadas y ejecutar un ataque de fuerza bruta.
#
# Estrategia de confianza:
#   1. CF-Connecting-IP (presente ↔ tráfico pasa por Cloudflare):
#      Cloudflare establece esta cabecera con la IP real del cliente y elimina
#      cualquier CF-Connecting-IP que venga del cliente antes de añadir la suya.
#      No puede ser suplantada externamente cuando Cloudflare es el proxy de entrada.
#      Referencia: https://developers.cloudflare.com/fundamentals/reference/http-request-headers/
#
#   2. request.client.host (fallback — sin Cloudflare):
#      Dirección IP de la conexión TCP directa. Fiable en desarrollo local y
#      redes internas donde no hay proxy de borde. No puede ser falsificada
#      por la capa HTTP porque proviene del kernel.
#
# Se elimina la variable TRUST_PROXY_HEADERS porque confianza binaria en
# X-Forwarded-For sigue siendo explotable: un atacante puede prefijar IPs
# falsas y el proxy solo añade la suya al final, pero el código tomaba la
# primera IP de la lista, que es controlada por el cliente.
# --------------------------------------------------------------------------

def _is_plausible_client_ip(value: str) -> bool:
    """Valida IPv4/IPv6; rechaza listas o valores malformados."""
    candidate = (value or "").strip()
    if not candidate or "," in candidate or " " in candidate or len(candidate) > 45:
        return False
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False


def _get_client_ip(request: Request) -> str:
    """
    Devuelve la IP real del cliente de forma no falsificable para rate limiting.

    Prioridad:
      1. CF-Connecting-IP — solo si TRUST_CF_CONNECTING_IP=true (borde Cloudflare).
      2. request.client.host — IP de conexión TCP directa (desarrollo / red interna).

    X-Forwarded-For, X-Real-IP, X-Client-IP, True-Client-IP, Forwarded y similares
    son deliberadamente ignoradas porque los clientes pueden falsificarlas.
    """
    if TRUST_CF_CONNECTING_IP:
        cf_ip = request.headers.get("CF-Connecting-IP", "").strip()
        if cf_ip:
            if _is_plausible_client_ip(cf_ip):
                return cf_ip
            logger.warning(
                "CF-Connecting-IP malformado ignorado: %r — usando conexión directa",
                cf_ip[:80],
            )
    return request.client.host if request.client else "unknown"


auth_module.configure_auth(
    user_getter=lambda username: rag_engine.db_messages.get_user(username),
    client_ip_getter=_get_client_ip,
)

def _rate_limit_key(request: Request) -> str:
    """
    Clave de rate limiting compuesta: IP + usuario autenticado (si hay JWT válido).
    Lee el token desde la cookie httpOnly o el header Authorization (fallback para scripts).
    """
    ip = _get_client_ip(request)
    username = get_username_from_token(request)
    return f"{ip}:{username}" if username else ip

def _user_rate_limit_key(request: Request) -> str:
    """Clave estable por usuario autenticado; usa IP solo para rutas públicas."""
    user = get_authenticated_user(request)
    return f"user:{user['id']}" if user else f"ip:{_get_client_ip(request)}"


def _auth_login_key(client_ip: str, username: str) -> tuple[str, str]:
    """Claves compuestas IP+usuario para login (M-01)."""
    normalized = username.strip().lower()
    return f"{client_ip}:{normalized}", f"user:{hash_identifier(normalized)}"


def _login_username_from_request(request: Request) -> str:
    return getattr(request.state, "login_username", "") or ""


def _login_rate_limit_key(request: Request) -> str:
    """slowapi: límite compuesto IP + username (SEG-AUTH-01)."""
    ip = _get_client_ip(request)
    username = _login_username_from_request(request)
    if username:
        return f"login:{ip}:{username}"
    return f"login:{ip}"


def _login_username_rate_limit_key(request: Request) -> str:
    """slowapi: límite adicional solo por username (anti credential stuffing)."""
    username = _login_username_from_request(request)
    if username:
        return f"login:user:{username}"
    return f"login:anon:{_get_client_ip(request)}"


def _user_id_from_request(request: Request) -> Optional[str]:
    user = get_authenticated_user(request)
    return user.get("id") if user else None


def _composite_ip_user_key(request: Request) -> str:
    ip = _get_client_ip(request)
    user_id = _user_id_from_request(request)
    if user_id:
        return f"{ip}:user:{user_id}"
    return f"{ip}:anon"


def _admin_rate_limit_key(request: Request) -> str:
    """Clave compuesta para rutas administrativas sensibles."""
    ip = _get_client_ip(request)
    user = get_authenticated_user(request)
    if user:
        return f"admin:{ip}:user:{user['id']}"
    return f"admin:{ip}:anon"


# Rate limiter centralizado — Redis (RATE_LIMIT_STORAGE_URI) o memoria.
_RATE_LIMIT_STORAGE = os.getenv("RATE_LIMIT_STORAGE_URI", "memory://")
limiter = Limiter(key_func=_composite_ip_user_key, storage_uri=_RATE_LIMIT_STORAGE)
app.state.limiter = limiter
app.add_middleware(LoginBodyCacheMiddleware)
app.add_middleware(SlowAPIMiddleware)
# RECON-04: debe ser el último middleware añadido (externo) para sanitizar CORS al final.
app.add_middleware(CorsCredentialsGuardMiddleware)

# --- MODELOS DE CONTROL DE DATOS (Pydantic con VALIDACIÓN MEJORADA) ---

# DTO de respuesta para el directorio de usuarios (SEG-IDOR-02).
# Expone únicamente campos no sensibles; excluye password_hash, salt, tokens, etc.
class UserSummary(BaseModel):
    id: str
    username: str
    role: str
    created_at: Optional[str] = None

class UserListResponse(BaseModel):
    """Respuesta paginada del directorio de usuarios (solo admins)."""
    users: list[UserSummary]
    total: int
    limit: int
    offset: int

class AuthRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=8, max_length=255)
    altcha: Optional[str] = Field(default=None, max_length=65536)
    
    @validator("username")
    def username_alphanumeric(cls, v):
        if not v.replace("_", "").replace(".", "").replace("-", "").isalnum():
            raise ValueError("Username debe contener solo letras, números, _, . o -")
        return v

_PASSWORD_COMPLEXITY_RE = {
    "upper": re.compile(r"[A-Z]"),
    "lower": re.compile(r"[a-z]"),
    "digit": re.compile(r"\d"),
    "special": re.compile(r"[^A-Za-z0-9]"),
}

class RegisterRequest(AuthRequest):
    """
    Modelo canónico para POST /api/auth/register (alias legacy: /api/register).
    MEDIA 4 (CWE-306): contraseña fuerte, honeypot, ALTCHA y rate limit progresivo.
    """
    password: str = Field(..., min_length=12, max_length=255)
    website: Optional[str] = Field(default="", max_length=255)  # honeypot anti-bot
    email: str = Field(..., min_length=5, max_length=254)
    altcha: Optional[str] = Field(default=None, max_length=65536)

    @validator("email")
    def valid_email(cls, v):
        normalized = v.strip().lower()
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", normalized):
            raise ValueError("Email inválido")
        return normalized

    @validator("password")
    def password_complexity(cls, v):
        missing = [
            label
            for label, regex in (
                ("mayúsculas", _PASSWORD_COMPLEXITY_RE["upper"]),
                ("minúsculas", _PASSWORD_COMPLEXITY_RE["lower"]),
                ("números", _PASSWORD_COMPLEXITY_RE["digit"]),
                ("símbolos", _PASSWORD_COMPLEXITY_RE["special"]),
            )
            if not regex.search(v)
        ]
        if missing:
            raise ValueError(
                "La contraseña debe tener al menos 12 caracteres e incluir "
                "mayúsculas, minúsculas, números y símbolos."
            )
        return v

class ChatRequest(BaseModel):
    # SEG-IDOR-03: el cliente no puede elegir identidad; campos extra como
    # `username` se ignoran completamente y la identidad se toma del JWT.
    model_config = ConfigDict(extra="ignore")
    question: str = Field(
        ...,
        min_length=1,
        max_length=CHAT_REQUEST_MAX_LENGTH,
        description="Pregunta del usuario",
    )
    conversation_id: Optional[str] = Field(default=None, max_length=64)
    altcha: Optional[str] = Field(default=None, max_length=65536)


# SEG-AF-02 — Modelos de respuesta con validación de salida para prevenir Stored XSS.
# html.escape() como segunda línea de defensa: aunque save_message ya sanitiza en
# persistencia, el validator garantiza que ningún dato legacy sin escape llegue al cliente.
class ChatMessageOut(BaseModel):
    role: str
    content: str

    @validator("content")
    def escape_html_in_content(cls, v: str) -> str:
        """
        SEG-AF-02: escapa caracteres HTML especiales en la serialización de respuesta.

        Funciona como segunda línea de defensa (belt-and-suspenders):
        - Si el contenido viene de la BD (ya escapado por save_message), no contiene
          '<' ni '>' crudos, por lo que esta función lo devuelve intacto — evita
          el doble-escape (&amp;lt; → &lt;).
        - Si por alguna ruta el contenido llegara con HTML crudo (datos legacy o
          ruta de código que omitiera save_message), lo escapa aquí antes de enviarlo
          al cliente.
        """
        if "<" in v or ">" in v:
            return sanitize_html_content(v)
        return v

    @validator("role")
    def validate_role(cls, v: str) -> str:
        if v not in ("user", "assistant", "system"):
            raise ValueError("role inválido")
        return v


class ConversationMessagesResponse(BaseModel):
    status: str
    messages: List[ChatMessageOut]


# SEG-AI-03: DTO de fuentes públicas — única representación de fuentes RAG
# que puede salir al cliente. Elimina fragmentos crudos, prefijos de indexación,
# metadatos de backend y cualquier dato que revele el esquema interno del pipeline.
class PublicSourceDTO(BaseModel):
    """OWASP LLM02 / SEG-AI-03: Solo campos seguros para el cliente final."""
    title: str = Field(default="Base de conocimiento", max_length=120)
    category: Optional[str] = Field(default=None, max_length=80)
    snippet: Optional[str] = Field(default=None, max_length=300)


class PublicStreamMeta(BaseModel):
    """OWASP LLM06 / SEG-AI-04: Metadatos SSE públicos sin estado interno del pipeline."""
    conversation_id: str
    status: str = Field(default="processing", max_length=32)

    model_config = ConfigDict(extra="ignore")


class VerifyEmailRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=254)
    code: str = Field(..., min_length=6, max_length=6)

    @validator("email")
    def normalize_email(cls, v):
        normalized = v.strip().lower()
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", normalized):
            raise ValueError("Email inválido")
        return normalized

    @validator("code")
    def numeric_code(cls, v):
        if not v.isdigit():
            raise ValueError("Código inválido")
        return v

class ExcelRowUpdate(BaseModel):
    row_json: dict = Field(...)
    
    @validator("row_json")
    def validate_row_json(cls, v):
        if not isinstance(v, dict):
            raise ValueError("row_json debe ser un diccionario")
        # Limitar número de campos
        if len(v) > 50:
            raise ValueError("Demasiados campos en row_json")
        return v

class InventoryDeleteRequest(BaseModel):
    sku: str = Field(..., min_length=1, max_length=255)

# --- HELPERS DE ERROR (SIN STACK TRACES) ---
def sanitize_error(error: Exception) -> str:
    """Retorna mensaje de error genérico sin exponer detalles internos."""
    logger.error(f"Internal error: {type(error).__name__}: {str(error)}")
    return "Acceso denegado."


async def _verify_captcha(token: Optional[str], client_ip: str) -> tuple[bool, str]:
    """
    Verifica el payload ALTCHA enviado por el widget (campo `altcha`).
    Retorna (éxito, mensaje_de_error).
    """
    return await verify_altcha(token, client_ip)

def _send_verification_email(recipient: str, code: str) -> None:
    host = os.getenv("SMTP_HOST")
    sender = os.getenv("SMTP_FROM")
    if not host or not sender:
        raise RuntimeError("SMTP no configurado")
    port = int(os.getenv("SMTP_PORT", "587"))
    message = EmailMessage()
    message["Subject"] = "Código de verificación"
    message["From"] = sender
    message["To"] = recipient
    message.set_content(
        f"Tu código de verificación es: {code}\n"
        "Caduca en 15 minutos. Si no solicitaste esta cuenta, ignora este mensaje."
    )
    with smtplib.SMTP(host, port, timeout=REQUEST_TIMEOUT_SECONDS) as smtp:
        if os.getenv("SMTP_STARTTLS", "true").lower() == "true":
            smtp.starttls()
        username = os.getenv("SMTP_USERNAME")
        password = os.getenv("SMTP_PASSWORD")
        if username and password:
            smtp.login(username, password)
        smtp.send_message(message)


def _smtp_configured() -> bool:
    return bool((os.getenv("SMTP_HOST") or "").strip() and (os.getenv("SMTP_FROM") or "").strip())


def _raise_registration_disabled() -> None:
    raise HTTPException(status_code=403, detail=REGISTRATION_DISABLED_BODY)


def _registration_allowed(request: Request) -> tuple[bool, bool]:
    """
    Determina si el registro está permitido para esta petición.
    Retorna (permitido, is_bootstrap).
    """
    user_count = rag_engine.db_messages.count_users()
    is_bootstrap = user_count == 0
    if is_bootstrap:
        if ALLOW_BOOTSTRAP_REGISTRATION or _verify_admin_token(request):
            return True, True
        return False, True
    if ALLOW_PUBLIC_REGISTRATION or _verify_admin_token(request):
        return True, False
    return False, False


def _send_verification_email_background(username: str, recipient: str, code: str) -> None:
    """Envía el correo de verificación sin bloquear la respuesta HTTP."""
    try:
        _send_verification_email(recipient, code)
    except Exception:
        rag_engine.db_messages.delete_unverified_user(username)
        logger.exception(
            "Fallo al enviar verificación de email (usuario hash=%s)",
            hash_identifier(username),
        )

# --- ENDPOINTS DE AUTENTICACIÓN (Conexión directa a tu SQLite) ---
@app.get("/api/altcha-challenge")
@limiter.limit("120/minute")
async def altcha_challenge_endpoint(request: Request):
    """Genera un reto HMAC para el widget ALTCHA (proof-of-work en cliente)."""
    try:
        return build_altcha_challenge()
    except RuntimeError:
        logger.error("No se pudo generar reto ALTCHA: ALTCHA_HMAC_KEY ausente o inválida")
        raise HTTPException(
            status_code=503,
            detail="Verificación anti-bot no disponible. Contacte al administrador.",
        )


async def _register_handler(
    request: Request,
    payload: RegisterRequest,
    background_tasks: BackgroundTasks,
):
    """
    Registro canónico en POST /api/auth/register (alias legacy: /api/register).
    Por defecto deshabilitado (ALLOW_PUBLIC_REGISTRATION=false): responde 403 JSON
    explícito sin depender de SMTP ni exponer 503.
    """
    client_ip = _get_client_ip(request)
    allowed, is_bootstrap = _registration_allowed(request)
    if not allowed:
        _raise_registration_disabled()

    register_key = f"{client_ip}:{payload.username.strip().lower()}"
    email_key = f"email:{hash_identifier(payload.email)}"
    try:
        altcha_ok, altcha_error = await verify_altcha(payload.altcha, client_ip)
        if not altcha_ok:
            raise HTTPException(status_code=400, detail=altcha_error)

        # Honeypot: los formularios reales nunca rellenan este campo oculto.
        if payload.website:
            logger.warning(f"Registro bloqueado por honeypot (posible bot) desde IP hash={hash_identifier(client_ip)}")
            raise HTTPException(status_code=400, detail="Acceso denegado.")

        if (
            REGISTER_ATTEMPT_TRACKER.is_locked_out(register_key)
            or REGISTER_ATTEMPT_TRACKER.is_locked_out(email_key)
        ):
            _raise_auth_rate_limit(REGISTER_ATTEMPT_TRACKER, request, register_key, email_key, scope="register")

        if not _smtp_configured():
            logger.error("Registro habilitado pero SMTP no configurado")
            raise HTTPException(status_code=500, detail="Error interno.")

        role = 'admin' if is_bootstrap else 'user'
        exito = rag_engine.db_messages.register_user(
            payload.username,
            payload.password,
            role=role,
            email=payload.email,
            email_verified=False,
        )
        REGISTER_ATTEMPT_TRACKER.record(register_key, exito)
        REGISTER_ATTEMPT_TRACKER.record(email_key, exito)
        if not exito:
            raise HTTPException(status_code=400, detail="Acceso denegado.")
        verification_code = f"{secrets.randbelow(1_000_000):06d}"
        if not rag_engine.db_messages.set_email_verification_code(payload.username, verification_code):
            rag_engine.db_messages.delete_unverified_user(payload.username)
            raise HTTPException(status_code=500, detail="Error interno.")
        background_tasks.add_task(
            _send_verification_email_background,
            payload.username,
            payload.email,
            verification_code,
        )
        return {
            "status": "pending_verification",
            "message": "Revisa tu correo para verificar la cuenta.",
        }
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=400, detail="Acceso denegado.")

@app.post("/api/auth/register")
@limiter.limit(REGISTER_ENDPOINT_LIMIT, key_func=_get_client_ip)
async def auth_register_endpoint(
    request: Request,
    payload: RegisterRequest,
    background_tasks: BackgroundTasks,
):
    """Endpoint canónico de registro público (condicional por ALLOW_PUBLIC_REGISTRATION)."""
    return await _register_handler(request, payload, background_tasks)

@app.post("/api/register")
@limiter.limit(REGISTER_ENDPOINT_LIMIT, key_func=_get_client_ip)
async def register_endpoint_legacy(
    request: Request,
    payload: RegisterRequest,
    background_tasks: BackgroundTasks,
):
    """Alias legacy de POST /api/auth/register — misma lógica y límites."""
    return await _register_handler(request, payload, background_tasks)

@app.post("/api/register/verify")
@limiter.limit(REGISTER_ENDPOINT_LIMIT, key_func=_get_client_ip)
async def verify_registration_endpoint(request: Request, payload: VerifyEmailRequest):
    if not ALLOW_PUBLIC_REGISTRATION and not ALLOW_BOOTSTRAP_REGISTRATION:
        _raise_registration_disabled()
    client_ip = _get_client_ip(request)
    key = f"{client_ip}:verify:{hash_identifier(payload.email)}"
    if REGISTER_ATTEMPT_TRACKER.is_locked_out(key):
        _raise_auth_rate_limit(REGISTER_ATTEMPT_TRACKER, request, key, scope="register_verify")
    verified = rag_engine.db_messages.verify_email_code(payload.email, payload.code)
    REGISTER_ATTEMPT_TRACKER.record(key, verified)
    if not verified:
        raise HTTPException(status_code=400, detail="Código inválido o expirado.")
    return {"status": "success", "message": "Cuenta verificada. Ya puedes iniciar sesión."}

async def _login_handler(request: Request, payload: AuthRequest):
    """
    Verifica las credenciales del operador contra las firmas hash de SQLite.
    Rate limit progresivo por IP+username (M-01). El JWT se establece en cookie httpOnly.
    H-01: tiempo mínimo de respuesta para neutralizar oráculos de timing.
    """
    started = time.perf_counter()
    client_ip = _get_client_ip(request)
    lockout_key, user_lockout_key = _auth_login_key(client_ip, payload.username)
    try:
        altcha_ok, altcha_error = await verify_altcha(payload.altcha, client_ip)
        if not altcha_ok:
            raise HTTPException(status_code=400, detail=altcha_error)

        if (
            LOGIN_ATTEMPT_TRACKER.is_locked_out(lockout_key)
            or LOGIN_ATTEMPT_TRACKER.is_locked_out(user_lockout_key)
        ):
            _raise_auth_rate_limit(
                LOGIN_ATTEMPT_TRACKER,
                request,
                lockout_key,
                user_lockout_key,
                scope="login",
            )

        valido = rag_engine.db_messages.verify_user(payload.username, payload.password)
        LOGIN_ATTEMPT_TRACKER.record(lockout_key, valido)
        LOGIN_ATTEMPT_TRACKER.record(user_lockout_key, valido)
        if not valido:
            if (
                LOGIN_ATTEMPT_TRACKER.is_locked_out(lockout_key)
                or LOGIN_ATTEMPT_TRACKER.is_locked_out(user_lockout_key)
            ):
                _raise_auth_rate_limit(
                    LOGIN_ATTEMPT_TRACKER,
                    request,
                    lockout_key,
                    user_lockout_key,
                    scope="login",
                )
            raise HTTPException(status_code=401, detail=_LOGIN_FAILURE_DETAIL)

        user = rag_engine.db_messages.get_user(payload.username)
        if not user:
            raise HTTPException(status_code=401, detail=_LOGIN_FAILURE_DETAIL)
        role = user["role"]

        response = JSONResponse(content={
            "status": "success",
            "message": "Inicio de sesión aprobado",
            "role": role,
            "username": user["username"],
        })
        issue_session_cookies(response, user["username"], role)
        return response
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Login error: {e}")
        raise HTTPException(status_code=401, detail=_LOGIN_FAILURE_DETAIL)
    finally:
        elapsed = time.perf_counter() - started
        remaining = LOGIN_MIN_RESPONSE_SECONDS - elapsed
        if remaining > 0:
            await asyncio.sleep(remaining)


@app.post("/api/auth/login")
@app.post("/api/login")
@limiter.limit("5/minute", key_func=_login_rate_limit_key)
@limiter.limit("5/minute", key_func=_login_username_rate_limit_key)
async def login_endpoint(request: Request, payload: AuthRequest):
    return await _login_handler(request, payload)


@app.get("/api/auth/me")
@limiter.limit("60/minute")
async def auth_me_endpoint(request: Request):
    """
    Valida la sesión activa leyendo el JWT desde la cookie httpOnly.
    Usado por el frontend para rehidratar el estado de usuario tras recargar la página.
    Devuelve 200 con authenticated=false cuando no hay sesión (evita 401 ruidoso en consola).
    """
    user = get_authenticated_user(request)
    if not user:
        return {"authenticated": False}
    return {"authenticated": True, "username": user["username"], "role": user["role"]}


def _verify_admin_token(request: Request) -> bool:
    """Sólo para uso condicional en /api/register. Todo lo demás usa require_admin."""
    user = get_authenticated_user(request)
    return bool(user and user["role"] == "admin")


def _require_admin_token(request: Request) -> None:
    """Legado – conservado sólo por compatibilidad. Preferir require_admin (Depends)."""
    if not _verify_admin_token(request):
        raise HTTPException(status_code=403, detail="Acceso denegado.")


# RBAC centralizado en auth.py: require_auth (isAuthenticated), require_admin (requireRole)


@app.post("/api/auth/logout")
@app.post("/api/logout")
@limiter.limit("30/minute")
async def logout_endpoint(request: Request, user: dict = Depends(require_auth)):
    """Invalida access + refresh tokens (denylist Redis) y elimina cookies httpOnly."""
    revoke_request_tokens(request)
    response = JSONResponse(content={"status": "success", "message": "Sesión cerrada."})
    clear_auth_cookie(response)
    return response


@app.post("/api/auth/refresh")
@limiter.limit("30/minute")
async def refresh_endpoint(request: Request):
    """Renueva el access token usando refresh_token httpOnly (rotación de sesión)."""
    refresh_token = extract_refresh_token(request)
    if not refresh_token:
        raise HTTPException(status_code=401, detail="Refresh token requerido.")
    payload = decode_jwt_token(refresh_token, expected_type=TOKEN_TYPE_REFRESH)
    if not payload or not payload.get("username"):
        raise HTTPException(status_code=401, detail="Refresh token inválido o expirado.")
    user = rag_engine.db_messages.get_user(payload["username"])
    if not user:
        raise HTTPException(status_code=401, detail="Refresh token inválido o expirado.")
    token_subject = payload.get("sub")
    if token_subject and not hmac.compare_digest(str(token_subject), str(user["id"])):
        raise HTTPException(status_code=401, detail="Refresh token inválido o expirado.")
    revoke_token_raw(refresh_token)
    response = JSONResponse(content={
        "status": "success",
        "username": user["username"],
        "role": user["role"],
    })
    issue_session_cookies(response, user["username"], user["role"])
    return response

# --- ENDPOINT DE CARGA E INDEXACIÓN VECTORIAL REAL ---
@app.post("/api/upload")
@limiter.limit("10/hour")
async def upload_endpoint(
    request: Request,
    files: List[UploadFile] = File(...),
    admin_user: dict = Depends(require_admin),
):
    """Recibe archivos de React y los inserta de forma segmentada en ChromaDB y tabla de inventario."""
    try:
        
        # Validación de número de archivos
        if len(files) > MAX_UPLOAD_FILES:
            raise HTTPException(status_code=400, detail="Acceso denegado.")
        
        total_chunks = 0
        processed_files = []
        products_inserted = 0

        for file in files:
            # Validación de tipo de archivo
            file_ext = os.path.splitext(file.filename)[1].lower()
            if file_ext not in ALLOWED_FILE_TYPES:
                logger.warning(f"Attempted upload of disallowed file type: {file_ext}")
                raise HTTPException(status_code=400, detail="Acceso denegado.")
            
            # Sanitizar nombre de archivo
            safe_filename = f"{uuid.uuid4()}_{os.path.basename(file.filename)}"
            temp_file_path = os.path.join(TEMP_DIR, safe_filename)
            
            try:
                # Validar tamaño de archivo antes de guardar
                size = 0
                with open(temp_file_path, "wb") as buffer:
                    while True:
                        chunk = await file.read(8192)
                        if not chunk:
                            break
                        size += len(chunk)
                        if size > MAX_FILE_SIZE:
                            os.remove(temp_file_path)
                            raise HTTPException(status_code=413, detail="Acceso denegado.")
                        buffer.write(chunk)
                
                # Procesar archivo y obtener chunks para ChromaDB
                num_added, source_name = rag_engine.ingest_file(file_path=temp_file_path)
                total_chunks += num_added
                
                # Si es Excel, procesar también para tabla inventario
                if file.filename.lower().endswith(('.xlsx', '.xls')):
                    try:
                        import pandas as pd
                        df = pd.read_excel(temp_file_path)
                        
                        # Normalizar nombres de columnas (case insensitive)
                        df.columns = df.columns.str.lower().str.strip()
                        
                        for idx, row in df.iterrows():
                            product_data = {
                                'sku': str(row.get('sku', f'SKU_{idx}')).strip()[:255],
                                'producto': str(row.get('producto', '')).strip()[:255],
                                'categoria': str(row.get('categoria', '')).strip()[:255],
                                'tipo': str(row.get('tipo', '')).strip()[:255] if 'tipo' in df.columns else '',
                                'especificacion': str(row.get('especificacion', '')).strip()[:1000] if 'especificacion' in df.columns else '',
                                'compatibilidad': str(row.get('compatibilidad', '')).strip()[:255] if 'compatibilidad' in df.columns else '',
                                'stock': int(row.get('stock', 0)) if pd.notna(row.get('stock')) else 0,
                                'precio_venta': float(row.get('precio_venta', 0)) if pd.notna(row.get('precio_venta')) else 0.0,
                                'ubicacion_almacen': str(row.get('ubicacion_almacen', '')).strip()[:255] if 'ubicacion_almacen' in df.columns else '',
                                'estado_producto': str(row.get('estado_producto', '')).strip()[:255] if 'estado_producto' in df.columns else '',
                                'descripcion': str(row.get('descripcion', '')).strip()[:2000] if 'descripcion' in df.columns else '',
                                'sugerencias_alternativas': str(row.get('sugerencias_alternativas', '')).strip()[:2000] if 'sugerencias_alternativas' in df.columns else ''
                            }
                            if rag_engine.db_messages.insert_or_update_product(product_data):
                                products_inserted += 1
                                _sync_inventory_chroma(product_data['sku'])
                    except Exception as e:
                        logger.error(f"Error procesando Excel: {e}")
                
                processed_files.append({"source": source_name, "chunks_added": num_added})
            finally:
                if os.path.exists(temp_file_path):
                    os.remove(temp_file_path)

        return {
            "status": "success",
            "message": f"{len(processed_files)} archivo(s) procesado(s).",
            "files_processed": len(processed_files),
            "chunks_added": total_chunks,
            "products_inserted": products_inserted,
            "sources": processed_files
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Upload error: {e}")
        raise HTTPException(status_code=400, detail="Acceso denegado.")

# ---------------------------------------------------------------------------
# SEG-IDOR-02 — Directorio de usuarios (solo administradores)
# ---------------------------------------------------------------------------

@app.get("/api/users/me")
@limiter.limit("30/minute")
async def users_me(request: Request, user: dict = Depends(require_auth)):
    """
    Devuelve el perfil del usuario autenticado.

    La identidad se deriva del claim `sub` del JWT verificado contra la BD;
    el cliente no puede alterar ningún parámetro para leer perfiles ajenos.
    """
    return UserSummary(
        id=str(user["id"]),
        username=user["username"],
        role=user["role"],
        created_at=user.get("created_at"),
    )


@app.get("/api/user/list")
@app.get("/api/users", response_model=UserListResponse)
@limiter.limit(ADMIN_RATE_LIMIT, key_func=_admin_rate_limit_key)
async def list_users(
    request: Request,
    limit: int = Query(default=50, ge=1, le=200, description="Máximo de usuarios por página"),
    offset: int = Query(default=0, ge=0, description="Desplazamiento para paginación"),
    admin_user: dict = Depends(require_admin_directory),
):
    """
    Directorio paginado de usuarios — restringido a administradores (SEG-IDOR-02).

    Parámetros de paginación:
    - **limit**: número máximo de registros (1–200, por defecto 50).
    - **offset**: índice de inicio (por defecto 0).

    Responde con 403 a cualquier rol que no sea `admin`.
    El DTO de respuesta excluye contraseñas, hashes y tokens internos.
    """
    users_page, total = rag_engine.db_messages.list_users_paginated(
        limit=limit, offset=offset
    )
    return UserListResponse(
        users=[UserSummary(**u) for u in users_page],
        total=total,
        limit=limit,
        offset=offset,
    )

@app.post("/api/user/role")
@limiter.limit(ADMIN_RATE_LIMIT, key_func=_admin_rate_limit_key)
async def change_user_role(
    request: Request,
    target_username: str = Form(...),
    new_role: str = Form(...),
    admin_user: dict = Depends(require_admin),
):
    """Permite al admin actualizar el rol de un usuario (solo degradación o cambios a 'user').

    La elevación a 'admin' está restringida al flujo privilegiado POST /api/admin/roles/promote.
    """
    target_username = target_username.strip().lower()
    new_role = new_role.strip().lower()
    client_ip = _get_client_ip(request)
    user_agent = request.headers.get("User-Agent")

    if new_role not in ['admin', 'user']:
        raise HTTPException(status_code=400, detail="El role debe ser 'admin' o 'user'.")

    if new_role == "admin":
        log_security_event(
            rag_engine.db_messages,
            event_type=SECURITY_EVENT_ADMIN_PROMOTION_BLOCKED,
            actor_user=admin_user,
            status=STATUS_FAILURE,
            target_username=target_username,
            ip_address=client_ip,
            user_agent=user_agent,
            details="attempted_via_standard_role_endpoint",
        )
        rag_engine.db_messages.log_access_event(
            username=admin_user["username"],
            resource=f"user:{target_username}",
            action="set_role:admin_blocked",
            allowed=False,
            client_ip=client_ip,
        )
        raise HTTPException(
            status_code=403,
            detail="La elevación a administrador requiere el flujo privilegiado "
                   "(POST /api/admin/roles/promote) con re-autenticación.",
        )

    target_user = rag_engine.db_messages.get_user(target_username)
    if (
        target_user
        and target_user["role"] == "admin"
        and new_role == "user"
        and rag_engine.db_messages.count_admins() <= 1
    ):
        rag_engine.db_messages.log_access_event(
            username=admin_user["username"],
            resource=f"user:{target_username}",
            action="demote_last_admin",
            allowed=False,
            client_ip=client_ip,
        )
        raise HTTPException(status_code=400, detail="Acceso denegado.")

    updated = rag_engine.db_messages.update_user_role(target_username, new_role)
    rag_engine.db_messages.log_access_event(
        username=admin_user["username"],
        resource=f"user:{target_username}",
        action=f"set_role:{new_role}",
        allowed=bool(updated),
        client_ip=client_ip,
    )
    if not updated:
        raise HTTPException(status_code=404, detail="Usuario no encontrado.")

    return {"status": "success", "message": f"Rol de {target_username} actualizado a {new_role}."}


# ---------------------------------------------------------------------------
# CRUD DE USUARIOS — solo accesible por administradores (require_admin)
# Creación estándar: rol 'user' únicamente. Admins → flujo privilegiado separado.
# ---------------------------------------------------------------------------

class StandardUserCreateRequest(BaseModel):
    """DTO restringido: sin campo 'role' para prevenir mass assignment."""
    username: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=8, max_length=255)
    email: Optional[str] = Field(default=None, max_length=254)

    class Config:
        extra = "forbid"

    @validator("username")
    def username_valid(cls, v):
        if not v.replace("_", "").replace(".", "").replace("-", "").isalnum():
            raise ValueError("Username inválido")
        return v.strip().lower()

    @validator("email")
    def email_valid(cls, v):
        if v is None:
            return v
        normalized = v.strip().lower()
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", normalized):
            raise ValueError("Email inválido")
        return normalized


class PrivilegedAdminCreateRequest(BaseModel):
    """
    Creación de cuenta por flujo privilegiado — requiere re-autenticación del actor.

    SEG-A-01: El campo `role` es opcional y por defecto `"user"` para evitar
    la asignación accidental de privilegios administrativos. Un admin puede
    pasar `"role": "admin"` explícitamente cuando necesite aprovisionar
    una cuenta con permisos elevados.
    """
    username: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=8, max_length=255)
    email: Optional[str] = Field(default=None, max_length=254)
    role: str = Field(
        default="user",
        description="Rol de la cuenta creada: 'user' (predeterminado) o 'admin'.",
    )
    current_admin_password: str = Field(..., min_length=1, max_length=255)

    class Config:
        extra = "forbid"

    @validator("username")
    def username_valid(cls, v):
        if not v.replace("_", "").replace(".", "").replace("-", "").isalnum():
            raise ValueError("Username inválido")
        return v.strip().lower()

    @validator("email")
    def email_valid(cls, v):
        if v is None:
            return v
        normalized = v.strip().lower()
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", normalized):
            raise ValueError("Email inválido")
        return normalized

    @validator("role")
    def role_valid(cls, v):
        """Solo se permiten los roles del sistema: 'user' y 'admin'."""
        v = v.strip().lower()
        if v not in ("user", "admin"):
            raise ValueError("El rol debe ser 'user' o 'admin'.")
        return v


class PrivilegedRolePromoteRequest(BaseModel):
    """Elevación a administrador — requiere re-autenticación del actor."""
    target_username: str = Field(..., min_length=3, max_length=255)
    current_admin_password: str = Field(..., min_length=1, max_length=255)

    class Config:
        extra = "forbid"

    @validator("target_username")
    def username_valid(cls, v):
        return v.strip().lower()


class AdminPasswordResetRequest(BaseModel):
    password: str = Field(..., min_length=8, max_length=255)


@app.post("/api/users")
@limiter.limit(ADMIN_RATE_LIMIT, key_func=_admin_rate_limit_key)
async def admin_create_user(
    request: Request,
    payload: StandardUserCreateRequest,
    admin_user: dict = Depends(require_admin),
):
    """Crea un usuario estándar (rol 'user') desde el panel de administración.

    La creación de cuentas con rol 'admin' está prohibida en este endpoint.
    Use POST /api/admin/system/users con re-autenticación.
    """
    client_ip = _get_client_ip(request)
    user_agent = request.headers.get("User-Agent")

    existing = rag_engine.db_messages.get_user(payload.username)
    if existing:
        raise HTTPException(status_code=409, detail="El usuario ya existe.")

    ok = rag_engine.db_messages.register_user(
        username=payload.username,
        password=payload.password,
        role="user",
        email=payload.email,
        email_verified=True,
    )
    if not ok:
        raise HTTPException(status_code=400, detail="No se pudo crear el usuario.")

    logger.info(
        "AUDIT admin_create_user | timestamp=%s | admin=%s | created=%s | role=user | ip=%s",
        datetime.now(timezone.utc).isoformat(),
        admin_user["username"],
        payload.username,
        client_ip,
    )
    rag_engine.db_messages.log_access_event(
        username=admin_user["username"],
        resource=f"user:{payload.username}",
        action="admin_create:user",
        allowed=True,
        client_ip=client_ip,
    )
    return {"status": "success", "message": f"Usuario '{payload.username}' creado con rol 'user'."}


@app.post("/api/admin/system/users", status_code=201)
@limiter.limit("5/minute", key_func=_admin_rate_limit_key)
async def privileged_create_admin_user(
    request: Request,
    payload: PrivilegedAdminCreateRequest,
    admin_user: dict = Depends(require_admin_directory),
):
    """
    Flujo privilegiado: crea una cuenta con re-autenticación obligatoria.

    SEG-A-01: El rol por defecto es ``user``; para crear una cuenta admin el
    actor debe enviar explícitamente ``"role": "admin"`` en el body.
    Solo usuarios con rol ``admin`` pueden ejecutar este endpoint (HTTP 403 en caso contrario).
    """
    client_ip = _get_client_ip(request)
    user_agent = request.headers.get("User-Agent")

    authorize_privileged_admin_operation(
        request,
        admin_user=admin_user,
        current_admin_password=payload.current_admin_password,
        db=rag_engine.db_messages,
        client_ip_getter=_get_client_ip,
        optional_super_admin_key=SUPER_ADMIN_CREATION_KEY if not ALLOW_ADMIN_CREATION else "",
        provided_super_admin_key=request.headers.get("X-Super-Admin-Key", ""),
    )

    existing = rag_engine.db_messages.get_user(payload.username)
    if existing:
        raise HTTPException(status_code=409, detail="El usuario ya existe.")

    ok = rag_engine.db_messages.register_user(
        username=payload.username,
        password=payload.password,
        role=payload.role,   # SEG-A-01: usa el rol del payload (por defecto "user")
        email=payload.email,
        email_verified=True,
    )
    if not ok:
        if payload.role == "admin":
            log_security_event(
                rag_engine.db_messages,
                event_type=SECURITY_EVENT_ADMIN_CREATED,
                actor_user=admin_user,
                status=STATUS_FAILURE,
                target_username=payload.username,
                ip_address=client_ip,
                user_agent=user_agent,
                details="register_failed",
            )
        raise HTTPException(status_code=400, detail="No se pudo crear el usuario.")

    created_user = rag_engine.db_messages.get_user(payload.username)
    if payload.role == "admin":
        log_security_event(
            rag_engine.db_messages,
            event_type=SECURITY_EVENT_ADMIN_CREATED,
            actor_user=admin_user,
            status=STATUS_SUCCESS,
            target_user=created_user,
            ip_address=client_ip,
            user_agent=user_agent,
        )
    rag_engine.db_messages.log_access_event(
        username=admin_user["username"],
        resource=f"user:{payload.username}",
        action=f"privileged_create:{payload.role}",
        allowed=True,
        client_ip=client_ip,
    )
    return {
        "status": "success",
        "message": f"Usuario '{payload.username}' creado con rol '{payload.role}'.",
        "role": payload.role,
    }


@app.post("/api/admin/roles/promote")
@limiter.limit("5/minute", key_func=_admin_rate_limit_key)
async def privileged_promote_to_admin(
    request: Request,
    payload: PrivilegedRolePromoteRequest,
    admin_user: dict = Depends(require_admin),
):
    """Flujo privilegiado: eleva un usuario existente a rol 'admin' con re-autenticación."""
    client_ip = _get_client_ip(request)
    user_agent = request.headers.get("User-Agent")
    target_username = payload.target_username.strip().lower()

    authorize_privileged_admin_operation(
        request,
        admin_user=admin_user,
        current_admin_password=payload.current_admin_password,
        db=rag_engine.db_messages,
        client_ip_getter=_get_client_ip,
        optional_super_admin_key=SUPER_ADMIN_CREATION_KEY if not ALLOW_ADMIN_CREATION else "",
        provided_super_admin_key=request.headers.get("X-Super-Admin-Key", ""),
    )

    target_user = rag_engine.db_messages.get_user(target_username)
    if not target_user:
        raise HTTPException(status_code=404, detail="Usuario no encontrado.")

    if target_user["role"] == "admin":
        raise HTTPException(status_code=400, detail="El usuario ya es administrador.")

    updated = rag_engine.db_messages.update_user_role(target_username, "admin")
    if not updated:
        log_security_event(
            rag_engine.db_messages,
            event_type=SECURITY_EVENT_ADMIN_ROLE_PROMOTED,
            actor_user=admin_user,
            status=STATUS_FAILURE,
            target_user=target_user,
            ip_address=client_ip,
            user_agent=user_agent,
            details="update_failed",
        )
        raise HTTPException(status_code=400, detail="No se pudo promover al usuario.")

    promoted_user = rag_engine.db_messages.get_user(target_username)
    log_security_event(
        rag_engine.db_messages,
        event_type=SECURITY_EVENT_ADMIN_ROLE_PROMOTED,
        actor_user=admin_user,
        status=STATUS_SUCCESS,
        target_user=promoted_user,
        ip_address=client_ip,
        user_agent=user_agent,
    )
    rag_engine.db_messages.log_access_event(
        username=admin_user["username"],
        resource=f"user:{target_username}",
        action="privileged_promote:admin",
        allowed=True,
        client_ip=client_ip,
    )
    return {
        "status": "success",
        "message": f"Usuario '{target_username}' promovido a administrador.",
    }


@app.put("/api/users/{target_username}/password")
@limiter.limit(ADMIN_RATE_LIMIT, key_func=_admin_rate_limit_key)
async def admin_reset_password(
    request: Request,
    target_username: str,
    payload: AdminPasswordResetRequest,
    admin_user: dict = Depends(require_admin),
):
    """Permite al admin resetear la contraseña de cualquier usuario."""
    target_username = target_username.strip().lower()
    client_ip = _get_client_ip(request)
    user_agent = request.headers.get("User-Agent")
    target_user = rag_engine.db_messages.get_user(target_username)
    if not target_user:
        raise HTTPException(status_code=404, detail="Usuario no encontrado.")

    ok = rag_engine.db_messages.update_user_password(target_username, payload.password)
    rag_engine.db_messages.log_access_event(
        username=admin_user["username"],
        resource=f"user:{target_username}",
        action="password_reset",
        allowed=ok,
        client_ip=client_ip,
    )
    if target_user["role"] == "admin":
        log_security_event(
            rag_engine.db_messages,
            event_type=SECURITY_EVENT_ADMIN_PASSWORD_RESET,
            actor_user=admin_user,
            status=STATUS_SUCCESS if ok else STATUS_FAILURE,
            target_user=target_user,
            ip_address=client_ip,
            user_agent=user_agent,
        )
    if not ok:
        raise HTTPException(status_code=400, detail="No se pudo actualizar la contraseña.")
    return {"status": "success", "message": f"Contraseña de '{target_username}' actualizada."}


@app.delete("/api/users/{target_username}")
@limiter.limit(ADMIN_RATE_LIMIT, key_func=_admin_rate_limit_key)
async def admin_delete_user(
    request: Request,
    target_username: str,
    admin_user: dict = Depends(require_admin),
):
    """Elimina un usuario. Protecciones: no puede eliminarse a sí mismo ni al último admin."""
    target_username = target_username.strip().lower()
    client_ip = _get_client_ip(request)
    user_agent = request.headers.get("User-Agent")

    if target_username == admin_user["username"]:
        raise HTTPException(status_code=400, detail="No puedes eliminar tu propia cuenta.")

    target_user = rag_engine.db_messages.get_user(target_username)
    if not target_user:
        raise HTTPException(status_code=404, detail="Usuario no encontrado.")

    if target_user["role"] == "admin" and rag_engine.db_messages.count_admins() <= 1:
        log_security_event(
            rag_engine.db_messages,
            event_type=SECURITY_EVENT_ADMIN_DELETED,
            actor_user=admin_user,
            status=STATUS_FAILURE,
            target_user=target_user,
            ip_address=client_ip,
            user_agent=user_agent,
            details="last_admin_protected",
        )
        rag_engine.db_messages.log_access_event(
            username=admin_user["username"],
            resource=f"user:{target_username}",
            action="delete_last_admin",
            allowed=False,
            client_ip=client_ip,
        )
        raise HTTPException(status_code=400, detail="No puedes eliminar al único administrador.")

    is_admin_target = target_user["role"] == "admin"
    ok = rag_engine.db_messages.delete_user(target_username)
    rag_engine.db_messages.log_access_event(
        username=admin_user["username"],
        resource=f"user:{target_username}",
        action="delete_user",
        allowed=ok,
        client_ip=client_ip,
    )
    if is_admin_target:
        log_security_event(
            rag_engine.db_messages,
            event_type=SECURITY_EVENT_ADMIN_DELETED,
            actor_user=admin_user,
            status=STATUS_SUCCESS if ok else STATUS_FAILURE,
            target_user=target_user,
            ip_address=client_ip,
            user_agent=user_agent,
        )
    if not ok:
        raise HTTPException(status_code=400, detail="No se pudo eliminar el usuario.")
    return {"status": "success", "message": f"Usuario '{target_username}' eliminado."}


@app.get("/api/excel_rows")
@limiter.limit("30/minute")
async def list_excel_rows(request: Request, q: str = None, limit: int = 50, admin_user: dict = Depends(require_admin)):
    """Devuelve filas de Excel importadas para que el admin pueda revisarlas y editarlas."""
    if q:
        rows = rag_engine.db_messages.query_excel_rows(q, limit=limit)
    else:
        rows = rag_engine.db_messages.list_excel_rows(limit=limit)
    return {"rows": rows}

@app.post("/api/excel_rows/{row_id}")
@limiter.limit("30/minute")
async def update_excel_row(request: Request, row_id: int, payload: ExcelRowUpdate, admin_user: dict = Depends(require_admin)):
    """Permite al admin actualizar una fila de Excel almacenada sin re-subir el archivo."""
    updated = rag_engine.db_messages.update_excel_row(row_id, payload.row_json)
    if not updated:
        raise HTTPException(status_code=404, detail="No encontrado.")
    return {"status": "success", "message": "Actualizado correctamente."}

def _sanitize_prompt(user_input: str) -> str:
    """Sanitiza input de usuario para prevenir LLM prompt injection (LLM01:2023)."""
    # Remover caracteres de control y caracteres especiales peligrosos
    sanitized = user_input.replace("\x00", "").replace("\r", "\n")
    # SEG-AF-01: limitar longitud para reducir carga de inferencia por request
    sanitized = sanitized[:CHAT_REQUEST_MAX_LENGTH]
    return sanitized.strip()

def _sync_inventory_chroma(sku: str, *, delete: bool = False) -> None:
    """Mantiene ChromaDB alineado con cambios del panel admin (best-effort)."""
    sku = (sku or "").strip()
    if not sku:
        return
    try:
        if delete:
            rag_engine.remove_product_from_chroma(sku)
        else:
            rag_engine.sync_product_to_chroma(sku)
    except Exception as e:
        logger.warning("Sincronización ChromaDB omitida para SKU %s: %s", sku, e)

def _parse_conversation_uuid(conversation_id: str) -> Optional[str]:
    """Normaliza y valida UUID v4; retorna None si el formato es inválido."""
    conversation_id_safe = str(conversation_id or "").strip()[:255]
    if not conversation_id_safe:
        return None
    try:
        parsed = uuid.UUID(conversation_id_safe)
        if parsed.version != 4 or str(parsed) != conversation_id_safe.lower():
            return None
    except (ValueError, TypeError, AttributeError):
        return None
    return str(parsed)


@dataclass(frozen=True)
class ConversationResolution:
    conversation_id: str
    created_new: bool = False
    fallback_reason: Optional[str] = None


def _resolve_conversation_for_chat(
    requested_id: Optional[str],
    user: dict,
    client_ip: str,
    *,
    strict_ownership: bool = False,
) -> ConversationResolution:
    """
    Resuelve conversation_id para chat/stream:
    - Sin ID → nueva conversación.
    - UUID inválido → HTTP 400 estructurado.
    - UUID válido inexistente → se conserva (creación diferida en backend).
    - UUID de otro usuario → fallback transparente con nueva sesión.
    """
    normalized = (requested_id or "").strip()
    if not normalized:
        return ConversationResolution(
            conversation_id=str(uuid.uuid4()),
            created_new=True,
            fallback_reason="missing",
        )

    parsed_id = _parse_conversation_uuid(normalized)
    if parsed_id is None:
        raise HTTPException(
            status_code=400,
            detail={
                "error": "invalid_conversation_id_format",
                "message": "El identificador de conversación no tiene un formato UUID v4 válido.",
            },
        )

    owner_id = rag_engine.db_messages.get_conversation_owner_id(parsed_id)
    if owner_id is None:
        return ConversationResolution(conversation_id=parsed_id, created_new=True)

    allowed = hmac.compare_digest(str(owner_id), str(user["id"]))
    rag_engine.db_messages.log_access_event(
        username=user["username"],
        resource=f"conversation:{parsed_id}",
        action="write",
        allowed=allowed,
        client_ip=client_ip,
    )
    if not allowed:
        if strict_ownership:
            raise HTTPException(
                status_code=404,
                detail={
                    "error": "conversation_not_found",
                    "message": "Conversación no encontrada.",
                },
            )
        fallback_id = str(uuid.uuid4())
        logger.warning(
            "Invalid conversation_id provided, created new fallback session "
            "(user='%s', requested='%s', fallback='%s')",
            user["username"],
            parsed_id,
            fallback_id,
        )
        return ConversationResolution(
            conversation_id=fallback_id,
            created_new=True,
            fallback_reason="not_owned",
        )

    return ConversationResolution(conversation_id=parsed_id, created_new=False)


def _ensure_conversation_record(conversation_id: str, username: str) -> None:
    """Crea la conversación si no existe; no interrumpe el flujo de inferencia."""
    try:
        rag_engine.db_messages.create_conversation(conversation_id, username)
    except Exception:
        logger.warning(
            "No se pudo crear o confirmar la conversación '%s' para '%s'",
            conversation_id,
            username,
            exc_info=True,
        )


def _touch_conversation_timestamp(conversation_id: str, username: str) -> None:
    try:
        rag_engine.db_messages.update_conversation_timestamp(conversation_id, username)
    except Exception:
        logger.warning(
            "No se pudo actualizar timestamp de conversación '%s'",
            conversation_id,
            exc_info=True,
        )


_SSE_STREAM_ERROR_MESSAGE = (
    "Ocurrió un inconveniente al procesar tu solicitud, pero tu sesión sigue activa. "
    "Por favor, reintenta tu consulta."
)


def _sse_meta_event(resolution: ConversationResolution) -> str:
    """SEG-AI-04: serializa metadatos SSE vía PublicStreamMeta (sin campos internos)."""
    meta = PublicStreamMeta(conversation_id=resolution.conversation_id)
    payload = {"type": "meta", "content": meta.model_dump()}
    return f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"


def _sse_done_event(conversation_id: str) -> str:
    return f"data: {json.dumps({'type': 'done', 'content': conversation_id}, ensure_ascii=False)}\n\n"


def _sse_error_event(message: str = _SSE_STREAM_ERROR_MESSAGE) -> str:
    return f"data: {json.dumps({'type': 'error', 'content': {'message': message}}, ensure_ascii=False)}\n\n"

# ---------------------------------------------------------------------------
# SSE / Source payload sanitisers — prevent internal metadata leakage
# ---------------------------------------------------------------------------

# Patterns that reveal backend internals and must never reach the client.
_INTERNAL_SOURCE_RE = re.compile(
    r'inventario[_\s]+sqlite|inventario\s+v\d|chroma(?:db)?|_db\b|\.xlsx?$|\.xls$|\.csv$|\.pdf$|\.txt$',
    re.IGNORECASE,
)

# Phase messages emitted by the RAG engine that may still carry internal names.
_INTERNAL_PHASE_RE = re.compile(
    r'ChromaDB|inventario_sqlite|inventario\s+v\d+|\.xlsx?|\.xls|Excel importad'
    r'|\bLLM\b|Ollama|Chroma|SQLite|inventario estructurado|bind_tools|vector',
    re.IGNORECASE,
)

_PHASE_REPLACEMENTS: list[tuple[re.Pattern, str]] = [
    # Technology / component names
    (re.compile(r'ChromaDB', re.IGNORECASE), 'base de conocimiento'),
    (re.compile(r'\bOllama\b', re.IGNORECASE), 'motor de análisis'),
    (re.compile(r'\bSQLite\b', re.IGNORECASE), 'almacenamiento'),
    (re.compile(r'\bLLM\b', re.IGNORECASE), 'modelo'),
    (re.compile(r'\bvector(?:ial|es)?\b', re.IGNORECASE), 'semántico'),
    # Internal source / collection identifiers
    (re.compile(r'inventario_sqlite', re.IGNORECASE), 'catálogo'),
    (re.compile(r'inventario\s+v\d+\s*\.?\w*', re.IGNORECASE), 'catálogo'),
    (re.compile(r'inventario estructurado', re.IGNORECASE), 'base de conocimientos'),
    # File references
    (re.compile(r'tablas de Excel importadas?', re.IGNORECASE), 'fuentes de datos'),
    (re.compile(r'\b\.xlsx?\b|\b\.xls\b|\b\.csv\b', re.IGNORECASE), ''),
    # Internal pipeline step descriptions that may leak reasoning traces
    (re.compile(r'ejecuciones lógicas en el (?:LLM|modelo)', re.IGNORECASE), 'procesamiento'),
    (re.compile(r'bind_tools', re.IGNORECASE), 'análisis'),
]

# Rutas de filesystem que no deben aparecer en eventos SSE de fase.
_INTERNAL_PATH_RE = re.compile(
    r'(?:[A-Za-z]:\\|/|\\)[\w./\\-]+|'
    r'\([\s]*[/\\][\w./\\-]*[\s]*\)|'
    r'\binventario\s*v\d+\b',
    re.IGNORECASE,
)

# SEG-AI-03: Prefijos de indexación del pipeline RAG que revelan el esquema
# interno de la base de conocimiento y nunca deben llegar al cliente.
_INVENTORY_ROW_PREFIX_RE = re.compile(
    r'\[Registro\s+Inventario\s+Fila\s+\d+\]\s*',
    re.IGNORECASE,
)
_FUENTE_BLOQUE_PREFIX_RE = re.compile(
    r'\[Fuente:\s*[^\]]+,\s*Bloque\s*[^\]]*\]\s*',
    re.IGNORECASE,
)
_EXCEL_SOURCE_PREFIX_RE = re.compile(
    r'\[Excel:\s*[^\]]+\]\s*',
    re.IGNORECASE,
)
# Nombres de columnas internas que no deben aparecer en snipets públicos
_INTERNAL_FIELD_NAMES: frozenset = frozenset({
    "id", "pk", "fila", "internal_id", "row_id", "chunk_id", "_id",
    "p. compra", "p compra", "precio compra", "precio de compra", "precio_compra",
    "costo", "costo compra", "margen", "ubicacion", "ubicación", "ubicacion almacen",
    "ubicación almacen", "ubicacion_almacen", "sugerencias alternativas",
    "sugerencia alternativa (si stock es 0)", "proveedor", "notas", "alternativas",
})


def _sanitize_source_label(raw: str) -> str:
    """Map raw backend source identifiers to safe, user-facing labels."""
    if not raw or raw.lower() in ("unknown", "desconocido", "?"):
        return "Base de conocimiento"
    if _INTERNAL_SOURCE_RE.search(raw):
        return "Catálogo de productos"
    # Strip file extension and path components; truncate to 60 chars.
    label = os.path.splitext(os.path.basename(raw))[0][:60].strip()
    return label or "Base de conocimiento"


def _sanitize_sse_phase(content: str) -> str:
    """Remove any residual internal system names from phase event content."""
    if not content:
        return content
    for pattern, replacement in _PHASE_REPLACEMENTS:
        content = pattern.sub(replacement, content)
    content = _INTERNAL_PATH_RE.sub("", content)
    content = re.sub(r"\s{2,}", " ", content).strip()
    content = re.sub(r"\(\s*\)", "", content).strip()
    return content


def _strip_internal_prefixes(text: str) -> str:
    """
    SEG-AI-03: Elimina los prefijos de indexación que revelan el esquema
    interno del pipeline RAG ([Registro Inventario Fila N], [Fuente: ...], etc.).
    """
    text = _INVENTORY_ROW_PREFIX_RE.sub("", text)
    text = _FUENTE_BLOQUE_PREFIX_RE.sub("", text)
    text = _EXCEL_SOURCE_PREFIX_RE.sub("", text)
    return text.strip()


def _pipe_to_natural(text: str, *, max_fields: int = 4) -> str:
    """
    SEG-AI-03: Convierte representaciones 'Columna: Valor | Columna: Valor'
    en texto legible sin exponer los nombres de columna internos.
    Solo conserva los VALORES de los primeros max_fields campos no internos.
    """
    if "|" not in text:
        return text
    parts = [p.strip() for p in text.split("|")]
    values: list[str] = []
    for part in parts[:max_fields]:
        if ": " in part:
            key, _, val = part.partition(": ")
            key_lower = key.strip().lower()
            if key_lower in _INTERNAL_FIELD_NAMES or is_rag_sensitive_field(key):
                continue
            if key.strip().lower() not in _INTERNAL_FIELD_NAMES and val.strip():
                values.append(val.strip())
        elif part.strip():
            values.append(part.strip())
    return " · ".join(values) if values else text


def _sanitize_source_snippet(raw: str, *, max_length: int = 240) -> str:
    """
    SEG-AI-03: Sanitiza fragmentos de fuentes RAG antes de exponerlos al cliente.

    Cadena de limpieza:
      1. Elimina prefijos de indexación ([Registro Inventario Fila N], etc.)
      2. Aplana estructuras pipe-delimitadas a texto legible sin nombres de columna
      3. Enmascara PII (emails, teléfonos)
      4. Elimina rutas de filesystem
      5. Oculta nombres de colecciones/índices internos
      6. Colapsa espacios redundantes
    """
    if not raw:
        return ""
    snippet = str(raw)
    snippet = _strip_internal_prefixes(snippet)         # paso 1
    snippet = strip_sensitive_rag_text(snippet)          # SEG-AI-01
    snippet = _pipe_to_natural(snippet)                  # paso 2
    snippet = mask_pii_in_text(snippet)                  # paso 3
    snippet = _INTERNAL_PATH_RE.sub("", snippet)         # paso 4
    snippet = _INTERNAL_SOURCE_RE.sub("", snippet)       # paso 5
    snippet = re.sub(r"\s{2,}", " ", snippet).strip()   # paso 6
    return snippet[:max_length]


def _format_chat_sources(docs) -> list:
    """
    SEG-AI-03: Serializa fuentes del RAG a través de PublicSourceDTO para
    garantizar que solo campos seguros lleguen al cliente vía SSE/JSON.
    Nunca devuelve page_content crudo ni metadatos de backend.
    """
    result = []
    for doc in docs:
        title = _sanitize_source_label(doc.metadata.get("source", ""))
        # Extraer categoría de metadatos si está disponible
        raw_category = doc.metadata.get("category") or doc.metadata.get("categoria")
        category = str(raw_category).strip()[:80] if raw_category else None
        # SEG-AI-01: referencia humana — nunca el chunk crudo del índice RAG.
        human_ref = build_public_source_reference(doc.metadata or {}, doc.page_content)
        safe_snippet = _sanitize_source_snippet(human_ref) or None
        dto = PublicSourceDTO(title=title, category=category, snippet=safe_snippet)
        result.append({"title": dto.title, "category": dto.category, "snippet": dto.snippet})
    return result


def _chat_stream_events(
    safe_question: str,
    resolution: ConversationResolution,
    authenticated_username: str,
):
    """Generador SSE: reenvía fases, tokens y resultado final del RAG."""
    conversation_id = resolution.conversation_id
    yield _sse_meta_event(resolution)
    try:
        for chunk in rag_engine.query_stream(
            safe_question, conversation_id, username=authenticated_username
        ):
            chunk_type = chunk.get("type")
            if chunk_type == "sources":
                payload = {
                    "type": "sources",
                    "content": _format_chat_sources(chunk.get("content") or []),
                }
            elif chunk_type == "phase":
                # Defence-in-depth: sanitise any residual internal names even if
                # rag_engine already uses generic messages.
                payload = {
                    "type": "phase",
                    "content": _sanitize_sse_phase(str(chunk.get("content", ""))),
                }
            elif chunk_type in ("ttft", "latency"):
                # Internal telemetry — log server-side only, never forward to client.
                logger.debug("SSE telemetry [%s]: %.1f ms", chunk_type, chunk.get("content", 0))
                continue
            elif chunk_type in ("token", "final"):
                payload = chunk
            else:
                continue
            yield f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"

        _touch_conversation_timestamp(conversation_id, authenticated_username)
        yield _sse_done_event(conversation_id)
    except (TimeoutError, httpx.HTTPError, requests.exceptions.RequestException):
        msg = (
            "No pude contactar con Ollama en este momento. El servicio puede estar ocupado "
            "o no disponible. Intenta de nuevo en unos segundos."
        )
        yield f"data: {json.dumps({'type': 'final', 'content': msg}, ensure_ascii=False)}\n\n"
        yield _sse_done_event(conversation_id)
    except Exception as exc:
        logger.exception("Chat stream error: %s", exc)
        yield _sse_error_event()
        yield _sse_done_event(conversation_id)

# --- ENDPOINT DEL CHAT CON INFERENCIA DE OLLAMA (CON SEGURIDAD LLM) ---
@app.post("/api/chat")
@limiter.limit("60/hour", key_func=_get_client_ip)
@limiter.limit(CHAT_RATE_LIMIT, key_func=_user_rate_limit_key)
async def chat_endpoint(
    request: Request,
    chat_request: ChatRequest,
    authenticated_user: dict = Depends(require_auth),
):
    """
    Procesa consultas inyectando contexto del RAG e historial conversacional
    (OWASP LLM01:2023, LLM06:2023).

    CRÍTICA 1 (CWE-912) y CRÍTICA 2/ALTA 3 (CWE-639/CWE-284):
    - El endpoint EXIGE JWT válido (require_auth / cookie httpOnly).
    - El 'username' del cuerpo ya NO se usa para autorizar nada.
    - El guardrail anti Prompt Injection se evalúa ANTES de decidir cualquier rama.
    """
    try:
        authenticated_username = authenticated_user["username"]
        client_ip = _get_client_ip(request)
        resolution = _resolve_conversation_for_chat(
            chat_request.conversation_id,
            authenticated_user,
            client_ip,
            strict_ownership=True,
        )
        conversation_id = resolution.conversation_id

        # Sanitizar input de usuario (LLM01:2023 - Prompt Injection Protection)
        safe_question = _sanitize_prompt(chat_request.question)

        # Guardrail de Prompt Injection aplicado a TODAS las rutas de respuesta (fix del
        # hueco original), antes de tocar el LLM o el vector store.
        injection_detected, pattern = detect_prompt_injection(safe_question)
        if injection_detected:
            logger.warning(
                f"Prompt injection bloqueada para usuario '{authenticated_username}' "
                f"(patrón: {pattern})"
            )
            rag_engine.db_messages.create_conversation(conversation_id, authenticated_username)
            rag_engine.db_messages.save_message(conversation_id, "user", safe_question, username=authenticated_username)
            rag_engine.db_messages.save_message(conversation_id, "assistant", SAFE_REFUSAL_MESSAGE, username=authenticated_username)
            rag_engine.db_messages.registrar_metricas_auditoria(
                conversation_id, safe_question, SAFE_REFUSAL_MESSAGE, 0.0, 0.0, 0, True,
                [{"status": "BLOCKED_BY_GUARDRAIL", "pattern": pattern}], username=authenticated_username
            )
            return {
                "role": "assistant",
                "content": SAFE_REFUSAL_MESSAGE,
                "sources": [],
                "conversation_id": conversation_id,
            }

        # Crear conversación si no existe (aislada por usuario autenticado, fix IDOR)
        _ensure_conversation_record(conversation_id, authenticated_username)

        # Siempre usar query_stream: consulta SQLite inventario, Excel, ChromaDB y atributos.
        try:
            generator = rag_engine.query_stream(safe_question, conversation_id, username=authenticated_username)
            full_response = ""
            sources = []

            for chunk in generator:
                if chunk["type"] == "final":
                    full_response = chunk["content"]
                elif chunk["type"] == "sources":
                    # Use the same sanitization layer applied in the streaming path.
                    sources = _format_chat_sources(chunk.get("content") or [])
            
            # Limitar tamaño de respuesta y aplicar filtro de salida como segunda capa
            # de defensa (además del filtrado ya aplicado dentro de rag_engine).
            full_response = full_response[:10000]
            full_response, _leaked = sanitize_llm_output(full_response)

            # SEG-AI-02: segunda pasada del guardrail anti-misinformation en la capa HTTP.
            # rag_engine ya lo aplica internamente, pero si el contexto no se preservó
            # fuera del generador, esta capa actúa como red de seguridad adicional.
            if not _leaked:
                _misinfo, _reason = detect_misinformation_response(full_response)
                if _misinfo:
                    logger.warning("[/api/chat] SEG-AI-02 bloqueado en capa HTTP | reason=%s", _reason)
                    full_response = SAFE_MISINFORMATION_MESSAGE
                else:
                    _inv_leak, _leak_reason = detect_sensitive_inventory_leak(full_response)
                    if _inv_leak:
                        logger.warning("[/api/chat] SEG-AI-01 bloqueado en capa HTTP | reason=%s", _leak_reason)
                        full_response = SAFE_INVENTORY_LEAK_MESSAGE

            # Actualizar timestamp de conversación
            _touch_conversation_timestamp(conversation_id, authenticated_username)

            return {
                "role": "assistant",
                "content": full_response,
                "sources": sources,
                "conversation_id": conversation_id,
            }
        except (TimeoutError, httpx.HTTPError, requests.exceptions.RequestException):
            return {
                "role": "assistant",
                "content": "No pude contactar con Ollama en este momento. El servicio puede estar ocupado o no disponible. Intenta de nuevo en unos segundos.",
                "sources": [],
                "conversation_id": conversation_id,
            }
        except Exception as infer_err:
            logger.warning("Chat inferencia degradada: %s", infer_err)
            return {
                "role": "assistant",
                "content": _SSE_STREAM_ERROR_MESSAGE,
                "sources": [],
                "conversation_id": conversation_id,
            }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Chat error: {e}")
        raise HTTPException(status_code=500, detail="Acceso denegado.")


@app.post("/api/chat/stream")
@limiter.limit("30/minute", key_func=_get_client_ip)
@limiter.limit(CHAT_STREAM_RATE_LIMIT, key_func=_user_rate_limit_key)
async def chat_stream_endpoint(
    request: Request,
    chat_request: ChatRequest,
    current_user: dict = Depends(require_auth),
):
    """Chat con streaming SSE — evita timeout 524 en túneles Cloudflare."""
    slot_acquired = CHAT_STREAM_CONCURRENCY_SEMAPHORE.acquire(blocking=False)
    if not slot_acquired:
        raise HTTPException(
            status_code=503,
            detail={"error": "service_saturated", "message": CHAT_STREAM_BUSY_MESSAGE},
        )

    def _stream_with_slot_release(stream_iterable):
        try:
            for event in stream_iterable:
                yield event
        finally:
            CHAT_STREAM_CONCURRENCY_SEMAPHORE.release()

    try:
        authenticated_username = current_user["username"]
        client_ip = _get_client_ip(request)
        resolution = _resolve_conversation_for_chat(
            chat_request.conversation_id,
            current_user,
            client_ip,
            strict_ownership=True,
        )
        conversation_id = resolution.conversation_id
        safe_question = _sanitize_prompt(chat_request.question)

        injection_detected, pattern = detect_prompt_injection(safe_question)
        if injection_detected:
            logger.warning(
                "Prompt injection bloqueada (stream) para usuario '%s' (patrón: %s)",
                authenticated_username,
                pattern,
            )
            _ensure_conversation_record(conversation_id, authenticated_username)
            try:
                rag_engine.db_messages.save_message(conversation_id, "user", safe_question, username=authenticated_username)
                rag_engine.db_messages.save_message(conversation_id, "assistant", SAFE_REFUSAL_MESSAGE, username=authenticated_username)
                rag_engine.db_messages.registrar_metricas_auditoria(
                    conversation_id, safe_question, SAFE_REFUSAL_MESSAGE, 0.0, 0.0, 0, True,
                    [{"status": "BLOCKED_BY_GUARDRAIL", "pattern": pattern}], username=authenticated_username
                )
            except Exception:
                logger.warning(
                    "Persistencia omitida tras bloqueo de guardrail (conv=%s)",
                    conversation_id,
                    exc_info=True,
                )

            def blocked_stream():
                yield _sse_meta_event(resolution)
                yield f"data: {json.dumps({'type': 'final', 'content': SAFE_REFUSAL_MESSAGE}, ensure_ascii=False)}\n\n"
                yield f"data: {json.dumps({'type': 'sources', 'content': []}, ensure_ascii=False)}\n\n"
                yield _sse_done_event(conversation_id)

            return StreamingResponse(
                _stream_with_slot_release(blocked_stream()),
                media_type="text/event-stream",
                headers={
                    "Cache-Control": "no-cache",
                    "Connection": "keep-alive",
                    "X-Accel-Buffering": "no",
                    "X-Conversation-Id": conversation_id,
                },
            )

        _ensure_conversation_record(conversation_id, authenticated_username)
        return StreamingResponse(
            _stream_with_slot_release(
                _chat_stream_events(safe_question, resolution, authenticated_username)
            ),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
                "X-Conversation-Id": conversation_id,
            },
        )
    except Exception:
        CHAT_STREAM_CONCURRENCY_SEMAPHORE.release()
        raise

# --- ENDPOINTS DE MONITOREO Y DEPURACIÓN ---
def _get_sanitized_dashboard_stats() -> dict:
    """
    Métricas de negocio agregadas para el panel admin.
    No expone metadatos del motor vectorial/SQLite (colecciones, versiones, tamaños, etc.).
    """
    return {
        "totalUsers": rag_engine.db_messages.count_users(),
        "activeItems": rag_engine.db_messages.count_active_inventory_items(),
    }


@app.get("/api/stats")
@limiter.limit("10/minute")
async def stats_endpoint(request: Request, admin_user: dict = Depends(require_admin)):
    """
    Métricas agregadas de negocio — solo administradores (fix C-06).
    Deshabilitar en producción con ENABLE_STATS_ENDPOINT=false (valor por defecto).
    """
    if not ENABLE_STATS_ENDPOINT:
        raise HTTPException(status_code=404, detail="Not found")
    return _get_sanitized_dashboard_stats()

@app.get("/api/database/chunks")
@limiter.limit("30/minute")
async def list_database_chunks(request: Request, admin_user: dict = Depends(require_admin)):
    """Lista todos los chunks indexados en la base de datos vectorial para admins."""
    try:
        
        if rag_engine.vector_store is None:
            return {"status": "empty", "chunks": []}
        
        try:
            # Obtener todos los documentos de la colección
            collection = rag_engine.vector_store._collection
            all_docs = collection.get(include=["documents", "metadatas"])
            
            chunks = []
            if all_docs["documents"]:
                for i, doc in enumerate(all_docs["documents"]):
                    metadata = all_docs["metadatas"][i] if all_docs["metadatas"] else {}
                    chunks.append({
                        "id": all_docs["ids"][i][:255],
                        "content": doc[:300],
                        "full_content": doc[:5000],
                        "source": str(metadata.get("source", "Desconocido"))[:255],
                        "chunk_id": str(metadata.get("chunk_id", str(i)))[:255]
                    })
            
            return {"status": "ok", "chunks": chunks}
        except Exception as e:
            logger.error(f"Database chunks error: {e}")
            return {"status": "error", "detail": "Acceso denegado.", "chunks": []}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"List chunks error: {e}")
        raise HTTPException(status_code=403, detail="Acceso denegado.")

@app.get("/api/database/search")
@limiter.limit("30/minute")
async def search_database(request: Request, q: str = None, admin_user: dict = Depends(require_admin)):
    """Busca chunks en la base de datos vectorial."""
    try:
        
        if not q or rag_engine.vector_store is None:
            return {"status": "ok", "chunks": []}
        
        try:
            q_sanitized = _sanitize_prompt(q)
            retriever = rag_engine.vector_store.as_retriever(search_kwargs={"k": 10})
            docs = retriever.invoke(q_sanitized)
            
            chunks = []
            for doc in docs:
                chunks.append({
                    "content": doc.page_content[:300],
                    "full_content": doc.page_content[:5000],
                    "source": str(doc.metadata.get("source", "Desconocido"))[:255],
                    "chunk_id": str(doc.metadata.get("chunk_id", "?"))[:255]
                })
            
            return {"status": "ok", "chunks": chunks}
        except Exception as e:
            logger.error(f"Search database error: {e}")
            return {"status": "error", "detail": "Acceso denegado.", "chunks": []}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Search error: {e}")
        raise HTTPException(status_code=403, detail="Acceso denegado.")

# --- ENDPOINTS DE INVENTARIO ---
@app.get("/api/inventory")
@limiter.limit("30/minute")
async def inventory_catalog(
    request: Request,
    limit: int = 100,
    user: dict = Depends(require_auth),
):
    """Catálogo de inventario — cualquier usuario autenticado."""
    limit = min(max(limit, 1), 1000)
    try:
        products = rag_engine.db_messages.get_all_products(limit=limit)
        return {"status": "ok", "products": products, "count": len(products)}
    except Exception as e:
        logger.error(f"Get inventory error: {e}")
        return {"status": "error", "detail": "Acceso denegado.", "products": []}


@app.post("/api/inventory/add")
@limiter.limit("30/minute")
async def inventory_add(
    request: Request,
    payload: dict,
    admin_user: dict = Depends(require_admin),
):
    """Alta/actualización de producto — solo administradores."""
    if len(str(payload)) > 10000:
        raise HTTPException(status_code=400, detail="Acceso denegado.")
    if not payload.get("sku"):
        raise HTTPException(status_code=400, detail="SKU requerido.")
    success = rag_engine.db_messages.insert_or_update_product(payload)
    if not success:
        raise HTTPException(status_code=400, detail="Acceso denegado.")
    _sync_inventory_chroma(str(payload.get("sku", "")).strip())
    return {"status": "ok", "message": "Producto registrado"}


@app.delete("/api/inventory/delete")
@limiter.limit("30/minute")
async def inventory_delete(
    request: Request,
    payload: InventoryDeleteRequest,
    admin_user: dict = Depends(require_admin),
):
    """Eliminación de producto por SKU — solo administradores."""
    sku_sanitized = payload.sku.strip()[:255]
    success = rag_engine.db_messages.delete_product(sku_sanitized)
    if not success:
        raise HTTPException(status_code=404, detail="Acceso denegado.")
    _sync_inventory_chroma(sku_sanitized, delete=True)
    return {"status": "ok", "message": "Producto eliminado"}


@app.get("/api/inventory/all")
@limiter.limit("30/minute")
async def list_inventory(request: Request, limit: int = 100, admin_user: dict = Depends(require_admin)):
    """Lista todos los productos del inventario."""
    try:
        
        # Limitar número de resultados
        limit = min(max(limit, 1), 1000)
        
        try:
            products = rag_engine.db_messages.get_all_products(limit=limit)
            return {"status": "ok", "products": products, "count": len(products)}
        except Exception as e:
            logger.error(f"Get inventory error: {e}")
            return {"status": "error", "detail": "Acceso denegado.", "products": []}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"List inventory error: {e}")
        raise HTTPException(status_code=403, detail="Acceso denegado.")

@app.get("/api/inventory/search")
@limiter.limit("30/minute")
async def search_inventory(request: Request, q: str = None, limit: int = 20, admin_user: dict = Depends(require_admin)):
    """Busca productos en el inventario."""
    try:
        
        if not q:
            return {"status": "ok", "products": []}
        
        # Sanitizar y limitar input
        q_sanitized = _sanitize_prompt(q)[:500]
        limit = min(max(limit, 1), 100)
        
        try:
            products = rag_engine.db_messages.search_products(q_sanitized, limit=limit)
            return {"status": "ok", "products": products, "count": len(products)}
        except Exception as e:
            logger.error(f"Search inventory error: {e}")
            return {"status": "error", "detail": "Acceso denegado.", "products": []}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Search error: {e}")
        raise HTTPException(status_code=403, detail="Acceso denegado.")

@app.get("/api/inventory/low-stock")
@limiter.limit("30/minute")
async def get_low_stock(request: Request, threshold: int = 5, admin_user: dict = Depends(require_admin)):
    """Obtiene productos con bajo stock."""
    try:
        
        # Validar threshold
        threshold = min(max(threshold, 1), 10000)
        
        try:
            products = rag_engine.db_messages.get_low_stock_products(threshold=threshold)
            return {"status": "ok", "products": products, "count": len(products)}
        except Exception as e:
            logger.error(f"Low stock error: {e}")
            return {"status": "error", "detail": "Acceso denegado.", "products": []}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Get low stock error: {e}")
        raise HTTPException(status_code=403, detail="Acceso denegado.")

@app.put("/api/inventory/{sku}")
@limiter.limit("30/minute")
async def update_inventory_product(request: Request, sku: str, payload: dict, admin_user: dict = Depends(require_admin)):
    """Actualiza un producto del inventario."""
    try:
        
        # Sanitizar SKU
        sku_sanitized = str(sku).strip()[:255]
        
        # Limitar tamaño de payload
        if len(str(payload)) > 10000:
            raise HTTPException(status_code=400, detail="Acceso denegado.")
        
        try:
            success = rag_engine.db_messages.update_product(sku_sanitized, payload)
            if success:
                _sync_inventory_chroma(sku_sanitized)
                return {"status": "ok", "message": "Producto actualizado"}
            else:
                raise HTTPException(status_code=404, detail="Acceso denegado.")
        except Exception as e:
            logger.error(f"Update product error: {e}")
            raise HTTPException(status_code=400, detail="Acceso denegado.")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Update inventory error: {e}")
        raise HTTPException(status_code=400, detail="Acceso denegado.")

@app.delete("/api/inventory/{sku}")
@limiter.limit("30/minute")
async def delete_inventory_product(request: Request, sku: str, admin_user: dict = Depends(require_admin)):
    """Elimina un producto del inventario."""
    try:
        
        # Sanitizar SKU
        sku_sanitized = str(sku).strip()[:255]
        
        try:
            success = rag_engine.db_messages.delete_product(sku_sanitized)
            if success:
                _sync_inventory_chroma(sku_sanitized, delete=True)
                return {"status": "ok", "message": "Producto eliminado"}
            else:
                raise HTTPException(status_code=404, detail="Acceso denegado.")
        except Exception as e:
            logger.error(f"Delete product error: {e}")
            raise HTTPException(status_code=400, detail="Acceso denegado.")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Delete inventory error: {e}")
        raise HTTPException(status_code=400, detail="Acceso denegado.")

@app.post("/api/clear")
@limiter.limit("5/minute")
async def clear_endpoint(request: Request, admin_user: dict = Depends(require_admin)):
    """Limpia todo el historial físico y purga ChromaDB por completo."""
    try:
        try:
            rag_engine.clear_database()
            return {"status": "success", "message": "Bases de datos purgadas de forma segura."}
        except Exception as e:
            logger.error(f"Clear database error: {e}")
            raise HTTPException(status_code=400, detail="Acceso denegado.")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Clear error: {e}")
        raise HTTPException(status_code=403, detail="Acceso denegado.")

# ---------------------------------------------------------------------------
# CONVERSATION ENDPOINTS — OWNERSHIP, PAGINATION AND AUDIT HARDENING
# ---------------------------------------------------------------------------

_CONVERSATIONS_MAX_LIMIT = 50  # Hard ceiling on page size


def _validate_conversation_uuid(conversation_id: str) -> str:
    """Rechaza IDs malformados para impedir enumeración por patrones inválidos."""
    parsed = _parse_conversation_uuid(conversation_id)
    if parsed is None:
        raise HTTPException(
            status_code=400,
            detail={
                "error": "invalid_conversation_id_format",
                "message": "El identificador de conversación no tiene un formato UUID v4 válido.",
            },
        )
    return parsed


def _assert_conversation_ownership(
    conversation_id: str,
    user: dict,
    client_ip: str,
    action: str = "read",
) -> None:
    """
    Verifica que la conversación pertenezca al user_id del JWT.
    Responde 404 uniforme si no hay propiedad (anti-enumeración BOLA/IDOR).
    Los administradores NO reciben bypass en endpoints estándar.
    """
    owner_id = rag_engine.db_messages.get_conversation_owner_id(conversation_id)
    owns_conversation = bool(
        owner_id and hmac.compare_digest(str(owner_id), str(user["id"]))
    )
    rag_engine.db_messages.log_access_event(
        username=user["username"],
        resource=f"conversation:{conversation_id}",
        action=action,
        allowed=owns_conversation,
        client_ip=client_ip,
    )
    if not owns_conversation:
        logger.warning(
            "Acceso no autorizado a conversación '%s' por user_id='%s' (posible IDOR/BOLA)",
            conversation_id,
            user.get("id"),
        )
        raise HTTPException(status_code=404, detail="Conversación no encontrada.")


class AdminConversationAuditRequest(BaseModel):
    """Justificación obligatoria para lectura administrativa de conversaciones ajenas."""
    reason: str = Field(..., min_length=10, max_length=500)
    ticket_id: Optional[str] = Field(None, min_length=3, max_length=100)


@app.get("/api/chats")
@app.get("/api/conversations")
@limiter.limit("30/minute")
async def get_conversations(
    request: Request,
    user: dict = Depends(require_auth),
    page: int = Query(default=1, ge=1, le=10_000),
    limit: int = Query(default=20, ge=1, le=_CONVERSATIONS_MAX_LIMIT),
    all: bool = Query(default=False, alias="all"),
):
    """Historial de conversaciones del usuario autenticado.

    Usuarios estándar: solo sus propias conversaciones (filtro estricto por user_id del JWT).
    Administradores con ?all=true: lista TODAS las conversaciones del sistema + registro de
    auditoría inmutable (admin_id, timestamp, ip_address, action: 'list_all_conversations').
    Pagination: ?page=N&limit=M (max limit = 50).
    """
    client_ip = _get_client_ip(request)
    try:
        is_admin = user.get("role") == "admin"

        if all and is_admin:
            db_offset = (page - 1) * limit
            page_convs = rag_engine.db_messages.get_all_conversations_admin(
                limit=limit, offset=db_offset
            )
            total = rag_engine.db_messages.count_all_conversations()

            rag_engine.db_messages.log_access_event(
                username=user["username"],
                resource="conversations:all",
                action="list_all_conversations",
                allowed=True,
                client_ip=client_ip,
            )
            logger.info(
                "AUDIT list_all_conversations | timestamp=%s | admin_id=%s | admin=%s | "
                "ip=%s | page=%s | limit=%s",
                datetime.now(timezone.utc).isoformat(),
                user.get("id"),
                user["username"],
                client_ip,
                page,
                limit,
            )
            return {
                "status": "ok",
                "scope": "all",
                "conversations": page_convs,
                "pagination": {
                    "page": page,
                    "limit": limit,
                    "total": total,
                    "pages": max(1, (total + limit - 1) // limit),
                },
            }

        if all and not is_admin:
            raise HTTPException(
                status_code=403, detail="Acceso denegado: permisos insuficientes."
            )

        all_convs = rag_engine.db_messages.get_user_conversations_by_user_id(user["id"])
        total = len(all_convs)
        offset = (page - 1) * limit
        page_convs = all_convs[offset: offset + limit]
        return {
            "status": "ok",
            "scope": "own",
            "conversations": page_convs,
            "pagination": {
                "page": page,
                "limit": limit,
                "total": total,
                "pages": max(1, (total + limit - 1) // limit),
            },
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Get conversations error: {e}")
        raise HTTPException(status_code=500, detail="Acceso denegado.")


@app.get("/api/conversations/{conversation_id}", response_model=ConversationMessagesResponse)
@limiter.limit("30/minute")
async def get_conversation(
    request: Request,
    conversation_id: str,
    user: dict = Depends(require_auth),
):
    """
    Obtiene los mensajes de una conversación propia.

    CWE-639/BOLA: verificación explícita user_id == owner antes de devolver datos.
    Intentos sobre conversaciones ajenas → 404 uniforme + audit log.
    """
    client_ip = _get_client_ip(request)
    try:
        conversation_id_safe = _validate_conversation_uuid(conversation_id)
        _assert_conversation_ownership(conversation_id_safe, user, client_ip, action="read")

        messages = rag_engine.db_messages.get_conversation_messages_for_user_id(
            conversation_id_safe, user["id"]
        )
        return {"status": "ok", "messages": messages}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Get conversation error: {e}")
        raise HTTPException(status_code=500, detail="Acceso denegado.")


@app.post("/api/admin/conversations/{conversation_id}/audit")
@limiter.limit("10/minute")
async def admin_audit_conversation(
    request: Request,
    conversation_id: str,
    payload: AdminConversationAuditRequest,
    admin_user: dict = Depends(require_admin),
):
    """
    Lectura administrativa de una conversación de terceros con justificación obligatoria.

    Requiere rol admin, ALLOW_ADMIN_CONVERSATION_AUDIT=true y campo reason (≥10 chars).
    Registra trazabilidad inmutable: admin_id, target_user_id, justification, IP, User-Agent.
    PII en mensajes se enmascara salvo ALLOW_PII_UNMASKED_AUDIT=true.
    """
    if not ALLOW_ADMIN_CONVERSATION_AUDIT:
        raise HTTPException(status_code=404, detail="Not found")

    client_ip = _get_client_ip(request)
    user_agent = request.headers.get("User-Agent", "")
    conversation_id_safe = _validate_conversation_uuid(conversation_id)

    record = rag_engine.db_messages.get_conversation_record(conversation_id_safe)
    if not record:
        raise HTTPException(status_code=404, detail="Conversación no encontrada.")

    justification = payload.reason.strip()
    ticket_id = payload.ticket_id.strip() if payload.ticket_id else None
    if ticket_id:
        justification = f"[ticket:{ticket_id}] {justification}"

    target_user_id = str(record.get("user_id") or "")

    rag_engine.db_messages.log_conversation_audit_access(
        admin_id=str(admin_user["id"]),
        admin_username=admin_user["username"],
        target_conversation_id=conversation_id_safe,
        target_user_id=target_user_id,
        justification=justification,
        ticket_id=ticket_id,
        ip_address=client_ip,
        user_agent=user_agent,
    )
    rag_engine.db_messages.log_access_event(
        username=admin_user["username"],
        resource=f"conversation:{conversation_id_safe}",
        action="admin_audit_read",
        allowed=True,
        client_ip=client_ip,
    )
    logger.info(
        "AUDIT admin_conversation_access | timestamp=%s | admin_id=%s | admin=%s | "
        "target_conv=%s | target_user_id=%s | ticket=%s | ip=%s | ua=%s",
        datetime.now(timezone.utc).isoformat(),
        admin_user.get("id"),
        admin_user["username"],
        conversation_id_safe,
        target_user_id,
        ticket_id,
        client_ip,
        (user_agent or "")[:120],
    )

    messages = rag_engine.db_messages.get_conversation_messages_admin(conversation_id_safe)
    pii_masked = not ALLOW_PII_UNMASKED_AUDIT
    if pii_masked:
        messages = mask_pii_in_messages(messages)

    return {
        "status": "ok",
        "conversation": {
            "id": record["id"],
            "title": record.get("title"),
            "owner_user_id": target_user_id,
            "created_at": record.get("created_at"),
            "updated_at": record.get("updated_at"),
        },
        "messages": messages,
        "pii_masked": pii_masked,
    }


@app.post("/api/conversations/{conversation_id}/title")
@limiter.limit("30/minute")
async def update_conversation_title(
    request: Request,
    conversation_id: str,
    title: str = Form(..., max_length=255),
    user: dict = Depends(require_auth),
):
    """Actualiza el título de una conversación (solo si pertenece al usuario autenticado)."""
    client_ip = _get_client_ip(request)
    username = user["username"]

    try:
        conversation_id_safe = _validate_conversation_uuid(conversation_id)
        _assert_conversation_ownership(conversation_id_safe, user, client_ip, action="update_title")

        updated = rag_engine.db_messages.update_conversation_title(
            conversation_id_safe, title, username
        )
        if not updated:
            raise HTTPException(status_code=404, detail="Conversación no encontrada.")
        return {"status": "ok", "message": "Título actualizado"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Update conversation title error: {e}")
        raise HTTPException(status_code=500, detail="Acceso denegado.")


@app.delete("/api/conversations/{conversation_id}")
@limiter.limit("30/minute")
async def delete_conversation(
    request: Request,
    conversation_id: str,
    user: dict = Depends(require_auth),
):
    """
    Elimina una conversación y todos sus mensajes.

    Control de acceso (CWE-639 / IDOR):
    - Usuario estándar: solo puede eliminar sus propias conversaciones (owner_id == user.id).
      Si no existe o pertenece a otro → HTTP 404 anti-enumeración + audit log.
    - Admin: puede eliminar cualquier conversación, con registro inmutable de auditoría
      (admin_id, target_conversation_id, target_owner_id, timestamp, ip, action).
    """
    client_ip = _get_client_ip(request)
    user_agent = request.headers.get("User-Agent", "")

    try:
        conversation_id_safe = _validate_conversation_uuid(conversation_id)
        is_admin = user.get("role") == "admin"

        record = rag_engine.db_messages.get_conversation_record(conversation_id_safe)

        if is_admin:
            if not record:
                raise HTTPException(status_code=404, detail="Conversación no encontrada.")

            target_user_id = str(record.get("user_id") or "")
            rag_engine.db_messages.log_conversation_audit_access(
                admin_id=str(user["id"]),
                admin_username=user["username"],
                target_conversation_id=conversation_id_safe,
                target_user_id=target_user_id,
                justification="[admin_delete] Eliminación administrativa de conversación",
                ticket_id=None,
                ip_address=client_ip,
                user_agent=user_agent,
            )
            rag_engine.db_messages.log_access_event(
                username=user["username"],
                resource=f"conversation:{conversation_id_safe}",
                action="admin_delete",
                allowed=True,
                client_ip=client_ip,
            )
            logger.info(
                "AUDIT admin_delete_conversation | timestamp=%s | admin_id=%s | admin=%s | "
                "target_conv=%s | target_user_id=%s | ip=%s",
                datetime.now(timezone.utc).isoformat(),
                user.get("id"),
                user["username"],
                conversation_id_safe,
                target_user_id,
                client_ip,
            )
            deleted = rag_engine.db_messages.delete_conversation_admin(conversation_id_safe)
            if not deleted:
                raise HTTPException(status_code=404, detail="Conversación no encontrada.")
            return {"status": "ok", "message": "Conversación eliminada."}

        # Usuario estándar: verificación estricta de propiedad (anti-enumeración → 404)
        owner_id = rag_engine.db_messages.get_conversation_owner_id(conversation_id_safe)
        owns = bool(owner_id and hmac.compare_digest(str(owner_id), str(user["id"])))
        rag_engine.db_messages.log_access_event(
            username=user["username"],
            resource=f"conversation:{conversation_id_safe}",
            action="delete",
            allowed=owns,
            client_ip=client_ip,
        )
        if not owns:
            logger.warning(
                "Intento de eliminación no autorizada de conversación '%s' por user_id='%s'",
                conversation_id_safe,
                user.get("id"),
            )
            raise HTTPException(status_code=404, detail="Conversación no encontrada.")

        deleted = rag_engine.db_messages.delete_conversation(conversation_id_safe, user["id"])
        if not deleted:
            raise HTTPException(status_code=404, detail="Conversación no encontrada.")
        return {"status": "ok", "message": "Conversación eliminada."}

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Delete conversation error: {e}")
        raise HTTPException(status_code=500, detail="Acceso denegado.")


# ---------------------------------------------------------------------------
# SEG-SEC-02: catch-all SPA con exclusión explícita del prefijo /api
# ---------------------------------------------------------------------------
_API_PATH_PREFIX = "api"
_FRONTEND_DIST = os.getenv("FRONTEND_DIST", "").strip()
_SPA_INDEX_PATH: Optional[Path] = None

if _FRONTEND_DIST:
    _frontend_dist_path = Path(_FRONTEND_DIST).resolve()
    _spa_index_candidate = _frontend_dist_path / "index.html"
    if _spa_index_candidate.is_file():
        _SPA_INDEX_PATH = _spa_index_candidate
        _spa_assets_dir = _frontend_dist_path / "assets"
        if _spa_assets_dir.is_dir():
            app.mount(
                "/assets",
                StaticFiles(directory=str(_spa_assets_dir)),
                name="spa-assets",
            )


def _is_unmatched_api_path(path: str) -> bool:
    normalized = path.lstrip("/")
    return normalized == _API_PATH_PREFIX or normalized.startswith(f"{_API_PATH_PREFIX}/")


@app.api_route(
    "/{full_path:path}",
    methods=["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"],
)
async def serve_spa_or_not_found(request: Request, full_path: str = ""):
    """
    Catch-all de la SPA: rutas /api no registradas → 404 Not Found (JSON).
    Rutas de frontend (GET/HEAD) → index.html cuando FRONTEND_DIST está configurado.
    """
    if _is_unmatched_api_path(full_path):
        raise HTTPException(status_code=404, detail="API endpoint not found")

    if request.method in ("GET", "HEAD") and _SPA_INDEX_PATH is not None:
        return FileResponse(_SPA_INDEX_PATH)

    raise HTTPException(status_code=404, detail="Not found")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=os.getenv("HOST", "0.0.0.0"), port=int(os.getenv("PORT", "8001")))