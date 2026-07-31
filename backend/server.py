"""Servidor API REST para exponer el motor RAG local a React con Auth, Carga y Monitoreo Real."""

import os
import re
import json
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
from email.message import EmailMessage
from typing import List, Optional
from datetime import datetime, timedelta, timezone
from fastapi import FastAPI, HTTPException, UploadFile, File, Form, Depends
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response
from slowapi import Limiter
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from pydantic import BaseModel, Field, validator
import httpx
import requests

from config import (
    LLM_MODEL,
)
from security import (
    detect_prompt_injection, sanitize_llm_output, SAFE_REFUSAL_MESSAGE,
    AttemptTracker, hash_identifier, escape_untrusted_prompt_data
)
import auth as auth_module
from auth import (
    require_auth,
    require_admin,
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
from rag_engine import RAGEngine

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
        for exposed_header in ("Server", "X-Powered-By"):
            if exposed_header in response.headers:
                del response.headers[exposed_header]
        return response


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


def _raise_auth_rate_limit(tracker: AttemptTracker, *keys: str, scope: str = "auth") -> None:
    """HTTP 429 con cabeceras estándar y payload informativo (M-01)."""
    statuses = [tracker.get_status(key) for key in keys]
    retry_after = max(s["retry_after"] for s in statuses)
    status = max(statuses, key=lambda s: s["failed_count"])
    raise HTTPException(
        status_code=429,
        detail={
            "detail": "Demasiados intentos. Intenta más tarde.",
            "message": _format_retry_message(retry_after),
            "retry_after_seconds": retry_after,
            "scope": scope,
        },
        headers=_rate_limit_headers({**status, "retry_after": retry_after}),
    )


def rate_limit_exceeded_handler(request: Request, exc: RateLimitExceeded):
    """429 de slowapi con cabeceras informativas."""
    retry_after = int(getattr(exc, "retry_after", None) or 60)
    payload = {
        "detail": "Demasiadas solicitudes. Intenta más tarde.",
        "message": _format_retry_message(retry_after),
        "retry_after_seconds": retry_after,
        "scope": "api",
    }
    headers = {
        "Retry-After": str(retry_after),
        "X-RateLimit-Limit": str(getattr(exc, "limit", "unknown")),
        "X-RateLimit-Remaining": "0",
        "X-RateLimit-Reset": str(int(datetime.now(timezone.utc).timestamp()) + retry_after),
    }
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
        missing_captcha = any(
            err.get("loc") == ("body", "captcha_token")
            and err.get("type") in ("value_error.missing", "missing")
            for err in exc.errors()
        )
        if missing_captcha:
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
        content = exc.detail if isinstance(exc.detail, dict) else {
            "detail": "Demasiadas solicitudes. Intenta más tarde.",
            "message": _format_retry_message(int(exc.headers.get("Retry-After", "60")) if exc.headers else 60),
            "retry_after_seconds": int(exc.headers.get("Retry-After", "60")) if exc.headers else 60,
            "scope": "api",
        }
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
    if (
        request.url.path in ("/api/register", "/api/auth/register")
        and exc.status_code == 400
        and isinstance(exc.detail, str)
        and exc.detail in _REGISTER_CAPTCHA_CLIENT_MESSAGES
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

MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB
ALLOWED_FILE_TYPES = {".xlsx", ".xls", ".pdf", ".txt", ".md", ".csv"}
REQUEST_TIMEOUT_SECONDS = 30  # Timeout para llamadas HTTP externas
MAX_UPLOAD_FILES = 5  # Máximo de archivos simultáneos

# CORS configurado
# Para tunnels Cloudflare: usar allow_origins=["*"] debido a limitaciones del proxy
# Para producción: usar whitelist específico con allow_origins=[FRONTEND_URL]
ALLOWED_ORIGINS = os.getenv("ALLOWED_ORIGINS", "http://localhost:3000,http://localhost:5173").split(",")
if os.getenv("FRONTEND_URL"):
    ALLOWED_ORIGINS = [os.getenv("FRONTEND_URL")]

# Usar la whitelist calculada arriba (ALLOWED_ORIGINS). Antes se ignoraba y se usaba
# "*" incondicionalmente, lo cual anulaba la configuración de ALLOWED_ORIGINS/FRONTEND_URL
# y ampliaba innecesariamente la superficie de ataque de CORS. Si se necesita operar
# detrás de un túnel Cloudflare cuyo dominio cambia dinámicamente, defínase
# ALLOWED_ORIGINS="*" explícitamente por variable de entorno (nunca por defecto).
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)

# Inicializamos tu motor RAG
rag_engine = RAGEngine()

# Directorio temporal para procesar archivos subidos
TEMP_DIR = os.getenv("TEMP_UPLOAD_DIR", "./temp_uploads")
os.makedirs(TEMP_DIR, exist_ok=True)

# --- RATE LIMITING ROBUSTO (CWE-770 / M-01) ---
# Trackers progresivos por IP+usuario. auth_limiter (slowapi) solo protege contra floods.
LOGIN_SOFT_LIMIT = int(os.getenv("LOGIN_SOFT_LIMIT", "5"))
LOGIN_MEDIUM_LIMIT = int(os.getenv("LOGIN_MEDIUM_LIMIT", "10"))
LOGIN_HARD_LOCKOUT_MINUTES = float(os.getenv("LOGIN_HARD_LOCKOUT_MINUTES", "20"))
REGISTER_SOFT_LIMIT = int(os.getenv("REGISTER_SOFT_LIMIT", "5"))
REGISTER_MEDIUM_LIMIT = int(os.getenv("REGISTER_MEDIUM_LIMIT", "8"))
LOGIN_ATTEMPT_TRACKER = AttemptTracker(
    soft_limit=LOGIN_SOFT_LIMIT,
    medium_limit=LOGIN_MEDIUM_LIMIT,
    hard_lockout_minutes=LOGIN_HARD_LOCKOUT_MINUTES,
    window_minutes=float(os.getenv("LOGIN_WINDOW_MINUTES", "30")),
    progressive=True,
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

# Solo confiar en X-Forwarded-For si el despliegue está detrás de un proxy conocido
# (Cloudflare Tunnel, nginx, etc.) que sobrescribe ese header; de lo contrario un
# atacante podría falsificarlo para evadir el rate limiting basado en IP.
TRUST_PROXY_HEADERS = os.getenv("TRUST_PROXY_HEADERS", "false").lower() == "true"

def _get_client_ip(request: Request) -> str:
    if TRUST_PROXY_HEADERS:
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return get_remote_address(request)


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


# Rate limiters desacoplados: auth_limiter (login/registro) vs limiter (API general).
_RATE_LIMIT_STORAGE = os.getenv("RATE_LIMIT_STORAGE_URI", "memory://")
auth_limiter = Limiter(key_func=_get_client_ip, storage_uri=_RATE_LIMIT_STORAGE)
limiter = Limiter(
    key_func=lambda request: _user_rate_limit_key(request),
    storage_uri=_RATE_LIMIT_STORAGE,
)
app.state.auth_limiter = auth_limiter
app.state.limiter = limiter

# --- MODELOS DE CONTROL DE DATOS (Pydantic con VALIDACIÓN MEJORADA) ---
class AuthRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=8, max_length=255)
    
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
    Modelo específico para /api/register (MEDIA 4 - CWE-306):
    - Exige contraseñas con mayor complejidad que el login (no rompe cuentas existentes).
    - Incluye un campo "honeypot" oculto (website): los bots que autocompletan
      formularios suelen rellenar campos ocultos; si llega no vacío, se rechaza
      silenciosamente como si fuera un registro inválido.
    """
    website: Optional[str] = Field(default="", max_length=255)  # honeypot anti-bot
    email: str = Field(..., min_length=5, max_length=254)
    captcha_token: Optional[str] = Field(default=None, max_length=4096)

    @validator("email")
    def valid_email(cls, v):
        normalized = v.strip().lower()
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", normalized):
            raise ValueError("Email inválido")
        return normalized

    @validator("password")
    def password_complexity(cls, v):
        categories_present = sum(1 for regex in _PASSWORD_COMPLEXITY_RE.values() if regex.search(v))
        if categories_present < 3:
            raise ValueError(
                "La contraseña debe incluir al menos 3 de: mayúsculas, minúsculas, números y símbolos."
            )
        return v

class ChatRequest(BaseModel):
    # 'username' se conserva por compatibilidad con el cliente actual, pero NUNCA se usa
    # para autorizar: el usuario real siempre se deriva del JWT (ver /api/chat, fix IDOR
    # / impersonación, CWE-639 y CWE-284).
    username: Optional[str] = Field(default=None, max_length=255)
    question: str = Field(..., min_length=1, max_length=5000)
    conversation_id: Optional[str] = Field(default=None, max_length=64)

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
    Verifica el token de Cloudflare Turnstile en servidor.
    Retorna (éxito, mensaje_de_error).
    En producción exige secret real y validación estricta contra Cloudflare.
    En desarrollo/pruebas permite omitir cuando no hay secret o se usan claves de prueba.
    """
    normalized_token = (token or "").strip()

    if _should_bypass_turnstile(normalized_token or None):
        return True, ""

    if not normalized_token:
        return False, "Token de verificación anti-bot requerido."

    secret = _get_turnstile_secret()
    if not secret or _is_turnstile_secret_placeholder(secret):
        logger.error(
            "TURNSTILE_SECRET_KEY no configurada o es placeholder en APP_ENV=%s",
            _APP_ENV,
        )
        return False, "Verificación anti-bot no disponible. Contacte al administrador."
    if not _is_non_production_env() and _is_turnstile_test_secret(secret):
        logger.error(
            "TURNSTILE_SECRET_KEY de prueba rechazada en APP_ENV=production (IP hash=%s)",
            hash_identifier(client_ip),
        )
        return False, "Verificación anti-bot no disponible. Contacte al administrador."

    verify_url = os.getenv(
        "CAPTCHA_VERIFY_URL",
        "https://challenges.cloudflare.com/turnstile/v0/siteverify",
    )
    try:
        async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT_SECONDS) as client:
            response = await client.post(
                verify_url,
                data={"secret": secret, "response": normalized_token, "remoteip": client_ip},
            )
        response.raise_for_status()
        result = response.json()
        if result.get("success") is True:
            return True, ""
        error_codes = result.get("error-codes") or []
        logger.warning(
            "Turnstile rechazado en %s (IP hash=%s, error-codes=%s)",
            _APP_ENV,
            hash_identifier(client_ip),
            error_codes,
        )
        return False, "Verificación anti-bot inválida o expirada. Inténtelo de nuevo."
    except httpx.HTTPError:
        logger.exception("Error de red verificando Turnstile (APP_ENV=%s)", _APP_ENV)
        return False, "No se pudo verificar el CAPTCHA. Inténtelo más tarde."
    except ValueError:
        logger.exception("Respuesta inválida de Turnstile (APP_ENV=%s)", _APP_ENV)
        return False, "No se pudo verificar el CAPTCHA. Inténtelo más tarde."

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

# --- ENDPOINTS DE AUTENTICACIÓN (Conexión directa a tu SQLite) ---
async def _register_handler(request: Request, payload: RegisterRequest):
    """
    Registra al operador de soporte en la tabla de usuarios.
    MEDIA 4 (CWE-306): registro endurecido con honeypot, CAPTCHA y rate limit progresivo
    por IP+usuario/email (M-01), desacoplado del limiter general de la API.
    """
    client_ip = _get_client_ip(request)
    register_key = f"{client_ip}:{payload.username.strip().lower()}"
    email_key = f"email:{hash_identifier(payload.email)}"
    try:
        # Honeypot: los formularios reales nunca rellenan este campo oculto.
        if payload.website:
            logger.warning(f"Registro bloqueado por honeypot (posible bot) desde IP hash={hash_identifier(client_ip)}")
            raise HTTPException(status_code=400, detail="Acceso denegado.")

        if (
            REGISTER_ATTEMPT_TRACKER.is_locked_out(register_key)
            or REGISTER_ATTEMPT_TRACKER.is_locked_out(email_key)
        ):
            _raise_auth_rate_limit(REGISTER_ATTEMPT_TRACKER, register_key, email_key, scope="register")

        user_count = rag_engine.db_messages.count_users()
        is_bootstrap = user_count == 0
        if is_bootstrap and not ALLOW_BOOTSTRAP_REGISTRATION:
            logger.warning(
                "Registro bootstrap rechazado; use setup_admin.py o habilítelo explícitamente "
                f"(IP hash={hash_identifier(client_ip)})"
            )
            raise HTTPException(status_code=403, detail="Acceso denegado.")

        if not is_bootstrap and not ALLOW_PUBLIC_REGISTRATION:
            if not _verify_admin_token(request):
                logger.warning(
                    "Registro rechazado: se requiere un administrador después del bootstrap "
                    f"(IP hash={hash_identifier(client_ip)})"
                )
                raise HTTPException(status_code=403, detail="Acceso denegado.")

        captcha_ok, captcha_error = await _verify_captcha(payload.captcha_token, client_ip)
        if not captcha_ok:
            REGISTER_ATTEMPT_TRACKER.record(register_key, False)
            REGISTER_ATTEMPT_TRACKER.record(email_key, False)
            raise HTTPException(status_code=400, detail=captcha_error)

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
        try:
            rag_engine.db_messages.set_email_verification_code(payload.username, verification_code)
            _send_verification_email(payload.email, verification_code)
        except Exception:
            rag_engine.db_messages.delete_unverified_user(payload.username)
            logger.exception("No fue posible enviar la verificación de email")
            raise HTTPException(status_code=503, detail="No fue posible completar el registro.")
        return {
            "status": "pending_verification",
            "message": "Revisa tu correo para verificar la cuenta.",
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail="Acceso denegado.")

@app.post("/api/auth/register")
@app.post("/api/register")
@auth_limiter.limit("10/hour")
async def register_endpoint(request: Request, payload: RegisterRequest):
    return await _register_handler(request, payload)

@app.post("/api/register/verify")
@auth_limiter.limit("10/hour")
async def verify_registration_endpoint(request: Request, payload: VerifyEmailRequest):
    client_ip = _get_client_ip(request)
    key = f"{client_ip}:verify:{hash_identifier(payload.email)}"
    if REGISTER_ATTEMPT_TRACKER.is_locked_out(key):
        _raise_auth_rate_limit(REGISTER_ATTEMPT_TRACKER, key, scope="register_verify")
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
        if (
            LOGIN_ATTEMPT_TRACKER.is_locked_out(lockout_key)
            or LOGIN_ATTEMPT_TRACKER.is_locked_out(user_lockout_key)
        ):
            _raise_auth_rate_limit(
                LOGIN_ATTEMPT_TRACKER,
                lockout_key,
                user_lockout_key,
                scope="login",
            )

        valido = rag_engine.db_messages.verify_user(payload.username, payload.password)
        LOGIN_ATTEMPT_TRACKER.record(lockout_key, valido)
        LOGIN_ATTEMPT_TRACKER.record(user_lockout_key, valido)
        if not valido:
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
@auth_limiter.limit("60/minute")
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

@app.get("/api/user/list")
@app.get("/api/users")
@limiter.limit("30/minute")
async def list_users(request: Request, admin_user: dict = Depends(require_admin)):
    """Devuelve la lista de usuarios y sus roles para administradores."""
    users = rag_engine.db_messages.list_users()
    return {"users": users}

@app.post("/api/user/role")
@limiter.limit("30/minute")
async def change_user_role(
    request: Request,
    target_username: str = Form(...),
    new_role: str = Form(...),
    admin_user: dict = Depends(require_admin),
):
    """Permite al admin actualizar el rol de un usuario."""
    target_username = target_username.strip().lower()
    new_role = new_role.strip().lower()
    if new_role not in ['admin', 'user']:
        raise HTTPException(status_code=400, detail="El role debe ser 'admin' o 'user'.")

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
            client_ip=_get_client_ip(request),
        )
        raise HTTPException(status_code=400, detail="Acceso denegado.")

    updated = rag_engine.db_messages.update_user_role(target_username, new_role)
    rag_engine.db_messages.log_access_event(
        username=admin_user["username"],
        resource=f"user:{target_username}",
        action=f"set_role:{new_role}",
        allowed=bool(updated),
        client_ip=_get_client_ip(request),
    )
    if not updated:
        raise HTTPException(status_code=404, detail="Usuario no encontrado.")

    return {"status": "success", "message": f"Rol de {target_username} actualizado a {new_role}."}


# ---------------------------------------------------------------------------
# CRUD DE USUARIOS — solo accesible por administradores (require_admin)
# ---------------------------------------------------------------------------

class AdminUserCreateRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=8, max_length=255)
    role: str = Field(default="user")
    email: Optional[str] = Field(default=None, max_length=254)

    @validator("username")
    def username_valid(cls, v):
        if not v.replace("_", "").replace(".", "").replace("-", "").isalnum():
            raise ValueError("Username inválido")
        return v.strip().lower()

    @validator("role")
    def role_valid(cls, v):
        if v.strip().lower() not in ("user", "admin"):
            raise ValueError("Rol debe ser 'user' o 'admin'")
        return v.strip().lower()

    @validator("email")
    def email_valid(cls, v):
        if v is None:
            return v
        normalized = v.strip().lower()
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", normalized):
            raise ValueError("Email inválido")
        return normalized


class AdminPasswordResetRequest(BaseModel):
    password: str = Field(..., min_length=8, max_length=255)


@app.post("/api/users")
@limiter.limit("20/minute")
async def admin_create_user(
    request: Request,
    payload: AdminUserCreateRequest,
    admin_user: dict = Depends(require_admin),
):
    """Crea un usuario directamente desde el panel de administración."""
    existing = rag_engine.db_messages.get_user(payload.username)
    if existing:
        raise HTTPException(status_code=409, detail="El usuario ya existe.")

    ok = rag_engine.db_messages.register_user(
        username=payload.username,
        password=payload.password,
        role=payload.role,
        email=payload.email,
        email_verified=True,
    )
    if not ok:
        raise HTTPException(status_code=400, detail="No se pudo crear el usuario.")

    rag_engine.db_messages.log_access_event(
        username=admin_user["username"],
        resource=f"user:{payload.username}",
        action=f"admin_create:{payload.role}",
        allowed=True,
        client_ip=_get_client_ip(request),
    )
    return {"status": "success", "message": f"Usuario '{payload.username}' creado con rol '{payload.role}'."}


@app.put("/api/users/{target_username}/password")
@limiter.limit("20/minute")
async def admin_reset_password(
    request: Request,
    target_username: str,
    payload: AdminPasswordResetRequest,
    admin_user: dict = Depends(require_admin),
):
    """Permite al admin resetear la contraseña de cualquier usuario."""
    target_username = target_username.strip().lower()
    if not rag_engine.db_messages.get_user(target_username):
        raise HTTPException(status_code=404, detail="Usuario no encontrado.")

    ok = rag_engine.db_messages.update_user_password(target_username, payload.password)
    rag_engine.db_messages.log_access_event(
        username=admin_user["username"],
        resource=f"user:{target_username}",
        action="password_reset",
        allowed=ok,
        client_ip=_get_client_ip(request),
    )
    if not ok:
        raise HTTPException(status_code=400, detail="No se pudo actualizar la contraseña.")
    return {"status": "success", "message": f"Contraseña de '{target_username}' actualizada."}


@app.delete("/api/users/{target_username}")
@limiter.limit("20/minute")
async def admin_delete_user(
    request: Request,
    target_username: str,
    admin_user: dict = Depends(require_admin),
):
    """Elimina un usuario. Protecciones: no puede eliminarse a sí mismo ni al último admin."""
    target_username = target_username.strip().lower()

    if target_username == admin_user["username"]:
        raise HTTPException(status_code=400, detail="No puedes eliminar tu propia cuenta.")

    target_user = rag_engine.db_messages.get_user(target_username)
    if not target_user:
        raise HTTPException(status_code=404, detail="Usuario no encontrado.")

    if target_user["role"] == "admin" and rag_engine.db_messages.count_admins() <= 1:
        rag_engine.db_messages.log_access_event(
            username=admin_user["username"],
            resource=f"user:{target_username}",
            action="delete_last_admin",
            allowed=False,
            client_ip=_get_client_ip(request),
        )
        raise HTTPException(status_code=400, detail="No puedes eliminar al único administrador.")

    ok = rag_engine.db_messages.delete_user(target_username)
    rag_engine.db_messages.log_access_event(
        username=admin_user["username"],
        resource=f"user:{target_username}",
        action="delete_user",
        allowed=ok,
        client_ip=_get_client_ip(request),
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
    # Limitar longitud
    sanitized = sanitized[:5000]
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

def _resolve_conversation_id(requested_id: Optional[str], user: dict, client_ip: str) -> str:
    """Acepta únicamente UUIDv4 y comprueba propiedad antes de reutilizar un recurso."""
    if not requested_id:
        return str(uuid.uuid4())
    try:
        parsed = uuid.UUID(str(requested_id))
        if parsed.version != 4 or str(parsed) != str(requested_id).lower():
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        raise HTTPException(status_code=400, detail="Identificador de conversación inválido.")
    owner_id = rag_engine.db_messages.get_conversation_owner_id(str(parsed))
    allowed = owner_id is None or hmac.compare_digest(str(owner_id), str(user["id"]))
    if owner_id is not None:
        rag_engine.db_messages.log_access_event(
            username=user["username"],
            resource=f"conversation:{parsed}",
            action="write",
            allowed=allowed,
            client_ip=client_ip,
        )
    if not allowed:
        raise HTTPException(status_code=404, detail="Conversación no encontrada.")
    return str(parsed)

def _format_chat_sources(docs) -> list:
    return [
        {
            "source": doc.metadata.get("source", "unknown")[:255],
            "chunk_id": str(doc.metadata.get("chunk_id", "?"))[:255],
            "snippet": doc.page_content[:240],
        }
        for doc in docs
    ]


def _chat_stream_events(
    safe_question: str,
    conversation_id: str,
    authenticated_username: str,
):
    """Generador SSE: reenvía fases, tokens y resultado final del RAG."""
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
            elif chunk_type in ("phase", "token", "final", "ttft", "latency"):
                payload = chunk
            else:
                continue
            yield f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"

        rag_engine.db_messages.update_conversation_timestamp(conversation_id, authenticated_username)
        yield f"data: {json.dumps({'type': 'done', 'content': conversation_id}, ensure_ascii=False)}\n\n"
    except (TimeoutError, httpx.HTTPError, requests.exceptions.RequestException):
        msg = (
            "No pude contactar con Ollama en este momento. El servicio puede estar ocupado "
            "o no disponible. Intenta de nuevo en unos segundos."
        )
        yield f"data: {json.dumps({'type': 'final', 'content': msg}, ensure_ascii=False)}\n\n"
        yield f"data: {json.dumps({'type': 'done', 'content': conversation_id}, ensure_ascii=False)}\n\n"
    except Exception as exc:
        logger.error("Chat stream error: %s", exc)
        yield f"data: {json.dumps({'type': 'error', 'content': 'No se pudo procesar la consulta.'}, ensure_ascii=False)}\n\n"

# --- ENDPOINT DEL CHAT CON INFERENCIA DE OLLAMA (CON SEGURIDAD LLM) ---
@app.post("/api/chat")
@limiter.limit("60/hour", key_func=_get_client_ip)
@limiter.limit("20/hour", key_func=_user_rate_limit_key)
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
        conversation_id = _resolve_conversation_id(
            chat_request.conversation_id,
            authenticated_user,
            _get_client_ip(request),
        )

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
        rag_engine.db_messages.create_conversation(conversation_id, authenticated_username)

        # Siempre usar query_stream: consulta SQLite inventario, Excel, ChromaDB y atributos.
        try:
            generator = rag_engine.query_stream(safe_question, conversation_id, username=authenticated_username)
            full_response = ""
            sources = []

            for chunk in generator:
                if chunk["type"] == "final":
                    full_response = chunk["content"]
                elif chunk["type"] == "sources":
                    sources = [
                        {
                            "source": doc.metadata.get("source", "unknown")[:255],
                            "chunk_id": str(doc.metadata.get("chunk_id", "?"))[:255],
                            "snippet": doc.page_content[:240]
                        }
                        for doc in chunk["content"]
                    ]
            
            # Limitar tamaño de respuesta y aplicar filtro de salida como segunda capa
            # de defensa (además del filtrado ya aplicado dentro de rag_engine).
            full_response = full_response[:10000]
            full_response, _leaked = sanitize_llm_output(full_response)

            # Actualizar timestamp de conversación
            rag_engine.db_messages.update_conversation_timestamp(conversation_id, authenticated_username)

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
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Chat error: {e}")
        raise HTTPException(status_code=500, detail="Acceso denegado.")


@app.post("/api/chat/stream")
@limiter.limit("60/hour", key_func=_get_client_ip)
@limiter.limit("20/hour", key_func=_user_rate_limit_key)
async def chat_stream_endpoint(
    request: Request,
    chat_request: ChatRequest,
    authenticated_user: dict = Depends(require_auth),
):
    """Chat con streaming SSE — evita timeout 524 en túneles Cloudflare."""
    authenticated_username = authenticated_user["username"]
    conversation_id = _resolve_conversation_id(
        chat_request.conversation_id,
        authenticated_user,
        _get_client_ip(request),
    )
    safe_question = _sanitize_prompt(chat_request.question)

    injection_detected, pattern = detect_prompt_injection(safe_question)
    if injection_detected:
        logger.warning(
            "Prompt injection bloqueada (stream) para usuario '%s' (patrón: %s)",
            authenticated_username,
            pattern,
        )
        rag_engine.db_messages.create_conversation(conversation_id, authenticated_username)
        rag_engine.db_messages.save_message(conversation_id, "user", safe_question, username=authenticated_username)
        rag_engine.db_messages.save_message(conversation_id, "assistant", SAFE_REFUSAL_MESSAGE, username=authenticated_username)
        rag_engine.db_messages.registrar_metricas_auditoria(
            conversation_id, safe_question, SAFE_REFUSAL_MESSAGE, 0.0, 0.0, 0, True,
            [{"status": "BLOCKED_BY_GUARDRAIL", "pattern": pattern}], username=authenticated_username
        )

        def blocked_stream():
            yield f"data: {json.dumps({'type': 'final', 'content': SAFE_REFUSAL_MESSAGE}, ensure_ascii=False)}\n\n"
            yield f"data: {json.dumps({'type': 'sources', 'content': []}, ensure_ascii=False)}\n\n"
            yield f"data: {json.dumps({'type': 'done', 'content': conversation_id}, ensure_ascii=False)}\n\n"

        return StreamingResponse(
            blocked_stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
        )

    rag_engine.db_messages.create_conversation(conversation_id, authenticated_username)
    return StreamingResponse(
        _chat_stream_events(safe_question, conversation_id, authenticated_username),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
    )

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

# --- ENDPOINTS DE GESTIÓN DE CONVERSACIONES ---
@app.get("/api/chats")
@app.get("/api/conversations")
@limiter.limit("30/minute")
async def get_conversations(request: Request, user: dict = Depends(require_auth)):
    """Historial de chats del usuario autenticado (filtrado por user_id en BD)."""
    try:
        conversations = rag_engine.db_messages.get_user_conversations(user["username"])
        return {"status": "ok", "conversations": conversations}
    except Exception as e:
        logger.error(f"Get conversations error: {e}")
        raise HTTPException(status_code=500, detail="Acceso denegado.")

@app.get("/api/conversations/{conversation_id}")
@limiter.limit("30/minute")
async def get_conversation(
    request: Request,
    conversation_id: str,
    user: dict = Depends(require_auth),
):
    """
    Obtiene todos los mensajes de una conversación.

    CRÍTICA 2 (IDOR, CWE-639): además de que la propiedad ahora se aplica a nivel de
    esquema (get_conversation_messages solo puede devolver filas de 'username'), se
    verifica explícitamente la propiedad aquí y se registra en el log de auditoría de
    accesos tanto los intentos permitidos como los denegados, para poder detectar
    enumeración de IDs ajenos.
    """
    client_ip = _get_client_ip(request)
    try:
        username = user["username"]
        
        # Sanitizar conversation_id
        conversation_id_safe = str(conversation_id).strip()[:255]

        owner_id = rag_engine.db_messages.get_conversation_owner_id(conversation_id_safe)
        owns_conversation = bool(
            owner_id and hmac.compare_digest(str(owner_id), str(user["id"]))
        )
        rag_engine.db_messages.log_access_event(
            username=username, resource=f"conversation:{conversation_id_safe}",
            action="read", allowed=owns_conversation, client_ip=client_ip
        )
        if not owns_conversation:
            logger.warning(
                f"Intento de acceso no autorizado a conversación '{conversation_id_safe}' "
                f"por usuario '{username}' (posible IDOR)"
            )
            # 404 en vez de 403: no confirmamos ni negamos la existencia de una
            # conversación ajena, para no facilitar la enumeración de IDs.
            raise HTTPException(status_code=404, detail="Conversación no encontrada.")

        try:
            messages = rag_engine.db_messages.get_conversation_messages(conversation_id_safe, username)
            return {"status": "ok", "messages": messages}
        except Exception as e:
            logger.error(f"Get conversation messages error: {e}")
            raise HTTPException(status_code=500, detail="Acceso denegado.")
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Get conversation error: {e}")
        raise HTTPException(status_code=401, detail="Acceso denegado.")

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

    conversation_id_safe = str(conversation_id).strip()[:255]
    try:
        owner_id = rag_engine.db_messages.get_conversation_owner_id(conversation_id_safe)
        owns_conversation = bool(
            owner_id and hmac.compare_digest(str(owner_id), str(user["id"]))
        )
        updated = (
            rag_engine.db_messages.update_conversation_title(
                conversation_id_safe, title, username
            )
            if owns_conversation
            else False
        )
        rag_engine.db_messages.log_access_event(
            username=username, resource=f"conversation:{conversation_id_safe}",
            action="update_title", allowed=bool(updated), client_ip=client_ip
        )
        if not updated:
            logger.warning(
                f"Intento de renombrar conversación ajena/inexistente '{conversation_id_safe}' "
                f"por usuario '{username}' (posible IDOR)"
            )
            raise HTTPException(status_code=404, detail="Conversación no encontrada.")
        return {"status": "ok", "message": "Título actualizado"}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Update conversation title error: {e}")
        raise HTTPException(status_code=500, detail="Acceso denegado.")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=os.getenv("HOST", "0.0.0.0"), port=int(os.getenv("PORT", "8001")))