"""
Autenticación JWT, cookies httpOnly y dependencias RBAC (FastAPI Depends).

Matriz de control:
- require_auth (isAuthenticated): JWT válido + usuario en BD + no revocado.
- require_role('admin', ...): rol vigente desde BD (no del claim JWT).
"""

from __future__ import annotations

import hmac
import logging
import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Callable, Optional

import jwt
from fastapi import HTTPException, Request
from starlette.responses import Response

from token_revocation import is_revoked as is_jwt_revoked, revoke as revoke_jwt

logger = logging.getLogger(__name__)

_KNOWN_WEAK_JWT_SECRETS = frozenset({
    "your-super-secure-jwt-secret-key-2024-change-in-production-for-real-security",
})


def _is_non_production_env() -> bool:
    return os.getenv("APP_ENV", "production").lower() in (
        "development",
        "testing",
        "dev",
        "test",
        "local",
    )


def validate_jwt_secret_config() -> None:
    """
    RECON-02: la clave HS256 debe cargarse desde entorno (JWT_SECRET), sin defaults
    inseguros en producción, con entropía mínima de 32 caracteres (~256 bits).
    """
    raw = os.getenv("JWT_SECRET")
    if raw is None or not str(raw).strip():
        if _is_non_production_env():
            return
        raise RuntimeError(
            "JWT_SECRET no está configurado. Defina una clave aleatoria de al menos 32 caracteres."
        )
    secret = str(raw).strip()
    if len(secret) < 32:
        if _is_non_production_env():
            logger.warning("JWT_SECRET < 32 caracteres (solo aceptable en desarrollo).")
            return
        raise RuntimeError("JWT_SECRET debe tener al menos 32 caracteres en producción.")
    lowered = secret.lower()
    if lowered.startswith("replace-with-") or secret in _KNOWN_WEAK_JWT_SECRETS:
        if _is_non_production_env():
            logger.warning("JWT_SECRET usa un placeholder conocido (desarrollo).")
            return
        raise RuntimeError("JWT_SECRET no puede ser un valor placeholder en producción.")


def _resolve_jwt_secret() -> str:
    raw = os.getenv("JWT_SECRET")
    if raw is None or not str(raw).strip():
        if _is_non_production_env():
            logger.warning(
                "JWT_SECRET not set in environment. Using secure random key for this session."
            )
            return secrets.token_urlsafe(32)
        raise RuntimeError("JWT_SECRET no configurado.")
    secret = str(raw).strip()
    if len(secret) < 32 and _is_non_production_env():
        logger.warning("JWT_SECRET is weak. Should be at least 32 characters.")
    return secret


validate_jwt_secret_config()
JWT_SECRET = _resolve_jwt_secret()

JWT_ALGORITHM = "HS256"
JWT_EXPIRATION_HOURS = int(os.getenv("JWT_EXPIRATION_HOURS", "24"))
JWT_REFRESH_EXPIRATION_DAYS = int(os.getenv("JWT_REFRESH_EXPIRATION_DAYS", "7"))
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "false").lower() == "true"
_COOKIE_SAMESITE_RAW = os.getenv("COOKIE_SAMESITE", "strict").lower()
COOKIE_SAMESITE = _COOKIE_SAMESITE_RAW if _COOKIE_SAMESITE_RAW in ("strict", "lax", "none") else "strict"
if COOKIE_SAMESITE == "none" and not COOKIE_SECURE:
    logger.warning("COOKIE_SAMESITE=none requiere COOKIE_SECURE=true; activando Secure automáticamente.")
    COOKIE_SECURE = True

COOKIE_NAME = "auth_token"
REFRESH_COOKIE_NAME = "refresh_token"
TOKEN_TYPE_ACCESS = "access"
TOKEN_TYPE_REFRESH = "refresh"

_get_user_by_username: Optional[Callable[[str], Optional[dict]]] = None
_get_client_ip_fn: Optional[Callable[[Request], str]] = None


def configure_auth(
    user_getter: Callable[[str], Optional[dict]],
    client_ip_getter: Callable[[Request], str],
) -> None:
    global _get_user_by_username, _get_client_ip_fn
    _get_user_by_username = user_getter
    _get_client_ip_fn = client_ip_getter


def _client_ip(request: Request) -> str:
    if _get_client_ip_fn:
        return _get_client_ip_fn(request)
    return request.client.host if request.client else "unknown"


def extract_token(request: Request) -> Optional[str]:
    token = request.cookies.get(COOKIE_NAME)
    if token:
        return token
    authorization = request.headers.get("Authorization")
    if authorization and authorization.startswith("Bearer "):
        return authorization[7:]
    return None


def extract_refresh_token(request: Request) -> Optional[str]:
    token = request.cookies.get(REFRESH_COOKIE_NAME)
    if token:
        return token
    authorization = request.headers.get("X-Refresh-Token") or request.headers.get("Authorization")
    if authorization and authorization.startswith("Refresh "):
        return authorization[8:]
    return None


def decode_jwt_token(token: str, *, check_revoked: bool = True, expected_type: Optional[str] = None) -> Optional[dict]:
    try:
        if token.startswith("Bearer "):
            token = token[7:]
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        token_type = payload.get("type", TOKEN_TYPE_ACCESS)
        if expected_type and token_type != expected_type:
            return None
        if check_revoked and is_jwt_revoked(payload.get("jti"), token):
            logger.warning("JWT rechazado: revocado server-side (logout)")
            return None
        return payload
    except jwt.ExpiredSignatureError:
        logger.warning("JWT token expirado")
        return None
    except jwt.InvalidTokenError as exc:
        logger.warning("JWT inválido: %s", exc)
        return None


def generate_access_token(username: str, role: str) -> str:
    if not _get_user_by_username:
        raise RuntimeError("auth.configure_auth() no fue invocado")
    user = _get_user_by_username(username)
    if not user:
        raise ValueError("Usuario inexistente")
    payload = {
        "sub": user["id"],
        "username": user["username"],
        "role": role,
        "type": TOKEN_TYPE_ACCESS,
        "jti": str(uuid.uuid4()),
        "iat": datetime.now(timezone.utc),
        "exp": datetime.now(timezone.utc) + timedelta(hours=JWT_EXPIRATION_HOURS),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def generate_refresh_token(username: str) -> str:
    if not _get_user_by_username:
        raise RuntimeError("auth.configure_auth() no fue invocado")
    user = _get_user_by_username(username)
    if not user:
        raise ValueError("Usuario inexistente")
    payload = {
        "sub": user["id"],
        "username": user["username"],
        "type": TOKEN_TYPE_REFRESH,
        "jti": str(uuid.uuid4()),
        "iat": datetime.now(timezone.utc),
        "exp": datetime.now(timezone.utc) + timedelta(days=JWT_REFRESH_EXPIRATION_DAYS),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def apply_auth_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        key=COOKIE_NAME,
        value=token,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite=COOKIE_SAMESITE,
        max_age=JWT_EXPIRATION_HOURS * 3600,
        path="/",
    )


def apply_refresh_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=token,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite=COOKIE_SAMESITE,
        max_age=JWT_REFRESH_EXPIRATION_DAYS * 86400,
        path="/api/auth",
    )


def clear_auth_cookie(response: Response) -> None:
    for cookie_name in (COOKIE_NAME, REFRESH_COOKIE_NAME):
        response.delete_cookie(
            key=cookie_name,
            path="/" if cookie_name == COOKIE_NAME else "/api/auth",
            httponly=True,
            secure=COOKIE_SECURE,
            samesite=COOKIE_SAMESITE,
        )
        response.set_cookie(
            key=cookie_name,
            value="",
            max_age=0,
            expires=0,
            path="/" if cookie_name == COOKIE_NAME else "/api/auth",
            httponly=True,
            secure=COOKIE_SECURE,
            samesite=COOKIE_SAMESITE,
        )


def issue_session_cookies(response: Response, username: str, role: str) -> None:
    access = generate_access_token(username, role)
    refresh = generate_refresh_token(username)
    apply_auth_cookie(response, access)
    apply_refresh_cookie(response, refresh)


def revoke_token_raw(token: str) -> None:
    if not token:
        return
    try:
        payload = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM],
            options={"verify_exp": False},
        )
    except jwt.InvalidTokenError:
        return
    exp_ts = payload.get("exp")
    if not exp_ts:
        return
    expires_at = datetime.fromtimestamp(exp_ts, tz=timezone.utc)
    revoke_jwt(payload.get("jti"), token, expires_at)


def revoke_request_tokens(request: Request) -> None:
    revoke_token_raw(extract_token(request) or "")
    revoke_token_raw(extract_refresh_token(request) or "")


def get_username_from_token(request: Request) -> Optional[str]:
    token = extract_token(request)
    if not token:
        return None
    payload = decode_jwt_token(token)
    return payload.get("username") if payload else None


def get_authenticated_user(request: Request) -> Optional[dict]:
    if not _get_user_by_username:
        return None
    token = extract_token(request)
    if not token:
        return None
    payload = decode_jwt_token(token, expected_type=TOKEN_TYPE_ACCESS)
    if not payload or not payload.get("username"):
        return None
    user = _get_user_by_username(payload["username"])
    if not user:
        return None
    token_subject = payload.get("sub")
    if token_subject and not hmac.compare_digest(str(token_subject), str(user["id"])):
        logger.warning("JWT rechazado por identidad de BD inconsistente")
        return None
    return user


async def require_auth(request: Request) -> dict:
    """isAuthenticated — JWT válido; 401 si falla."""
    user = get_authenticated_user(request)
    if not user:
        logger.warning(
            "Acceso denegado (sin sesión válida) — ruta='%s', ip='%s'",
            request.url.path,
            _client_ip(request),
        )
        raise HTTPException(status_code=401, detail="Autenticación requerida.")
    return user


def require_role(*allowed_roles: str, detail = "Acceso denegado: permisos insuficientes."):
    """Factory RBAC — rol desde BD; 403 si no está en allowed_roles.

    Args:
        *allowed_roles: Roles que tienen acceso (leídos desde BD, no del claim JWT).
        detail: Mensaje 403 personalizable; por defecto genérico para no filtrar info.
    """

    async def _dependency(request: Request) -> dict:
        client_ip = _client_ip(request)
        user = get_authenticated_user(request)
        if not user:
            logger.warning(
                "Acceso denegado (sin sesión) — ruta='%s', ip='%s', roles_requeridos=%s",
                request.url.path,
                client_ip,
                allowed_roles,
            )
            raise HTTPException(status_code=401, detail="Autenticación requerida.")
        if user["role"] not in allowed_roles:
            logger.warning(
                "RBAC denegado — ruta='%s', usuario='%s', rol='%s', requerido=%s, ip='%s'",
                request.url.path,
                user.get("username"),
                user.get("role"),
                allowed_roles,
                client_ip,
            )
            raise HTTPException(
                status_code=403,
                detail=detail,
            )
        return user

    return _dependency


require_admin = require_role("admin")
# Dependencia específica para endpoints de directorio de usuarios (SEG-IDOR-02).
# Usa un mensaje 403 diferenciado que confirma el requisito de rol sin revelar
# información de estructura interna.
# El detail es un dict con error code reconocido por el http_exception_handler
# de server.py, que lo deja pasar sin normalizar (mismo patrón que registration_disabled).
require_admin_directory = require_role(
    "admin",
    detail={"error": "admin_required", "detail": "Acceso denegado: se requieren privilegios de administrador"},
)
requireRole = require_role  # alias para auditorías / documentación RBAC

# Matriz de control de acceso (referencia operativa — ver auditoría de rutas).
ROUTE_ACCESS_MATRIX = {
    "POST /api/auth/login": "public",
    "POST /api/auth/register": "public (403 registration_disabled if ALLOW_PUBLIC_REGISTRATION=false)",
    "POST /api/register": "legacy alias → POST /api/auth/register",
    "POST /api/register/verify": "public (403 if registration disabled)",
    "POST /api/auth/logout": "authenticated",
    "POST /api/auth/refresh": "refresh_token",
    "GET  /api/auth/me": "authenticated",
    "POST /api/chat": "authenticated",
    "GET  /api/chats": "authenticated (owner only)",
    "GET  /api/conversations": "authenticated (owner only)",
    "GET  /api/conversations/{id}": "authenticated (owner only)",
    "POST /api/admin/conversations/{id}/audit": "admin (justified audit)",
    "GET  /api/user/list": "admin",
    "POST /api/user/role": "admin (demotion/user only; no admin promotion)",
    "POST /api/users": "admin (standard user creation only)",
    "POST /api/admin/system/users": "admin + re-auth (privileged admin creation)",
    "POST /api/admin/roles/promote": "admin + re-auth (privileged role promotion)",
    "POST /api/upload": "admin",
    "GET  /api/inventory": "authenticated",
    "POST /api/inventory/add": "admin",
    "DELETE /api/inventory/delete": "admin",
    "GET  /api/stats": "admin",
}
