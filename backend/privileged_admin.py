"""
Flujo privilegiado para aprovisionamiento y elevación de cuentas administrativas.

Exige re-autenticación (contraseña del administrador activo) antes de otorgar
privilegios elevados, aplicando el principio de mínimo privilegio.
"""

import logging
from typing import Callable, Optional

from fastapi import HTTPException, Request

from security_audit import (
    SECURITY_EVENT_ADMIN_REAUTH_FAILED,
    STATUS_FAILURE,
    log_security_event,
)

logger = logging.getLogger(__name__)


def verify_admin_reauthentication(
    db,
    *,
    admin_user: dict,
    current_admin_password: str,
    request: Request,
    client_ip: str,
) -> None:
    """
    Valida la contraseña del administrador que ejecuta la operación privilegiada.
    Rechaza con 401 si la prueba de verificación falla o está ausente.
    """
    if not current_admin_password or not current_admin_password.strip():
        log_security_event(
            db,
            event_type=SECURITY_EVENT_ADMIN_REAUTH_FAILED,
            actor_user=admin_user,
            status=STATUS_FAILURE,
            ip_address=client_ip,
            user_agent=request.headers.get("User-Agent"),
            details="missing_password",
        )
        raise HTTPException(
            status_code=401,
            detail="Se requiere re-autenticación: proporcione current_admin_password.",
        )

    if not db.verify_user(admin_user["username"], current_admin_password):
        logger.warning(
            "Re-autenticación fallida para operación privilegiada — admin='%s', ip=%s",
            admin_user["username"],
            client_ip,
        )
        log_security_event(
            db,
            event_type=SECURITY_EVENT_ADMIN_REAUTH_FAILED,
            actor_user=admin_user,
            status=STATUS_FAILURE,
            ip_address=client_ip,
            user_agent=request.headers.get("User-Agent"),
            details="invalid_password",
        )
        raise HTTPException(
            status_code=401,
            detail="Re-autenticación fallida: contraseña de administrador incorrecta.",
        )


def authorize_privileged_admin_operation(
    request: Request,
    *,
    admin_user: dict,
    current_admin_password: str,
    db,
    client_ip_getter: Callable[[Request], str],
    optional_super_admin_key: str = "",
    provided_super_admin_key: str = "",
) -> None:
    """
    Paso de verificación combinado: re-autenticación obligatoria y, si está
    configurada, clave de super-administrador como segundo factor opcional.
    """
    client_ip = client_ip_getter(request)
    verify_admin_reauthentication(
        db,
        admin_user=admin_user,
        current_admin_password=current_admin_password,
        request=request,
        client_ip=client_ip,
    )
    if optional_super_admin_key:
        import hmac

        if not provided_super_admin_key or not hmac.compare_digest(
            provided_super_admin_key, optional_super_admin_key
        ):
            log_security_event(
                db,
                event_type=SECURITY_EVENT_ADMIN_REAUTH_FAILED,
                actor_user=admin_user,
                status=STATUS_FAILURE,
                ip_address=client_ip,
                user_agent=request.headers.get("User-Agent"),
                details="invalid_super_admin_key",
            )
            raise HTTPException(
                status_code=403,
                detail="Clave de super-administrador inválida o ausente.",
            )
