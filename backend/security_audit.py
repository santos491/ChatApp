"""
Servicio de auditoría inmutable para eventos de seguridad sobre cuentas privilegiadas.
"""

from datetime import datetime, timezone
import logging
from typing import Optional

logger = logging.getLogger(__name__)

# Tipos de evento de ciclo de vida administrativo
SECURITY_EVENT_ADMIN_CREATED = "SECURITY_EVENT_ADMIN_CREATED"
SECURITY_EVENT_ADMIN_ROLE_PROMOTED = "SECURITY_EVENT_ADMIN_ROLE_PROMOTED"
SECURITY_EVENT_ADMIN_DELETED = "SECURITY_EVENT_ADMIN_DELETED"
SECURITY_EVENT_ADMIN_PASSWORD_RESET = "SECURITY_EVENT_ADMIN_PASSWORD_RESET"
SECURITY_EVENT_ADMIN_CREATE_BLOCKED = "SECURITY_EVENT_ADMIN_CREATE_BLOCKED"
SECURITY_EVENT_ADMIN_PROMOTION_BLOCKED = "SECURITY_EVENT_ADMIN_PROMOTION_BLOCKED"
SECURITY_EVENT_ADMIN_REAUTH_FAILED = "SECURITY_EVENT_ADMIN_REAUTH_FAILED"

STATUS_SUCCESS = "SUCCESS"
STATUS_FAILURE = "FAILURE"


def log_security_event(
    db,
    *,
    event_type: str,
    actor_user: dict,
    status: str,
    target_user: Optional[dict] = None,
    target_username: Optional[str] = None,
    ip_address: Optional[str] = None,
    user_agent: Optional[str] = None,
    details: Optional[str] = None,
) -> None:
    """Registra de forma síncrona un evento de seguridad sobre cuentas administrativas."""
    target_user_id = target_user.get("id") if target_user else None
    resolved_target_username = (
        target_user.get("username") if target_user else target_username
    )
    db.log_security_audit_event(
        event_type=event_type,
        actor_user_id=actor_user["id"],
        actor_username=actor_user["username"],
        target_user_id=target_user_id,
        target_username=resolved_target_username,
        ip_address=ip_address,
        user_agent=user_agent,
        status=status,
        details=details,
    )
    logger.info(
        "SECURITY_AUDIT | ts=%s | event=%s | actor=%s | target=%s | status=%s | ip=%s",
        datetime.now(timezone.utc).isoformat(),
        event_type,
        actor_user.get("username"),
        resolved_target_username,
        status,
        ip_address,
    )
