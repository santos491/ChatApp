"""Fixtures compartidas para aislar estado entre pruebas de seguridad."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _reset_security_rate_limit_state():
    """Evita contaminación cruzada de trackers y slowapi entre tests."""
    import server

    server.LOGIN_ATTEMPT_TRACKER._store.clear()
    server.REGISTER_ATTEMPT_TRACKER._store.clear()

    storage = getattr(server.limiter, "_storage", None)
    if storage is not None and hasattr(storage, "storage"):
        storage.storage.clear()

    yield

    server.LOGIN_ATTEMPT_TRACKER._store.clear()
    server.REGISTER_ATTEMPT_TRACKER._store.clear()
    if storage is not None and hasattr(storage, "storage"):
        storage.storage.clear()
