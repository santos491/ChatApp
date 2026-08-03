"""
SEG-AUTH-02 — Internal Object Repr in RateLimit Header
=======================================================
Verifica que la respuesta HTTP 429 generada por slowapi no exponga el repr()
interno del objeto Python en la cabecera ``x-ratelimit-limit``.

CVSS 4.3 | OWASP A09 — Information Disclosure / Security Logging Failures

Casos cubiertos
---------------
1. test_ratelimit_header_no_exposes_object_repr
   Fuerza un 429 en el endpoint de login (límite: 5/minute) y verifica que
   ``x-ratelimit-limit`` devuelva un valor limpio sin repr de objeto Python.

2. test_ratelimit_all_headers_are_clean
   Itera TODAS las cabeceras del 429 y garantiza que ninguna contenga el
   patrón ``<... object at 0x...>``.

3. test_ratelimit_limit_value_is_numeric_or_rate_string
   Verifica que el valor de ``x-ratelimit-limit`` sea numérico o siga el
   formato de tasa estándar (ej. "5/minute", "100", "10 per 1 minute").

4. test_sanitize_limit_value_rejects_object_repr  (unitario)
   Prueba unitaria directa sobre ``_sanitize_limit_value`` de rate_limiting.py
   con un stub que simula el Limit object de slowapi.

Ejecutar:
    python -m pytest tests/test_security_ratelimit.py -v
"""

from __future__ import annotations

import os
import re
import sys
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

# ---------------------------------------------------------------------------
# Bootstrap — debe hacerse antes de importar server
# ---------------------------------------------------------------------------
_TEMP_DIR = tempfile.TemporaryDirectory()
_BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(_BACKEND_DIR))

os.environ.setdefault("JWT_SECRET", "test-secret-for-seg-auth-02-min-32chars!!")
os.environ.setdefault("APP_ENV", "testing")
os.environ.setdefault("ALTCHA_HMAC_KEY", "test-altcha-hmac-key-32chars-minimum!")
os.environ.setdefault("ALTCHA_SKIP_VERIFY", "true")
os.environ.setdefault("SQLITE_DB_PATH", str(Path(_TEMP_DIR.name) / "seg_auth02.db"))
os.environ.setdefault("CHROMA_PERSIST_DIRECTORY", str(Path(_TEMP_DIR.name) / "chroma"))
os.environ.setdefault("TEMP_UPLOAD_DIR", str(Path(_TEMP_DIR.name) / "uploads"))
os.environ.setdefault("ENABLE_API_DOCS", "false")

import server  # noqa: E402
from rate_limiting import _sanitize_limit_value  # noqa: E402

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# Patrón que delata un repr() de objeto Python en cabeceras HTTP
_OBJECT_REPR_PATTERN = re.compile(r"<[^>]+object at 0x[0-9a-fA-F]+>")
# Patrón que valida un valor limpio de rate-limit
_CLEAN_RATE_PATTERN = re.compile(
    r"^\d+$"                           # numérico puro, ej. "5"
    r"|^\d+\s*/\s*\w+$"               # formato "N/unit", ej. "5/minute"
    r"|^\d+\s+per\s+\d*\s*\w+$"       # formato "N per M unit"
    r"|^unknown$",                     # valor de fallback explícito
    re.IGNORECASE,
)

_LOGIN_URL = "/api/login"
_LOGIN_PAYLOAD = {"username": "nonexistent_seg_auth02", "password": "WrongPass1!"}


def _clear_limiter_storage():
    storage = getattr(server.limiter, "_storage", None)
    if storage is not None and hasattr(storage, "storage"):
        storage.storage.clear()


# ---------------------------------------------------------------------------
# Fixture: estado limpio entre tests
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _reset_state():
    _clear_limiter_storage()
    server.LOGIN_ATTEMPT_TRACKER._store.clear()
    yield
    _clear_limiter_storage()
    server.LOGIN_ATTEMPT_TRACKER._store.clear()


# ---------------------------------------------------------------------------
# Fixture: cliente HTTP con IP fija para controlar la ventana de rate limit
# ---------------------------------------------------------------------------

@pytest.fixture()
def client():
    with TestClient(server.app, base_url="http://localhost") as c:
        yield c


def _force_429(client, *, extra_requests: int = 1) -> "httpx.Response":
    """
    Envía peticiones al endpoint de login hasta superar el límite (5/minute)
    y devuelve la última respuesta HTTP 429.
    """
    last_response = None
    # El límite es 5/minute; enviamos 5 + extra_requests para asegurar el 429
    for _ in range(5 + extra_requests):
        resp = client.post(_LOGIN_URL, json=_LOGIN_PAYLOAD)
        last_response = resp
        if resp.status_code == 429:
            return resp
    # Si llegamos aquí sin 429, algo falló en el setup del test
    pytest.fail(
        f"Se esperaba HTTP 429 tras superar el límite de rate limiting, "
        f"pero el último código fue {last_response.status_code}."
    )


# ---------------------------------------------------------------------------
# Test 1: cabecera x-ratelimit-limit no expone repr de objeto Python
# ---------------------------------------------------------------------------

class TestSEGAUTH02HeaderNoObjectRepr:
    """SEG-AUTH-02: x-ratelimit-limit no debe contener repr de objeto Python."""

    def test_ratelimit_header_no_exposes_object_repr(self, client):
        """
        Fuerza un HTTP 429 y verifica que x-ratelimit-limit no contenga
        '<slowapi.wrappers.Limit object at 0x...>' ni variantes similares.
        """
        response = _force_429(client)

        assert response.status_code == 429, (
            f"Se esperaba 429, se obtuvo {response.status_code}"
        )

        limit_header = response.headers.get("x-ratelimit-limit", "")

        # Aserción principal: no debe haber repr de objeto Python
        assert "object at" not in limit_header, (
            f"SEG-AUTH-02 FAIL: x-ratelimit-limit expone repr interno de Python: "
            f"'{limit_header}'"
        )
        assert not _OBJECT_REPR_PATTERN.search(limit_header), (
            f"SEG-AUTH-02 FAIL: x-ratelimit-limit contiene patrón de repr de objeto: "
            f"'{limit_header}'"
        )
        # No debe haber '<' en un valor de header de rate limit
        assert "<" not in limit_header, (
            f"SEG-AUTH-02 FAIL: x-ratelimit-limit contiene '<': '{limit_header}'"
        )

    def test_ratelimit_all_headers_are_clean(self, client):
        """
        Ninguna cabecera de la respuesta 429 debe exponer repr de objeto Python.
        Cubre el caso de que el objeto se filtre en otra cabecera no estándar.
        """
        response = _force_429(client)

        assert response.status_code == 429

        contaminated = [
            f"{name}: {value}"
            for name, value in response.headers.items()
            if _OBJECT_REPR_PATTERN.search(value) or "object at" in value
        ]
        assert not contaminated, (
            f"SEG-AUTH-02 FAIL: cabeceras con repr de objeto Python detectadas:\n"
            + "\n".join(f"  {h}" for h in contaminated)
        )

    def test_ratelimit_limit_value_is_numeric_or_rate_string(self, client):
        """
        El valor de x-ratelimit-limit debe ser numérico o un formato de tasa
        estándar legible por humanos (ej. '5/minute', '5 per 1 minute', 'unknown').
        """
        response = _force_429(client)

        assert response.status_code == 429

        limit_header = response.headers.get("x-ratelimit-limit", "")

        assert limit_header, (
            "Se esperaba la cabecera x-ratelimit-limit en la respuesta 429"
        )
        assert _CLEAN_RATE_PATTERN.match(limit_header), (
            f"SEG-AUTH-02 FAIL: x-ratelimit-limit tiene formato inesperado: "
            f"'{limit_header}'. Se espera numérico o formato de tasa estándar."
        )

    def test_retry_after_header_present_and_numeric(self, client):
        """La cabecera Retry-After debe estar presente y ser un entero >= 0."""
        response = _force_429(client)

        assert response.status_code == 429

        retry_after = response.headers.get("retry-after", "")
        assert retry_after, "Se esperaba cabecera Retry-After en respuesta 429"
        assert retry_after.isdigit(), (
            f"Retry-After debe ser un entero, se obtuvo: '{retry_after}'"
        )
        assert int(retry_after) >= 0


# ---------------------------------------------------------------------------
# Test 4: unitario sobre _sanitize_limit_value
# ---------------------------------------------------------------------------

class TestSanitizeLimitValueUnit:
    """Prueba unitaria de la función _sanitize_limit_value de rate_limiting."""

    def test_integer_input_is_returned_as_string(self):
        assert _sanitize_limit_value(5) == "5"

    def test_plain_string_rate_is_returned_unchanged(self):
        assert _sanitize_limit_value("5/minute") == "5/minute"

    def test_rate_item_string_format_is_returned_unchanged(self):
        assert _sanitize_limit_value("10 per 1 minute") == "10 per 1 minute"

    def test_object_repr_string_is_rejected(self):
        """Una cadena con repr de objeto Python debe ser reemplazada por 'unknown'."""
        malicious = "<slowapi.wrappers.Limit object at 0xffff4f32c850>"
        result = _sanitize_limit_value(malicious)
        assert result == "unknown", (
            f"Se esperaba 'unknown' para repr de objeto, se obtuvo: '{result}'"
        )
        assert "object at" not in result
        assert "<" not in result

    def test_object_with_limit_attribute_returns_inner_string(self):
        """Un objeto con .limit cuyo str() es limpio debe devolver ese string."""

        class FakeRateLimitItem:
            def __str__(self):
                return "5 per 1 minute"

        class FakeLimitObject:
            limit = FakeRateLimitItem()

        result = _sanitize_limit_value(FakeLimitObject())
        assert result == "5 per 1 minute"
        assert "object at" not in result
        assert "<" not in result

    def test_object_without_str_returns_unknown(self):
        """Un objeto cuyo str() produce repr de objeto debe devolver 'unknown'."""

        class BrokenLimitObject:
            # Sin .limit y sin __str__ útil → usa el repr por defecto
            pass

        obj = BrokenLimitObject()
        raw_repr = str(obj)
        # Si el repr contiene 'object at', sanitize debe retornar 'unknown'
        if "object at" in raw_repr:
            result = _sanitize_limit_value(obj)
            assert result == "unknown"

    def test_object_with_object_repr_in_inner_limit(self):
        """Si .limit también produce repr de objeto, debe devolver 'unknown'."""

        class BrokenInner:
            pass  # str() producirá repr con "object at"

        class FakeLimitWithBrokenInner:
            limit = BrokenInner()

        result = _sanitize_limit_value(FakeLimitWithBrokenInner())
        # Si BrokenInner().__str__ produce object repr, debe retornar "unknown"
        if "object at" in str(BrokenInner()):
            assert result == "unknown"
