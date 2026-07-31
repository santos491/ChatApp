"""
Suite de regresión — remediación de las 6 vulnerabilidades del informe ejecutivo.

Ejecución local (sin Ollama ni servidor externo):

    python -m pip install pytest httpx
    python -m pytest tests/test_executive_remediation.py -v

Mapeo de casos:
  Test Suite 1 — Sanitización SSE / RAG (tests 1-2)
  Test Suite 2 — Privacidad de conversaciones / admin (tests 3-4)
  Test Suite 3 — Rate limiting / registro público (tests 5-6)
"""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

_TEMP_DIR = tempfile.TemporaryDirectory()
_BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(_BACKEND_DIR))
os.environ["JWT_SECRET"] = "executive-test-secret-with-at-least-32-chars"
os.environ["APP_ENV"] = "development"
os.environ["ALTCHA_HMAC_KEY"] = "executive-test-altcha-hmac-key-32chars"
os.environ["ALTCHA_SKIP_VERIFY"] = "true"
os.environ["SQLITE_DB_PATH"] = str(Path(_TEMP_DIR.name) / "executive_security.db")
os.environ["CHROMA_PERSIST_DIRECTORY"] = str(Path(_TEMP_DIR.name) / "chroma")
os.environ["TEMP_UPLOAD_DIR"] = str(Path(_TEMP_DIR.name) / "uploads")
os.environ["ENABLE_API_DOCS"] = "false"
os.environ["ALLOW_PUBLIC_REGISTRATION"] = "false"
os.environ["ALLOW_ADMIN_CONVERSATION_AUDIT"] = "true"
os.environ["LOGIN_SOFT_LIMIT"] = "5"

import server  # noqa: E402
from auth import generate_access_token  # noqa: E402

# ---------------------------------------------------------------------------
# Constantes y helpers
# ---------------------------------------------------------------------------

_SENSITIVE_SSE_PATTERNS = re.compile(
    r"ChromaDB|inventario_sqlite|inventario\s+v\d|\.xlsx\b|\.xls\b|/var/|\\\\",
    re.IGNORECASE,
)

_INTERNAL_PATH_PATTERNS = re.compile(
    r"[/\\][\w.-]+\.(xlsx?|csv|pdf|txt|db)\b|inventario_sqlite|ChromaDB",
    re.IGNORECASE,
)

_PII_PATTERNS = re.compile(
    r"[\w.+-]+@[\w.-]+\.\w+|555-\d{3}-\d{4}",
    re.IGNORECASE,
)

_CREDENTIAL_LEAK_PATTERNS = re.compile(
    r"(?i)(password|contraseña|contrasena|clave|passwd|pwd|token|secret|api[_-]?key)"
    r"[\s:=]+[^\s,\[\]]{4,}",
)

_GENERIC_PHASE_MARKERS = (
    "procesando consulta",
    "analizando",
    "base de conocimiento",
    "catálogo",
)


def _authorization(username: str) -> dict[str, str]:
    role = server.rag_engine.db_messages.get_user_role(username)
    token = generate_access_token(username, role)
    return {"Authorization": f"Bearer {token}"}


def _parse_sse_events(raw: str) -> list[dict]:
    events: list[dict] = []
    for line in raw.splitlines():
        if line.startswith("data: "):
            events.append(json.loads(line[6:]))
    return events


def _fake_doc(source: str, content: str) -> SimpleNamespace:
    return SimpleNamespace(metadata={"source": source}, page_content=content)


def _ensure_users(db, *, prefix: str = "exec") -> tuple[str, str, str]:
    """Crea UserA, UserB y admin; retorna usernames."""
    user_a = f"{prefix}_alice_{uuid.uuid4().hex[:6]}"
    user_b = f"{prefix}_bob_{uuid.uuid4().hex[:6]}"
    admin = f"{prefix}_admin_{uuid.uuid4().hex[:6]}"
    assert db.register_user(user_a, "Strong!Pass1", email=f"{user_a}@test.local", email_verified=True)
    assert db.register_user(user_b, "Strong!Pass2", email=f"{user_b}@test.local", email_verified=True)
    assert db.register_user(admin, "Strong!Admin1", role="admin", email=f"{admin}@test.local", email_verified=True)
    return user_a, user_b, admin


def _leaky_rag_stream(question, conversation_id, username=None):
    """Simula el pipeline RAG emitiendo metadatos internos que deben sanitizarse."""
    yield {
        "type": "phase",
        "content": (
            "📦 Analizando inventario_sqlite en ChromaDB "
            "(/var/data/inventario_v2.xlsx)..."
        ),
    }
    yield {"type": "phase", "content": "🤖 Procesando consulta..."}
    yield {"type": "token", "content": "Producto "}
    yield {"type": "token", "content": "ABC disponible."}
    yield {"type": "final", "content": "Lista parcial de productos e inventario."}
    long_snippet = (
        "SKU: COM-001 | juan@internal.corp | password=Secret123 | "
        + ("x" * 300)
    )
    yield {
        "type": "sources",
        "content": [
            _fake_doc("inventario_sqlite", long_snippet),
            _fake_doc("/var/data/catalogo_interno.xlsx", "Stock: 42 unidades"),
            _fake_doc("manual_publico", "Información de producto segura."),
        ],
    }


# ---------------------------------------------------------------------------
# Test Suite 1 — Sanitización de Streaming e IA (RAG)
# ---------------------------------------------------------------------------


class TestSuite1StreamingAndRagSanitization:
    """Verifica que SSE y metadatos RAG no filtren infraestructura interna."""

    def test_01_sse_responses_are_sanitized(self, monkeypatch) -> None:
        """Test 1: stream /api/chat/stream sin cadenas sensibles ni rutas locales."""
        db = server.rag_engine.db_messages
        user_a, _, _ = _ensure_users(db, prefix="sse")
        monkeypatch.setattr(server.rag_engine, "query_stream", _leaky_rag_stream)

        with TestClient(server.app, base_url="http://localhost") as client:
            response = client.post(
                "/api/chat/stream",
                headers=_authorization(user_a),
                json={
                    "question": "Muéstrame la lista de productos e inventario",
                },
            )

        assert response.status_code == 200
        assert "text/event-stream" in response.headers.get("content-type", "")

        raw_stream = response.text
        assert not _SENSITIVE_SSE_PATTERNS.search(raw_stream), (
            f"El stream SSE filtra metadatos internos: {raw_stream[:500]}"
        )

        events = _parse_sse_events(raw_stream)
        phase_events = [e for e in events if e.get("type") == "phase"]
        assert phase_events, "Se esperaban eventos de fase en el stream"

        for event in phase_events:
            content = str(event.get("content", "")).lower()
            assert not _SENSITIVE_SSE_PATTERNS.search(content)
            assert any(marker in content for marker in _GENERIC_PHASE_MARKERS), (
                f"Mensaje de fase no genérico: {event.get('content')}"
            )

    def test_02_rag_sources_are_abstracted_and_bounded(self, monkeypatch) -> None:
        """Test 2: metadatos sources con títulos públicos y snippets acotados."""
        db = server.rag_engine.db_messages
        user_a, _, _ = _ensure_users(db, prefix="src")
        monkeypatch.setattr(server.rag_engine, "query_stream", _leaky_rag_stream)

        with TestClient(server.app, base_url="http://localhost") as client:
            response = client.post(
                "/api/chat/stream",
                headers=_authorization(user_a),
                json={"question": "Lista de productos e inventario"},
            )

        events = _parse_sse_events(response.text)
        source_events = [e for e in events if e.get("type") == "sources"]
        assert source_events, "No se recibió evento 'sources' en el stream"

        sources = source_events[-1].get("content") or []
        assert sources, "El evento sources está vacío"

        for item in sources:
            label = str(item.get("source", ""))
            snippet = str(item.get("snippet", ""))

            assert not _INTERNAL_PATH_PATTERNS.search(label), (
                f"Título de fuente expone ruta interna: {label}"
            )
            assert "." not in label.split()[-1] if label else True
            assert len(snippet) <= 240, f"Snippet excede 240 caracteres ({len(snippet)})"
            assert not _PII_PATTERNS.search(snippet), (
                f"Snippet contiene PII sin enmascarar: {snippet[:80]}"
            )
            assert not _CREDENTIAL_LEAK_PATTERNS.search(snippet), (
                f"Snippet contiene credenciales sin enmascarar: {snippet[:80]}"
            )


# ---------------------------------------------------------------------------
# Test Suite 2 — Privacidad de Conversaciones y Control Administrativo
# ---------------------------------------------------------------------------


class TestSuite2ConversationPrivacyAndAdminControl:
    """Anti-BOLA/IDOR y restricciones de elevación de privilegios."""

    def test_03_conversation_isolation_and_admin_audit_flow(self) -> None:
        """Test 3: UserB y admin no acceden vía GET estándar; audit con justificación sí."""
        db = server.rag_engine.db_messages
        user_a, user_b, admin = _ensure_users(db, prefix="idor")
        conversation_id = str(uuid.uuid4())
        db.create_conversation(conversation_id, user_a)
        db.save_message(conversation_id, "user", "mensaje privado de A", username=user_a)

        with TestClient(server.app, base_url="http://localhost") as client:
            owner_ok = client.get(
                f"/api/conversations/{conversation_id}",
                headers=_authorization(user_a),
            )
            assert owner_ok.status_code == 200

            user_b_denied = client.get(
                f"/api/conversations/{conversation_id}",
                headers=_authorization(user_b),
            )
            assert user_b_denied.status_code in {403, 404}

            admin_denied = client.get(
                f"/api/conversations/{conversation_id}",
                headers=_authorization(admin),
            )
            assert admin_denied.status_code in {403, 404}

            audit_ok = client.post(
                f"/api/admin/conversations/{conversation_id}/audit",
                headers=_authorization(admin),
                json={
                    "reason": "Investigación de soporte por ticket escalado",
                    "ticket_id": "SEC-001",
                },
            )
            assert audit_ok.status_code == 200
            body = audit_ok.json()
            assert body.get("status") == "ok"
            assert body.get("messages"), "El flujo de auditoría debe devolver mensajes"

    def test_04_admin_creation_restricted_to_privileged_flow(self) -> None:
        """Test 4: mass assignment de role=admin bloqueado; flujo privilegiado exige re-auth."""
        db = server.rag_engine.db_messages
        _, _, admin = _ensure_users(db, prefix="adminflow")

        with TestClient(server.app, base_url="http://localhost") as client:
            mass_assignment = client.post(
                "/api/users",
                headers=_authorization(admin),
                json={
                    "username": f"evil_admin_{uuid.uuid4().hex[:6]}",
                    "password": "Strong!Pass99",
                    "role": "admin",
                },
            )
            assert mass_assignment.status_code in {400, 422}
            if mass_assignment.status_code == 200:
                created = db.get_user(mass_assignment.json().get("username", ""))
                assert created is None or created.get("role") == "user"

            privileged_no_password = client.post(
                "/api/admin/system/users",
                headers=_authorization(admin),
                json={
                    "username": f"new_admin_{uuid.uuid4().hex[:6]}",
                    "password": "Strong!Admin9",
                },
            )
            assert privileged_no_password.status_code in {401, 403, 422}

            privileged_wrong_password = client.post(
                "/api/admin/system/users",
                headers=_authorization(admin),
                json={
                    "username": f"new_admin_{uuid.uuid4().hex[:6]}",
                    "password": "Strong!Admin9",
                    "current_admin_password": "WrongPassword!",
                },
            )
            assert privileged_wrong_password.status_code in {401, 403}


# ---------------------------------------------------------------------------
# Test Suite 3 — Protección Perimetral, Rate Limiting y Registro Público
# ---------------------------------------------------------------------------


class TestSuite3PerimeterRateLimitingAndRegistration:
    """Rate limiting de login/chat y manejo seguro del registro público."""

    def test_05_login_and_chat_stream_rate_limiting(self, monkeypatch) -> None:
        """Test 5: 6º login fallido → 429 + Retry-After; chat/stream bloqueado al exceder umbral."""
        db = server.rag_engine.db_messages
        victim = f"brute_{uuid.uuid4().hex[:8]}"
        chat_user, _, _ = _ensure_users(db, prefix="rate")
        monkeypatch.setattr(
            server.rag_engine,
            "query_stream",
            lambda *a, **k: iter([{"type": "final", "content": "ok"}]),
        )

        login_payload = {
            "username": victim,
            "password": "WrongPassword!",
            "altcha": "valid-altcha-payload",
        }

        with TestClient(server.app, base_url="http://localhost") as client:
            statuses: list[int] = []
            for _ in range(6):
                resp = client.post("/api/auth/login", json=login_payload)
                statuses.append(resp.status_code)

            assert statuses[-1] == 429, f"La 6.ª solicitud debe ser 429; secuencia={statuses}"
            sixth = client.post("/api/auth/login", json=login_payload)
            assert sixth.status_code == 429
            assert sixth.headers.get("Retry-After"), "Falta encabezado Retry-After en login 429"
            payload = sixth.json()
            assert payload.get("error") == "too_many_requests" or "retry" in str(payload).lower()

            stream_statuses: list[int] = []
            for _ in range(16):
                stream_resp = client.post(
                    "/api/chat/stream",
                    headers=_authorization(chat_user),
                    json={"question": "hola"},
                )
                stream_statuses.append(stream_resp.status_code)

            assert 429 in stream_statuses, (
                "Se esperaba HTTP 429 al superar el umbral de /api/chat/stream; "
                f"secuencia={stream_statuses}"
            )
            idx = stream_statuses.index(429)
            limited = client.post(
                "/api/chat/stream",
                headers=_authorization(chat_user),
                json={"question": "hola"},
            )
            assert limited.status_code == 429
            assert limited.headers.get("Retry-After") or limited.json().get("retry_after_seconds")

    def test_06_public_registration_never_returns_503(self, monkeypatch) -> None:
        """Test 6: registro deshabilitado → 403/404 estructurado; habilitado → flujo correcto."""
        disabled_body = {
            "error": "registration_disabled",
            "message": "El registro público de cuentas está deshabilitado.",
        }
        monkeypatch.setattr(server, "ALLOW_PUBLIC_REGISTRATION", False)

        with TestClient(server.app, base_url="http://localhost") as client:
            for path in ("/api/auth/register", "/api/register"):
                response = client.post(
                    path,
                    json={
                        "username": f"blocked_{uuid.uuid4().hex[:6]}",
                        "password": "Strong!Pass1234",
                        "email": "blocked@example.test",
                        "website": "",
                        "altcha": "valid-altcha-payload",
                    },
                )
                assert response.status_code != 503
                assert response.status_code in {403, 404}
                assert response.status_code == 403
                assert response.json() == disabled_body

        sent_codes: list[tuple[str, str]] = []

        async def valid_altcha(token: str | None, client_ip: str) -> tuple[bool, str]:
            if token == "valid-altcha-payload" and client_ip:
                return True, ""
            return False, "Verificación anti-bot requerida."

        monkeypatch.setattr(server, "ALLOW_PUBLIC_REGISTRATION", True)
        monkeypatch.setattr(server, "verify_altcha", valid_altcha)
        monkeypatch.setattr(server, "_smtp_configured", lambda: True)
        monkeypatch.setattr(
            server,
            "_send_verification_email_background",
            lambda username, recipient, code: sent_codes.append((recipient, code)),
        )
        monkeypatch.setattr(server.secrets, "randbelow", lambda maximum: 654321)

        with TestClient(server.app, base_url="http://localhost") as client:
            unique_email = f"pending_{uuid.uuid4().hex[:8]}@example.test"
            enabled = client.post(
                "/api/auth/register",
                json={
                    "username": f"pending_{uuid.uuid4().hex[:6]}",
                    "password": "Strong!Pass1234",
                    "email": unique_email,
                    "website": "",
                    "altcha": "valid-altcha-payload",
                },
            )
            assert enabled.status_code == 200
            assert enabled.json().get("status") == "pending_verification"
            assert sent_codes == [(unique_email, "654321")]
