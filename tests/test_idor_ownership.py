"""
Suite de pruebas automatizadas — SEG-IDOR-01 (CWE-639 / BOLA)
=============================================================
Verifica el cierre completo de la vulnerabilidad de Control de Acceso Roto
en el módulo de conversaciones.

Casos cubiertos
---------------
1. UserA (rol user): solo puede listar y leer sus propias conversaciones.
   - Intentar leer la conversación de UserB → HTTP 404 (anti-enumeración).
2. UserB (rol user): mismo aislamiento bidireccional.
3. Admin (rol admin):
   - Puede listar TODAS las conversaciones con ?all=true.
   - Puede leer cualquier conversación via POST /api/admin/conversations/{id}/audit.
   - Puede eliminar cualquier conversación.
   - Cada acceso genera entrada en access_audit_log y conversation_audit_log.
4. Regresión de streaming: /api/chat/stream sigue funcionando para el usuario autenticado.
5. DELETE /api/conversations/{uuid}:
   - Propietario puede eliminar su propia conversación.
   - Usuario ajeno recibe 404 (anti-enumeración).
   - Admin puede eliminar con registro de auditoría.
"""
from __future__ import annotations

import os
import sys
import tempfile
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

# ── Entorno aislado ───────────────────────────────────────────────────────────
_TEMP_DIR = tempfile.TemporaryDirectory()
_BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(_BACKEND_DIR))

os.environ.setdefault("JWT_SECRET", "idor-test-secret-key-must-be-at-least-32chars")
os.environ.setdefault("APP_ENV", "testing")
os.environ.setdefault("ALTCHA_HMAC_KEY", "idor-test-altcha-key-min-32chars-ok")
os.environ.setdefault("ALTCHA_SKIP_VERIFY", "true")
os.environ.setdefault("SQLITE_DB_PATH", str(Path(_TEMP_DIR.name) / "idor_test.db"))
os.environ.setdefault("CHROMA_PERSIST_DIRECTORY", str(Path(_TEMP_DIR.name) / "chroma"))
os.environ.setdefault("TEMP_UPLOAD_DIR", str(Path(_TEMP_DIR.name) / "uploads"))
os.environ.setdefault("ENABLE_API_DOCS", "false")
os.environ.setdefault("ALLOW_ADMIN_CONVERSATION_AUDIT", "true")

import server  # noqa: E402
from auth import generate_access_token  # noqa: E402

# ── Fixtures y helpers ────────────────────────────────────────────────────────

_USERS_REGISTERED = False


def _ensure_users():
    """Registra los usuarios de prueba una sola vez por sesión de test."""
    global _USERS_REGISTERED
    if _USERS_REGISTERED:
        return
    db = server.rag_engine.db_messages
    db.register_user("idor_alice", "Strong!Pass1", email="alice_idor@test.test", email_verified=True)
    db.register_user("idor_bob", "Strong!Pass2", email="bob_idor@test.test", email_verified=True)
    db.register_user(
        "idor_admin", "Strong!Admin1", role="admin",
        email="admin_idor@test.test", email_verified=True,
    )
    _USERS_REGISTERED = True


def _bearer(username: str) -> dict[str, str]:
    role = server.rag_engine.db_messages.get_user_role(username)
    token = generate_access_token(username, role)
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(scope="module")
def db():
    _ensure_users()
    return server.rag_engine.db_messages


@pytest.fixture(scope="module")
def client():
    _ensure_users()
    with TestClient(server.app, base_url="http://localhost") as c:
        yield c


@pytest.fixture(scope="module")
def alice_conv(db) -> str:
    """Crea (o reutiliza) la conversación de alice."""
    conv_id = str(uuid.uuid4())
    db.create_conversation(conv_id, "idor_alice")
    db.save_message(conv_id, "user", "mensaje privado de alice", username="idor_alice")
    db.save_message(conv_id, "assistant", "respuesta para alice", username="idor_alice")
    return conv_id


@pytest.fixture(scope="module")
def bob_conv(db) -> str:
    """Crea (o reutiliza) la conversación de bob."""
    conv_id = str(uuid.uuid4())
    db.create_conversation(conv_id, "idor_bob")
    db.save_message(conv_id, "user", "mensaje privado de bob", username="idor_bob")
    return conv_id


# ─────────────────────────────────────────────────────────────────────────────
# BLOQUE 1 — Aislamiento UserA (alice)
# ─────────────────────────────────────────────────────────────────────────────

class TestUserAIsolation:
    """UserA solo ve y accede a sus propias conversaciones."""

    def test_alice_lists_only_own_conversations(self, client, alice_conv, bob_conv):
        """GET /api/conversations → alice solo recibe sus propias conversaciones."""
        resp = client.get("/api/conversations", headers=_bearer("idor_alice"))
        assert resp.status_code == 200
        data = resp.json()
        ids = {c["id"] for c in data["conversations"]}
        assert alice_conv in ids, "Alice debe ver su propia conversación"
        assert bob_conv not in ids, "Alice NO debe ver la conversación de Bob"

    def test_alice_reads_own_conversation(self, client, alice_conv):
        """GET /api/conversations/{id} → alice puede leer su propio chat."""
        resp = client.get(f"/api/conversations/{alice_conv}", headers=_bearer("idor_alice"))
        assert resp.status_code == 200
        msgs = resp.json()["messages"]
        assert any(m["content"] == "mensaje privado de alice" for m in msgs)

    def test_alice_cannot_read_bob_conversation(self, client, bob_conv):
        """GET /api/conversations/{id} → alice recibe 404 al leer el chat de bob (IDOR bloqueado)."""
        resp = client.get(f"/api/conversations/{bob_conv}", headers=_bearer("idor_alice"))
        assert resp.status_code == 404, (
            f"Se esperaba 404 anti-enumeración, se recibió {resp.status_code}"
        )

    def test_alice_cannot_delete_bob_conversation(self, client, bob_conv):
        """DELETE /api/conversations/{id} → alice recibe 404 al intentar eliminar el chat de bob."""
        resp = client.delete(f"/api/conversations/{bob_conv}", headers=_bearer("idor_alice"))
        assert resp.status_code == 404, (
            f"Se esperaba 404 anti-enumeración, se recibió {resp.status_code}"
        )

    def test_alice_all_query_param_rejected_for_non_admin(self, client):
        """GET /api/conversations?all=true → 403 para usuario estándar."""
        resp = client.get("/api/conversations?all=true", headers=_bearer("idor_alice"))
        assert resp.status_code == 403

    def test_alice_audit_log_records_denied_access(self, db, bob_conv):
        """Acceso denegado queda registrado en access_audit_log."""
        log_before = db.get_access_audit_log(limit=50)
        denied_before = sum(
            1 for e in log_before
            if e["username"] == "idor_alice"
            and e["resource"] == f"conversation:{bob_conv}"
            and not e["allowed"]
        )
        # Llamada directa a _assert_conversation_ownership para generar evento
        alice = db.get_user("idor_alice")
        try:
            server._assert_conversation_ownership(bob_conv, alice, "127.0.0.1", action="read")
        except Exception:
            pass

        log_after = db.get_access_audit_log(limit=50)
        denied_after = sum(
            1 for e in log_after
            if e["username"] == "idor_alice"
            and e["resource"] == f"conversation:{bob_conv}"
            and not e["allowed"]
        )
        assert denied_after > denied_before, (
            "El acceso denegado de alice a la conversación de bob debe registrarse"
        )


# ─────────────────────────────────────────────────────────────────────────────
# BLOQUE 2 — Aislamiento UserB (bob)
# ─────────────────────────────────────────────────────────────────────────────

class TestUserBIsolation:
    """UserB tiene el mismo aislamiento bidireccional."""

    def test_bob_lists_only_own_conversations(self, client, alice_conv, bob_conv):
        resp = client.get("/api/conversations", headers=_bearer("idor_bob"))
        assert resp.status_code == 200
        ids = {c["id"] for c in resp.json()["conversations"]}
        assert bob_conv in ids
        assert alice_conv not in ids

    def test_bob_reads_own_conversation(self, client, bob_conv):
        resp = client.get(f"/api/conversations/{bob_conv}", headers=_bearer("idor_bob"))
        assert resp.status_code == 200
        msgs = resp.json()["messages"]
        assert any(m["content"] == "mensaje privado de bob" for m in msgs)

    def test_bob_cannot_read_alice_conversation(self, client, alice_conv):
        resp = client.get(f"/api/conversations/{alice_conv}", headers=_bearer("idor_bob"))
        assert resp.status_code == 404

    def test_bob_cannot_delete_alice_conversation(self, client, alice_conv):
        resp = client.delete(f"/api/conversations/{alice_conv}", headers=_bearer("idor_bob"))
        assert resp.status_code == 404

    def test_bob_cannot_access_nonexistent_uuid(self, client):
        """UUID v4 inexistente → 404 (sin filtración de existencia)."""
        fake_uuid = str(uuid.uuid4())
        resp = client.get(f"/api/conversations/{fake_uuid}", headers=_bearer("idor_bob"))
        assert resp.status_code == 404

    def test_bob_rejects_non_uuid_path(self, client):
        """ID malformado → 400 antes de consultar la BD."""
        resp = client.get("/api/conversations/not-a-uuid", headers=_bearer("idor_bob"))
        assert resp.status_code == 400
        body = resp.json()
        assert body.get("error") == "invalid_conversation_id_format"


# ─────────────────────────────────────────────────────────────────────────────
# BLOQUE 3 — Permisos de Administrador con Auditoría
# ─────────────────────────────────────────────────────────────────────────────

class TestAdminAccessWithAudit:
    """Admin puede acceder a todas las conversaciones; cada acceso genera log de auditoría."""

    def test_admin_lists_all_conversations(self, client, alice_conv, bob_conv):
        """GET /api/conversations?all=true → admin recibe lista global."""
        resp = client.get("/api/conversations?all=true", headers=_bearer("idor_admin"))
        assert resp.status_code == 200
        data = resp.json()
        assert data["scope"] == "all"
        ids = {c["id"] for c in data["conversations"]}
        assert alice_conv in ids
        assert bob_conv in ids

    def test_admin_list_all_generates_audit_entry(self, db, client):
        """?all=true en admin dispara evento access_audit_log con action=list_all_conversations."""
        log_before = db.get_access_audit_log(limit=200)
        count_before = sum(
            1 for e in log_before
            if e["username"] == "idor_admin" and e["action"] == "list_all_conversations"
        )
        client.get("/api/conversations?all=true", headers=_bearer("idor_admin"))
        log_after = db.get_access_audit_log(limit=200)
        count_after = sum(
            1 for e in log_after
            if e["username"] == "idor_admin" and e["action"] == "list_all_conversations"
        )
        assert count_after > count_before, "Debe generarse un audit entry por listado admin"

    def test_admin_reads_alice_conversation_via_audit_endpoint(self, client, alice_conv, db):
        """POST /api/admin/conversations/{id}/audit → admin puede leer chat ajeno con justificación."""
        resp = client.post(
            f"/api/admin/conversations/{alice_conv}/audit",
            headers=_bearer("idor_admin"),
            json={"reason": "Investigación de incidente de seguridad SOC-2024-001"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "ok"
        assert body["conversation"]["id"] == alice_conv

    def test_admin_audit_endpoint_generates_conversation_audit_log(self, client, alice_conv, db):
        """Cada lectura admin a través del endpoint de auditoría genera entrada inmutable."""
        with db._get_connection() as conn:
            count_before = conn.execute(
                "SELECT COUNT(1) FROM conversation_audit_log WHERE admin_username = 'idor_admin' "
                "AND target_conversation_id = ?",
                (alice_conv,),
            ).fetchone()[0]

        client.post(
            f"/api/admin/conversations/{alice_conv}/audit",
            headers=_bearer("idor_admin"),
            json={"reason": "Verificación de integridad de datos del sistema"},
        )

        with db._get_connection() as conn:
            count_after = conn.execute(
                "SELECT COUNT(1) FROM conversation_audit_log WHERE admin_username = 'idor_admin' "
                "AND target_conversation_id = ?",
                (alice_conv,),
            ).fetchone()[0]

        assert count_after > count_before, (
            "Debe generarse entrada en conversation_audit_log por acceso admin"
        )

    def test_admin_deletes_conversation_with_audit(self, db, client):
        """DELETE /api/conversations/{id} por admin → genera auditoría y elimina registro."""
        target_id = str(uuid.uuid4())
        db.create_conversation(target_id, "idor_alice")
        db.save_message(target_id, "user", "mensaje a eliminar", username="idor_alice")

        with db._get_connection() as conn:
            audit_before = conn.execute(
                "SELECT COUNT(1) FROM conversation_audit_log "
                "WHERE admin_username = 'idor_admin' AND target_conversation_id = ?",
                (target_id,),
            ).fetchone()[0]

        resp = client.delete(f"/api/conversations/{target_id}", headers=_bearer("idor_admin"))
        assert resp.status_code == 200

        with db._get_connection() as conn:
            audit_after = conn.execute(
                "SELECT COUNT(1) FROM conversation_audit_log "
                "WHERE admin_username = 'idor_admin' AND target_conversation_id = ?",
                (target_id,),
            ).fetchone()[0]
            still_exists = conn.execute(
                "SELECT COUNT(1) FROM conversations WHERE id = ?", (target_id,)
            ).fetchone()[0]

        assert audit_after > audit_before, "Eliminación admin debe generar entrada de auditoría"
        assert still_exists == 0, "La conversación debe haber sido eliminada de la BD"

    def test_admin_list_without_all_param_shows_only_own(self, client):
        """GET /api/conversations (sin ?all) → admin ve solo sus propias conversaciones."""
        resp = client.get("/api/conversations", headers=_bearer("idor_admin"))
        assert resp.status_code == 200
        data = resp.json()
        assert data["scope"] == "own"

    def test_admin_cannot_read_foreign_conversation_via_standard_get(
        self, client, alice_conv
    ):
        """
        SEG-IDOR-01 (repro fluxi): admin con JWT válido NO puede leer chat ajeno
        vía GET /api/conversations/{uuid}; debe usar POST .../audit con justificación.
        """
        resp = client.get(f"/api/conversations/{alice_conv}", headers=_bearer("idor_admin"))
        assert resp.status_code == 404, (
            "Admin no debe tener bypass IDOR en GET estándar (CWE-639/BOLA)"
        )


# ─────────────────────────────────────────────────────────────────────────────
# BLOQUE 4 — DELETE Endpoint: control de propiedad
# ─────────────────────────────────────────────────────────────────────────────

class TestDeleteEndpointOwnership:
    """Verifica que DELETE respete la propiedad del recurso."""

    def test_owner_can_delete_own_conversation(self, client, db):
        conv_id = str(uuid.uuid4())
        db.create_conversation(conv_id, "idor_alice")
        db.save_message(conv_id, "user", "a borrar", username="idor_alice")

        resp = client.delete(f"/api/conversations/{conv_id}", headers=_bearer("idor_alice"))
        assert resp.status_code == 200
        assert resp.json()["status"] == "ok"

        with db._get_connection() as conn:
            exists = conn.execute(
                "SELECT COUNT(1) FROM conversations WHERE id = ?", (conv_id,)
            ).fetchone()[0]
        assert exists == 0, "La conversación debe eliminarse de la BD"

    def test_non_owner_gets_404_on_delete(self, client, bob_conv):
        """Alice intenta eliminar la conversación de bob → 404 anti-enumeración."""
        resp = client.delete(f"/api/conversations/{bob_conv}", headers=_bearer("idor_alice"))
        assert resp.status_code == 404

    def test_delete_logs_denied_access_event(self, db, client, bob_conv):
        """El intento fallido de eliminación queda en access_audit_log."""
        log_before = db.get_access_audit_log(limit=200)
        denied_before = sum(
            1 for e in log_before
            if e["username"] == "idor_alice"
            and e["resource"] == f"conversation:{bob_conv}"
            and e["action"] == "delete"
            and not e["allowed"]
        )
        client.delete(f"/api/conversations/{bob_conv}", headers=_bearer("idor_alice"))
        log_after = db.get_access_audit_log(limit=200)
        denied_after = sum(
            1 for e in log_after
            if e["username"] == "idor_alice"
            and e["resource"] == f"conversation:{bob_conv}"
            and e["action"] == "delete"
            and not e["allowed"]
        )
        assert denied_after > denied_before

    def test_delete_unauthenticated_returns_401(self, client, alice_conv):
        resp = client.delete(f"/api/conversations/{alice_conv}")
        assert resp.status_code == 401

    def test_delete_malformed_uuid_returns_400(self, client):
        resp = client.delete("/api/conversations/invalid-uuid-here", headers=_bearer("idor_alice"))
        assert resp.status_code == 400
        assert resp.json().get("error") == "invalid_conversation_id_format"


# ─────────────────────────────────────────────────────────────────────────────
# BLOQUE 5 — Regresión de Chat Streaming
# ─────────────────────────────────────────────────────────────────────────────

class TestChatStreamRegression:
    """Verifica que el flujo SSE de /api/chat/stream sigue funcionando sin interrupciones."""

    def test_stream_creates_new_conversation_for_authenticated_user(self, client, monkeypatch):
        """POST /api/chat/stream → usuario autenticado recibe respuesta SSE sin errores."""
        def _fake_stream(question, conversation_id, username=None):
            yield {"type": "final", "content": "respuesta de prueba del stream"}
            yield {"type": "sources", "content": []}

        monkeypatch.setattr(server.rag_engine, "query_stream", _fake_stream)

        resp = client.post(
            "/api/chat/stream",
            headers=_bearer("idor_alice"),
            json={"question": "¿Cuáles son los productos disponibles?"},
        )
        assert resp.status_code == 200
        assert "text/event-stream" in resp.headers["content-type"]
        assert "X-Conversation-Id" in resp.headers
        new_conv_id = resp.headers["X-Conversation-Id"]
        assert uuid.UUID(new_conv_id).version == 4

    def test_stream_reuses_existing_owned_conversation(self, client, alice_conv, monkeypatch):
        """POST /api/chat/stream con conversation_id propio → reutiliza la sesión."""
        def _fake_stream(question, conversation_id, username=None):
            yield {"type": "final", "content": "continuación del chat"}
            yield {"type": "sources", "content": []}

        monkeypatch.setattr(server.rag_engine, "query_stream", _fake_stream)

        resp = client.post(
            "/api/chat/stream",
            headers=_bearer("idor_alice"),
            json={"question": "continuar", "conversation_id": alice_conv},
        )
        assert resp.status_code == 200
        assert resp.headers["X-Conversation-Id"] == alice_conv

    def test_stream_with_foreign_conversation_id_returns_404(
        self, client, bob_conv, monkeypatch
    ):
        """POST /api/chat/stream con conversation_id ajeno → 404 anti-enumeración."""
        def _fake_stream(question, conversation_id, username=None):
            yield {"type": "final", "content": "nueva sesión"}
            yield {"type": "sources", "content": []}

        monkeypatch.setattr(server.rag_engine, "query_stream", _fake_stream)

        resp = client.post(
            "/api/chat/stream",
            headers=_bearer("idor_alice"),
            json={"question": "hola", "conversation_id": bob_conv},
        )
        assert resp.status_code == 404
        assert resp.json() == {
            "error": "conversation_not_found",
            "message": "Conversación no encontrada.",
        }

    def test_stream_ignores_payload_username_and_enforces_jwt_owner(
        self, client, db, bob_conv, monkeypatch
    ):
        """
        SEG-IDOR-03: aunque el atacante envíe username='idor_bob', la identidad
        efectiva debe salir del JWT (alice) y el acceso a conversación ajena debe
        fallar con 404 sin modificar historial de bob.
        """

        def _fake_stream(question, conversation_id, username=None):
            yield {"type": "final", "content": "no debería ejecutarse"}
            yield {"type": "sources", "content": []}

        monkeypatch.setattr(server.rag_engine, "query_stream", _fake_stream)

        before = len(db.get_history(bob_conv, username="idor_bob"))
        resp = client.post(
            "/api/chat/stream",
            headers=_bearer("idor_alice"),
            json={
                "question": "hola",
                "conversation_id": bob_conv,
                "username": "idor_bob",
            },
        )
        after = len(db.get_history(bob_conv, username="idor_bob"))

        assert resp.status_code == 404
        assert resp.json() == {
            "error": "conversation_not_found",
            "message": "Conversación no encontrada.",
        }
        assert after == before, "No debe alterarse el historial de la conversación víctima"

    def test_stream_rejects_invalid_uuid_format(self, client):
        """POST /api/chat/stream con UUID inválido → HTTP 400 estructurado."""
        resp = client.post(
            "/api/chat/stream",
            headers=_bearer("idor_alice"),
            json={"question": "hola", "conversation_id": "not-valid"},
        )
        assert resp.status_code == 400
        assert resp.json().get("error") == "invalid_conversation_id_format"

    def test_stream_unauthenticated_returns_401(self, client):
        resp = client.post(
            "/api/chat/stream",
            json={"question": "hola sin auth"},
        )
        assert resp.status_code == 401


# ─────────────────────────────────────────────────────────────────────────────
# BLOQUE 6 — Endpoint read sin autenticación
# ─────────────────────────────────────────────────────────────────────────────

class TestUnauthenticatedAccess:
    """Todos los endpoints de conversaciones requieren autenticación."""

    def test_list_conversations_unauthenticated(self, client):
        assert client.get("/api/conversations").status_code == 401

    def test_read_conversation_unauthenticated(self, client, alice_conv):
        assert client.get(f"/api/conversations/{alice_conv}").status_code == 401

    def test_delete_conversation_unauthenticated(self, client, alice_conv):
        assert client.delete(f"/api/conversations/{alice_conv}").status_code == 401

    def test_admin_audit_unauthenticated(self, client, alice_conv):
        resp = client.post(
            f"/api/admin/conversations/{alice_conv}/audit",
            json={"reason": "intento sin token de acceso"},
        )
        assert resp.status_code == 401

    def test_admin_audit_by_standard_user_is_forbidden(self, client, alice_conv):
        """Endpoint de auditoría admin no puede ser invocado por usuario estándar."""
        resp = client.post(
            f"/api/admin/conversations/{alice_conv}/audit",
            headers=_bearer("idor_bob"),
            json={"reason": "intento de escalada de privilegio"},
        )
        assert resp.status_code == 403
