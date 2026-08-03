"""
Pruebas automatizadas para SEG-AF-02: XSS Almacenado Latente en Chat.

Verifica que payloads HTML/JS enviados al endpoint de chat sean neutralizados
antes de persistirse y que la respuesta de GET /api/conversations/{id} nunca
devuelva etiquetas crudas ejecutables.

Estrategia de defensa en capas comprobada:
  1. Capa de persistencia: database_manager.save_message() aplica html.escape().
  2. Capa de serialización: ChatMessageOut.escape_html_in_content() (Pydantic validator).
"""
from __future__ import annotations

import sys
import uuid
from pathlib import Path
from typing import Generator

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(BACKEND_DIR))

import database_manager  # noqa: E402
from security import sanitize_html_content  # noqa: E402


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture()
def db(tmp_path, monkeypatch) -> Generator[database_manager.DatabaseManager, None, None]:
    """Base de datos aislada en disco temporal para cada test."""
    monkeypatch.setattr(database_manager, "SQLITE_DB_PATH", str(tmp_path / "xss_test.db"))
    yield database_manager.DatabaseManager()


@pytest.fixture()
def registered_user(db: database_manager.DatabaseManager):
    """Crea un usuario de prueba y devuelve su username."""
    username = "xss_tester"
    db.register_user(username, "Secure!Pass123", email_verified=True)
    return username


# ---------------------------------------------------------------------------
# Tests de la función sanitize_html_content (unidad)
# ---------------------------------------------------------------------------


class TestSanitizeHtmlContent:
    """Valida la función de sanitización de security.py de forma aislada."""

    XSS_PAYLOADS = [
        "<script>alert('XSS')</script>",
        "<img src=x onerror=alert(1)>",
        "<svg onload=alert(1)>",
        "<body onpageshow=alert(1)>",
        "javascript:alert(1)",
        '"><script>alert(document.cookie)</script>',
        "<iframe src=\"javascript:alert('xss')\"></iframe>",
        "<details open ontoggle=alert(1)>",
    ]

    def test_script_tags_are_escaped(self):
        result = sanitize_html_content("<script>alert('XSS')</script>")
        assert "<script>" not in result
        assert "</script>" not in result
        assert "&lt;script&gt;" in result

    def test_img_onerror_is_escaped(self):
        result = sanitize_html_content("<img src=x onerror=alert(1)>")
        assert "<img" not in result
        assert "onerror" not in result or "&" in result
        assert "&lt;img" in result

    @pytest.mark.parametrize("payload", XSS_PAYLOADS)
    def test_no_raw_angle_brackets_in_output(self, payload: str):
        """Ningún payload debe producir < ó > sin escapar en la salida."""
        result = sanitize_html_content(payload)
        assert "<" not in result, f"'<' sin escapar en la salida para payload: {payload!r}"
        assert ">" not in result, f"'>' sin escapar en la salida para payload: {payload!r}"

    def test_plain_text_preserved(self):
        text = "Hola, necesito ayuda con el producto SKU-1234."
        assert sanitize_html_content(text) == text

    def test_ampersand_is_escaped(self):
        result = sanitize_html_content("A&B")
        assert "&amp;" in result

    def test_quotes_are_escaped(self):
        result = sanitize_html_content('"comillas" y \'simples\'')
        assert "&quot;" in result
        assert "&#x27;" in result or "&#39;" in result or "'" not in result


# ---------------------------------------------------------------------------
# Tests de persistencia: save_message aplica html.escape() en DB
# ---------------------------------------------------------------------------


class TestSaveMessageSanitization:
    """Verifica que save_message persiste contenido HTML-escapado."""

    def test_script_payload_stored_escaped(self, db, registered_user):
        conv_id = str(uuid.uuid4())
        payload = "<script>alert('XSS')</script>"
        db.save_message(conv_id, "user", payload, username=registered_user)

        messages = db.get_conversation_messages(conv_id, registered_user)
        assert messages, "No se encontraron mensajes persistidos"
        stored_content = messages[0]["content"]

        assert "<script>" not in stored_content
        assert "</script>" not in stored_content
        assert "&lt;script&gt;" in stored_content

    def test_img_onerror_stored_escaped(self, db, registered_user):
        conv_id = str(uuid.uuid4())
        payload = "<img src=x onerror=alert(1)>"
        db.save_message(conv_id, "user", payload, username=registered_user)

        messages = db.get_conversation_messages(conv_id, registered_user)
        stored_content = messages[0]["content"]

        assert "<img" not in stored_content
        assert "onerror" not in stored_content or "&lt;" in stored_content

    def test_multiple_xss_payloads_all_escaped(self, db, registered_user):
        conv_id = str(uuid.uuid4())
        payloads = [
            ("<script>alert('XSS')</script>", "user"),
            ("<img src=x onerror=alert(1)>", "assistant"),
            ("<svg onload=alert(1)>", "user"),
        ]
        for content, role in payloads:
            db.save_message(conv_id, role, content, username=registered_user)

        messages = db.get_conversation_messages(conv_id, registered_user)
        assert len(messages) == len(payloads)
        for msg in messages:
            assert "<" not in msg["content"], (
                f"'<' sin escapar en mensaje almacenado: {msg['content']!r}"
            )

    def test_legitimate_message_stored_unchanged(self, db, registered_user):
        """Mensajes normales (sin HTML) no deben ser alterados."""
        conv_id = str(uuid.uuid4())
        text = "¿Cuál es el precio del SKU-9000?"
        db.save_message(conv_id, "user", text, username=registered_user)

        messages = db.get_conversation_messages(conv_id, registered_user)
        assert messages[0]["content"] == text

    def test_assistant_response_stored_escaped(self, db, registered_user):
        """Las respuestas del asistente también pasan por save_message y deben escaparse."""
        conv_id = str(uuid.uuid4())
        db.save_message(conv_id, "assistant", "<b>Resultado:</b> 42", username=registered_user)

        messages = db.get_conversation_messages(conv_id, registered_user)
        assert "<b>" not in messages[0]["content"]
        assert "&lt;b&gt;" in messages[0]["content"]


# ---------------------------------------------------------------------------
# Tests del modelo de respuesta Pydantic (defensa en capa de serialización)
# ---------------------------------------------------------------------------


class TestChatMessageOutValidator:
    """Verifica que ChatMessageOut aplica html.escape() en serialización."""

    def test_pydantic_model_escapes_script_tag(self):
        from server import ChatMessageOut

        msg = ChatMessageOut(role="user", content="<script>alert(1)</script>")
        assert "<script>" not in msg.content
        assert "&lt;script&gt;" in msg.content

    def test_pydantic_model_escapes_onerror_attribute(self):
        from server import ChatMessageOut

        msg = ChatMessageOut(role="assistant", content="<img src=x onerror=alert(1)>")
        assert "<img" not in msg.content
        assert "&lt;img" in msg.content

    def test_pydantic_model_preserves_plain_text(self):
        from server import ChatMessageOut

        text = "El stock del SKU-100 es 50 unidades."
        msg = ChatMessageOut(role="assistant", content=text)
        assert msg.content == text

    def test_pydantic_model_rejects_invalid_role(self):
        from server import ChatMessageOut

        with pytest.raises(Exception):
            ChatMessageOut(role="hacker", content="contenido normal")

    def test_conversation_response_model_escapes_all_messages(self):
        from server import ConversationMessagesResponse

        raw = {
            "status": "ok",
            "messages": [
                {"role": "user", "content": "<script>alert(1)</script>"},
                {"role": "assistant", "content": "<img src=x onerror=alert(1)>"},
                {"role": "user", "content": "Pregunta legítima"},
            ],
        }
        response = ConversationMessagesResponse(**raw)
        for msg in response.messages:
            assert "<" not in msg.content, (
                f"'<' sin escapar en ConversationMessagesResponse: {msg.content!r}"
            )


# ---------------------------------------------------------------------------
# Tests de doble capa: persistencia + serialización
# ---------------------------------------------------------------------------


class TestDoubleLayerProtection:
    """
    Simula el flujo completo: almacenamiento → recuperación → serialización.
    Verifica que ambas capas cooperan para neutralizar XSS.
    """

    def test_end_to_end_script_injection_neutralized(self, db, registered_user):
        from server import ConversationMessagesResponse

        conv_id = str(uuid.uuid4())
        xss_payload = "<script>alert('XSS')</script>"

        # Paso 1: almacenar (capa de persistencia)
        db.save_message(conv_id, "user", xss_payload, username=registered_user)

        # Paso 2: recuperar de BD
        raw_messages = db.get_conversation_messages(conv_id, registered_user)

        # Paso 3: serializar con el modelo Pydantic (capa de serialización)
        response = ConversationMessagesResponse(status="ok", messages=raw_messages)

        for msg in response.messages:
            assert "<script>" not in msg.content
            assert "</script>" not in msg.content

    def test_end_to_end_onerror_injection_neutralized(self, db, registered_user):
        from server import ConversationMessagesResponse

        conv_id = str(uuid.uuid4())
        xss_payload = "<img src=x onerror=alert(document.cookie)>"

        db.save_message(conv_id, "user", xss_payload, username=registered_user)
        raw_messages = db.get_conversation_messages(conv_id, registered_user)
        response = ConversationMessagesResponse(status="ok", messages=raw_messages)

        for msg in response.messages:
            # La etiqueta <img ...> con ángulos crudos no debe aparecer; el atributo
            # onerror puede aparecer como texto plano dentro de una entidad escapada
            # (&lt;img src=x onerror=...&gt;) pero no es ejecutable sin < y >.
            assert "<img" not in msg.content, (
                f"Etiqueta <img> cruda encontrada en respuesta: {msg.content!r}"
            )
            assert "<" not in msg.content and ">" not in msg.content, (
                f"Ángulos HTML crudos en respuesta: {msg.content!r}"
            )

    def test_idempotent_double_escaping(self, db, registered_user):
        """
        Verifica que la arquitectura de doble capa no produce doble-escape:
        - save_message escapa al guardar → BD almacena &lt;script&gt;
        - El validator de Pydantic detecta que no hay '<'/'>' crudos y NO re-escapa.
        - El cliente recibe &lt;script&gt; (una sola pasada de escape), no &amp;lt;.
        """
        from server import ChatMessageOut

        # Contenido ya escapado (como lo devuelve la BD tras save_message)
        already_escaped = "&lt;script&gt;alert(1)&lt;/script&gt;"

        # El validator NO debe modificar contenido sin < ni > crudos
        msg = ChatMessageOut(role="user", content=already_escaped)
        assert msg.content == already_escaped, (
            f"Doble escape detectado: se esperaba {already_escaped!r}, "
            f"se obtuvo {msg.content!r}"
        )
        assert "&amp;lt;" not in msg.content, (
            "Doble escape detectado: el validator está escapando contenido ya seguro"
        )
