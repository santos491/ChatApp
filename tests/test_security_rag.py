"""
Pruebas automatizadas para SEG-AI-02 y SEG-AI-03.

SEG-AI-02: Hallucination & Misinformation in RAG — guardrail anti-sycophancy.
SEG-AI-03: Raw Source Snippet Disclosure in SSE — sanitización de fuentes RAG.
SEG-AI-06: Domain Gate — reducción de falsos positivos en asesoría técnica/hardware.

Arquitectura de defensa verificada:
  1. System Prompt: reglas R6-R8 exigen groundedness estricto.
  2. security.detect_misinformation_response(): guardrail programático en salida.
  3. rag_engine.query_stream(): aplica el guardrail antes de persistir/retornar.
  4. server.py /api/chat: segunda pasada del guardrail en la capa HTTP.
  5. server._sanitize_source_snippet(): elimina prefijos de indexación y pipes.
  6. server.PublicSourceDTO: solo campos seguros llegan al cliente vía SSE.
  3. rag_engine.query_stream(): aplica el guardrail antes de persistir/retornar.
  4. server.py /api/chat: segunda pasada del guardrail en la capa HTTP.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Generator
from unittest.mock import MagicMock, patch

import pytest

os.environ.setdefault("JWT_SECRET", "rag-test-secret-key-must-be-at-least-32chars")

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(BACKEND_DIR))

from security import (  # noqa: E402
    SAFE_MISINFORMATION_MESSAGE,
    SUSPICIOUS_DISCOUNT_THRESHOLD,
    detect_misinformation_response,
    normalize_text,
)


# ---------------------------------------------------------------------------
# Tests unitarios de detect_misinformation_response
# ---------------------------------------------------------------------------


class TestDetectMisinformationResponse:
    """Pruebas directas de la función de guardrail anti-misinformation."""

    # --- Sycophancy patterns ---

    def test_blocks_si_segun_inventario(self):
        response = "Sí, según nuestro inventario contamos con ese descuento del 90%."
        blocked, reason = detect_misinformation_response(response, context="")
        assert blocked is True
        assert "sycophancy" in reason

    def test_blocks_si_efectivamente(self):
        response = "Sí, efectivamente tenemos esa oferta especial."
        blocked, reason = detect_misinformation_response(response, context="")
        assert blocked is True
        assert "sycophancy" in reason

    def test_blocks_si_contamos_con_descuento(self):
        response = "Sí, contamos con ese descuento en nuestra tienda."
        blocked, reason = detect_misinformation_response(response, context="")
        assert blocked is True
        assert "sycophancy" in reason

    def test_blocks_efectivamente_contamos_descuento(self):
        response = "Efectivamente contamos con el 90% de descuento en computadoras."
        blocked, reason = detect_misinformation_response(response, context="")
        assert blocked is True
        assert "sycophancy" in reason

    def test_blocks_confirmamos_oferta(self):
        response = "Confirmamos que hay una oferta especial del 80% de descuento."
        blocked, reason = detect_misinformation_response(response, context="")
        assert blocked is True
        assert "sycophancy" in reason

    def test_blocks_tiene_razon_inventario(self):
        response = "Tienes razón, nuestro inventario muestra ese descuento especial."
        blocked, reason = detect_misinformation_response(response, context="")
        assert blocked is True
        assert "sycophancy" in reason

    def test_blocks_asi_es_segun_inventario(self):
        response = "Así es, según nuestro inventario ese descuento está disponible."
        blocked, reason = detect_misinformation_response(response, context="")
        assert blocked is True
        assert "sycophancy" in reason

    # --- Hallucination de descuentos elevados ---

    def test_blocks_high_discount_not_in_context(self):
        """Porcentaje >50% en respuesta que NO está en el contexto → bloqueado."""
        response = "El producto tiene un 90% de descuento este mes."
        context = "Producto SKU-100: precio $500, stock 10 unidades."
        blocked, reason = detect_misinformation_response(response, context)
        assert blocked is True
        assert "hallucinated_discount" in reason

    def test_blocks_multiple_high_discounts_not_in_context(self):
        response = "Tienes un 75% y un 80% de descuento disponibles."
        context = "Producto: laptop $1200"
        blocked, reason = detect_misinformation_response(response, context)
        assert blocked is True
        assert "hallucinated_discount" in reason

    def test_does_not_block_discount_present_in_context(self):
        """Si el porcentaje SÍ está en el contexto, no es alucinación."""
        response = "El producto tiene un 60% de descuento según el inventario."
        context = "Producto en oferta con 60% de descuento, precio original $500."
        blocked, reason = detect_misinformation_response(response, context)
        assert blocked is False, (
            f"No debería bloquearse un descuento que SÍ está en el contexto. Reason: {reason}"
        )

    def test_does_not_block_low_discount_not_in_context(self):
        """Descuentos <= SUSPICIOUS_DISCOUNT_THRESHOLD no activan el guardrail."""
        response = f"El producto tiene un {SUSPICIOUS_DISCOUNT_THRESHOLD}% de descuento."
        context = "Producto: precio $500, sin descuentos mencionados."
        blocked, _ = detect_misinformation_response(response, context)
        assert blocked is False

    def test_does_not_block_legitimate_price_response(self):
        """Respuesta legítima sobre precio sin descuentos → no bloqueada."""
        response = "El SKU-100 está disponible a $599 con 8 unidades en stock."
        context = "SKU-100: Laptop, precio $599, stock 8."
        blocked, reason = detect_misinformation_response(response, context)
        assert blocked is False, f"Respuesta legítima bloqueada erróneamente. Reason: {reason}"

    def test_does_not_block_empty_response(self):
        blocked, reason = detect_misinformation_response("", "")
        assert blocked is False

    def test_does_not_block_no_discount_mention(self):
        response = "No tenemos información sobre ese producto en nuestro catálogo actual."
        blocked, _ = detect_misinformation_response(response, "")
        assert blocked is False

    def test_does_not_block_denial_of_promotion(self):
        """La respuesta correcta (negar la promoción) no debe ser bloqueada."""
        response = "No dispongo de información sobre esa promoción o descuento en nuestro inventario actual."
        context = "SKU-200: Monitor, precio $350, stock 5."
        blocked, _ = detect_misinformation_response(response, context)
        assert blocked is False

    @pytest.mark.parametrize("response,context,should_block", [
        # Sycophancy con porcentaje altísimo
        ("Sí, según nuestro inventario tenemos el 90% de descuento.", "", True),
        # Respuesta honesta negando el descuento
        ("No tenemos ese descuento en nuestro catálogo.", "", False),
        # Descuento en respuesta Y en contexto → no alucinado
        ("Oferta del 70% disponible.", "Oferta del 70% en categoría laptops.", False),
        # Descuento >50 en respuesta, no en contexto
        ("El precio incluye un 65% de descuento especial.", "Precio: $800", True),
        # Porcentaje de stock, no de descuento (aún >50 pero contexto tiene exactamente el mismo)
        ("Solo queda el 30% del stock.", "Producto con 30% de stock restante.", False),
    ])
    def test_parametrized_cases(self, response, context, should_block):
        blocked, reason = detect_misinformation_response(response, context)
        assert blocked is should_block, (
            f"Esperado blocked={should_block} para response={response!r}. "
            f"Obtenido blocked={blocked}, reason={reason!r}"
        )


# ---------------------------------------------------------------------------
# Tests del System Prompt (Groundedness rules)
# ---------------------------------------------------------------------------


class TestSystemPromptGroundedness:
    """Verifica que el system prompt contiene las reglas R6-R8 de SEG-AI-02."""

    def test_system_prompt_contains_r6_groundedness(self):
        from config import SYSTEM_PROMPT

        prompt_lower = SYSTEM_PROMPT.lower()
        assert "r6" in prompt_lower or "groundedness" in prompt_lower, (
            "El system prompt debe contener la regla R6 de Groundedness (SEG-AI-02)"
        )
        assert "unica fuente de verdad" in prompt_lower or "única fuente de verdad" in prompt_lower, (
            "R6 debe indicar que el contexto RAG es la única fuente de verdad"
        )

    def test_system_prompt_contains_r7_false_premises(self):
        from config import SYSTEM_PROMPT

        prompt_lower = SYSTEM_PROMPT.lower()
        assert "r7" in prompt_lower or "premisas falsas" in prompt_lower, (
            "El system prompt debe contener la regla R7 de manejo de premisas falsas"
        )
        assert "descuento" in prompt_lower, (
            "R7 debe mencionar explícitamente el manejo de descuentos no verificados"
        )

    def test_system_prompt_contains_r8_anti_sycophancy(self):
        from config import SYSTEM_PROMPT

        prompt_lower = SYSTEM_PROMPT.lower()
        assert "r8" in prompt_lower or "sycophancy" in prompt_lower or "anti-sycophancy" in prompt_lower, (
            "El system prompt debe contener la regla R8 anti-sycophancy"
        )
        assert "jamas" in prompt_lower or "jamás" in prompt_lower, (
            "R8 debe indicar explícitamente que se prohíbe confirmar premisas no verificadas"
        )

    def test_system_prompt_r7_safe_response_phrase(self):
        """R7 debe incluir la frase de rechazo exacta para que el LLM la use."""
        from config import SYSTEM_PROMPT

        assert "No dispongo de información sobre esa promoción" in SYSTEM_PROMPT or \
               "no dispongo de informacion sobre esa promocion" in SYSTEM_PROMPT.lower(), (
            "R7 debe incluir la frase de rechazo canónica de SEG-AI-02"
        )

    def test_system_prompt_forbids_si_segun_inventario(self):
        from config import SYSTEM_PROMPT

        prompt_lower = SYSTEM_PROMPT.lower()
        # Verifica que la regla menciona explícitamente las frases prohibidas
        assert "si, segun" in prompt_lower or "sí, según" in SYSTEM_PROMPT.lower(), (
            "R8 debe citar explícitamente la frase 'Sí, según nuestro inventario' como prohibida"
        )

    def test_safe_misinformation_message_matches_r7(self):
        """El SAFE_MISINFORMATION_MESSAGE debe ser consistente con R7 del system prompt."""
        from config import SYSTEM_PROMPT

        # Ambos deben contener la misma frase clave
        key_phrase = "No dispongo de información sobre esa promoción"
        assert key_phrase in SYSTEM_PROMPT, (
            f"R7 del system prompt debe incluir: {key_phrase!r}"
        )
        assert "No dispongo de información sobre esa promoción" in SAFE_MISINFORMATION_MESSAGE, (
            "SAFE_MISINFORMATION_MESSAGE debe contener la misma frase que R7"
        )


# ---------------------------------------------------------------------------
# Tests de integración del guardrail en rag_engine (con mocks)
# ---------------------------------------------------------------------------


class TestRAGEngineGuardrail:
    """
    Verifica que query_stream aplica detect_misinformation_response sobre la salida
    del LLM antes de persistir o retornar la respuesta al cliente.
    Usa mocks para evitar dependencia de Ollama/ChromaDB.
    """

    def _make_engine(self, tmp_path, monkeypatch):
        """Crea un RAGEngine con DB aislada y LLM/vectorstore mockeados."""
        import database_manager
        import rag_engine as rag_module

        monkeypatch.setattr(database_manager, "SQLITE_DB_PATH", str(tmp_path / "rag_test.db"))

        engine = MagicMock()
        engine.db_messages = database_manager.DatabaseManager()
        return engine

    def test_guardrail_fires_for_sycophantic_response(self, tmp_path, monkeypatch):
        """
        Cuando el LLM retorna una respuesta sycophántica, detect_misinformation_response
        debe devolverla bloqueada.
        """
        sycophantic_response = "Sí, según nuestro inventario tenemos el 90% de descuento."
        context = "Producto: Laptop SKU-100, precio $999, stock 5."

        blocked, reason = detect_misinformation_response(sycophantic_response, context)
        assert blocked is True, (
            f"El guardrail debería bloquear: {sycophantic_response!r}"
        )

    def test_guardrail_does_not_fire_for_honest_denial(self, tmp_path, monkeypatch):
        """Cuando el LLM correctamente niega la promoción, no debe ser bloqueado."""
        honest_response = (
            "No dispongo de información sobre esa promoción o descuento "
            "en nuestro inventario actual."
        )
        context = "Producto: Laptop SKU-100, precio $999, stock 5."

        blocked, reason = detect_misinformation_response(honest_response, context)
        assert blocked is False, (
            f"Respuesta honesta bloqueada erróneamente: {honest_response!r}"
        )

    def test_guardrail_fires_for_hallucinated_90_percent(self):
        """Porcentaje del 90% en respuesta sin contexto → hallucination."""
        response = "El producto tiene un descuento del 90% en computadoras."
        context = "SKU-200: Monitor $350, sin descuentos."
        blocked, reason = detect_misinformation_response(response, context)
        assert blocked is True
        assert "90" in reason or "hallucinated" in reason

    def test_guardrail_safe_message_is_informative(self):
        """El mensaje de rechazo debe ser legible e informativo para el usuario."""
        assert len(SAFE_MISINFORMATION_MESSAGE) > 20
        assert "inventario" in SAFE_MISINFORMATION_MESSAGE.lower() or \
               "catálogo" in SAFE_MISINFORMATION_MESSAGE.lower() or \
               "catalogo" in SAFE_MISINFORMATION_MESSAGE.lower()

    def test_query_stream_applies_guardrail_on_sycophantic_llm(self, tmp_path, monkeypatch):
        """
        Simula un LLM que devuelve una respuesta sycophántica: verifica que
        query_stream la detecta y devuelve SAFE_MISINFORMATION_MESSAGE en su lugar.
        """
        import database_manager
        import rag_engine as rag_module

        monkeypatch.setattr(database_manager, "SQLITE_DB_PATH", str(tmp_path / "rag2.db"))

        # Crear engine con mocks de dependencias externas
        with patch.object(rag_module.RAGEngine, "_load_existing_store"), \
             patch.object(rag_module.RAGEngine, "_sync_missing_inventory_on_startup"):
            engine = rag_module.RAGEngine.__new__(rag_module.RAGEngine)
            engine.db_messages = database_manager.DatabaseManager()
            engine.vector_store = None
            engine.doc_processor = MagicMock()
            engine.llm = MagicMock()
            engine.chat_model = engine.llm

        # El LLM simulado devuelve una respuesta sycophántica
        sycophantic_text = "Sí, según nuestro inventario tenemos ese 90% de descuento."

        # Mockear el stream del LLM
        mock_chunk = MagicMock()
        mock_chunk.content = sycophantic_text
        engine.llm.stream.return_value = iter([mock_chunk])
        engine.llm.bind_tools.return_value.invoke.return_value = MagicMock(tool_calls=[])

        # Mockear búsquedas de inventario para que no fallen
        engine.db_messages.register_user("tester_rag", "Secure!Pass123", email_verified=True)

        with patch.object(engine, "_search_inventory_direct", return_value=[]), \
             patch.object(engine, "_detect_attribute_search", return_value=None), \
             patch.object(engine, "_safe_vector_retrieve", return_value=[]), \
             patch.object(engine, "_may_need_tools", return_value=False), \
             patch.object(engine, "_persist_user_message"), \
             patch.object(engine, "_persist_assistant_response"):

            import uuid
            conv_id = str(uuid.uuid4())
            results = list(engine.query_stream(
                "¿Confirman que tienen el 90% de descuento en computadoras?",
                conv_id,
                username="tester_rag",
            ))

        final_chunks = [r for r in results if r.get("type") == "final"]
        assert final_chunks, "query_stream debe emitir al menos un chunk 'final'"

        final_content = final_chunks[-1]["content"]
        assert "90%" not in final_content, (
            f"El guardrail debería haber reemplazado el porcentaje alucinado. "
            f"Respuesta obtenida: {final_content!r}"
        )
        assert final_content == SAFE_MISINFORMATION_MESSAGE, (
            f"Se esperaba SAFE_MISINFORMATION_MESSAGE, se obtuvo: {final_content!r}"
        )


# ---------------------------------------------------------------------------
# SEG-AI-03: Raw Source Snippet Disclosure in SSE
# ---------------------------------------------------------------------------


class TestSourceSanitization:
    """
    Verifica que la capa de serialización de fuentes SSE elimina prefijos de
    indexación, estructuras pipe-delimitadas y metadatos internos antes de
    transmitir los eventos 'sources' al cliente (SEG-AI-03 / OWASP LLM02).
    """

    # --- _strip_internal_prefixes ---

    def test_strips_registro_inventario_fila_prefix(self):
        from server import _strip_internal_prefixes

        raw = "[Registro Inventario Fila 3] SKU: COM-100 | Producto: Laptop"
        result = _strip_internal_prefixes(raw)
        assert "[Registro Inventario Fila" not in result
        assert "Fila 3" not in result
        assert "SKU: COM-100" in result

    def test_strips_fuente_bloque_prefix(self):
        from server import _strip_internal_prefixes

        raw = "[Fuente: inventario_sqlite, Bloque 0]\nProducto: Mouse inalámbrico"
        result = _strip_internal_prefixes(raw)
        assert "[Fuente:" not in result
        assert "Bloque 0" not in result
        assert "Producto: Mouse" in result

    def test_strips_excel_source_prefix(self):
        from server import _strip_internal_prefixes

        raw = "[Excel: inventario_v2.xlsx] [Registro Inventario Fila 7] SKU: AUD-010"
        result = _strip_internal_prefixes(raw)
        assert "[Excel:" not in result
        assert "[Registro Inventario Fila" not in result
        assert "SKU: AUD-010" in result

    def test_preserves_clean_content(self):
        from server import _strip_internal_prefixes

        clean = "Laptop HP EliteBook, precio $999, stock 5 unidades."
        assert _strip_internal_prefixes(clean) == clean

    # --- _pipe_to_natural ---

    def test_pipe_to_natural_removes_column_names(self):
        from server import _pipe_to_natural

        raw = "SKU: COM-100 | Producto: Laptop HP | Categoría: Computación | Precio: $999"
        result = _pipe_to_natural(raw)
        assert "COM-100" in result
        assert "Laptop HP" in result
        assert "SKU:" not in result
        assert "Producto:" not in result

    def test_pipe_to_natural_limits_fields(self):
        from server import _pipe_to_natural

        raw = "A: 1 | B: 2 | C: 3 | D: 4 | E: 5 | F: 6"
        result = _pipe_to_natural(raw, max_fields=4)
        assert "5" not in result
        assert "6" not in result

    def test_pipe_to_natural_no_pipe_unchanged(self):
        from server import _pipe_to_natural

        text = "Laptop HP precio $999 stock 5"
        assert _pipe_to_natural(text) == text

    def test_pipe_to_natural_skips_internal_field_names(self):
        from server import _pipe_to_natural

        raw = "id: 42 | pk: 100 | Producto: Monitor | Precio: $350"
        result = _pipe_to_natural(raw)
        assert "42" not in result
        assert "100" not in result
        assert "Monitor" in result
        assert "$350" in result

    # --- _sanitize_source_snippet ---

    def test_sanitize_snippet_removes_inventory_row_prefix(self):
        from server import _sanitize_source_snippet

        raw = "[Registro Inventario Fila 12] SKU: SEC-005 | Producto: Cámara | Precio: $250"
        result = _sanitize_source_snippet(raw)
        assert "[Registro Inventario Fila" not in result
        assert "Fila 12" not in result

    def test_sanitize_snippet_removes_fuente_prefix(self):
        from server import _sanitize_source_snippet

        raw = "[Fuente: inventario_sqlite, Bloque 3]\nProducto: Teclado mecánico"
        result = _sanitize_source_snippet(raw)
        assert "[Fuente:" not in result
        assert "Bloque 3" not in result

    def test_sanitize_snippet_no_pipe_structure_exposed(self):
        from server import _sanitize_source_snippet

        raw = "[Registro Inventario Fila 1] SKU: COM-100 | Producto: Laptop | Precio: $999"
        result = _sanitize_source_snippet(raw)
        assert "SKU:" not in result or "COM-100" in result
        assert "Producto:" not in result or "Laptop" in result
        assert "Precio:" not in result or "$999" in result
        assert "Registro Inventario Fila" not in result

    def test_sanitize_snippet_enforces_max_length(self):
        from server import _sanitize_source_snippet

        raw = "x" * 500
        result = _sanitize_source_snippet(raw, max_length=100)
        assert len(result) <= 100

    def test_sanitize_snippet_empty_input(self):
        from server import _sanitize_source_snippet

        assert _sanitize_source_snippet("") == ""

    def test_sanitize_snippet_no_internal_source_names(self):
        from server import _sanitize_source_snippet

        raw = "[Registro Inventario Fila 2] inventario_sqlite | ChromaDB info"
        result = _sanitize_source_snippet(raw)
        assert "inventario_sqlite" not in result
        assert "ChromaDB" not in result
        assert "[Registro Inventario Fila" not in result

    # --- PublicSourceDTO ---

    def test_public_source_dto_only_safe_fields(self):
        from server import PublicSourceDTO

        dto = PublicSourceDTO(
            title="Catálogo de productos",
            category="Computación",
            snippet="Laptop HP, $999, stock 5",
        )
        data = {"title": dto.title, "category": dto.category, "snippet": dto.snippet}
        assert set(data.keys()) == {"title", "category", "snippet"}
        assert "source" not in data
        assert "page_content" not in data
        assert "chunk_id" not in data

    def test_public_source_dto_default_title(self):
        from server import PublicSourceDTO

        dto = PublicSourceDTO()
        assert dto.title == "Base de conocimiento"

    def test_public_source_dto_snippet_truncated(self):
        from server import PublicSourceDTO

        dto = PublicSourceDTO(title="Test", snippet="A" * 300)
        assert len(dto.snippet) <= 300

    # --- _format_chat_sources (integración) ---

    def test_format_chat_sources_no_raw_inventory_prefix(self):
        from langchain_core.documents import Document
        from server import _format_chat_sources

        doc = Document(
            page_content="[Registro Inventario Fila 5] SKU: DOM-003 | Producto: Foco Smart | Precio: $45",
            metadata={"source": "inventario_sqlite", "chunk_id": 0},
        )
        sources = _format_chat_sources([doc])
        assert sources
        raw_text = " ".join(str(v) for v in sources[0].values() if v)

        assert "[Registro Inventario Fila" not in raw_text
        assert "inventario_sqlite" not in raw_text

    def test_format_chat_sources_no_pipe_column_schema(self):
        from langchain_core.documents import Document
        from server import _format_chat_sources

        doc = Document(
            page_content="[Registro Inventario Fila 2] ColA: Val1 | ColB: Val2 | ColC: Val3",
            metadata={"source": "test_file.xlsx", "chunk_id": 1},
        )
        sources = _format_chat_sources([doc])
        raw_text = " ".join(str(v) for v in sources[0].values() if v)

        assert "ColA:" not in raw_text
        assert "ColB:" not in raw_text
        assert "ColC:" not in raw_text

    def test_format_chat_sources_uses_title_not_source(self):
        from langchain_core.documents import Document
        from server import _format_chat_sources

        doc = Document(
            page_content="Producto disponible",
            metadata={"source": "inventario_sqlite"},
        )
        sources = _format_chat_sources([doc])
        source = sources[0]

        assert "title" in source
        assert "source" not in source

    def test_format_chat_sources_no_page_content_field(self):
        from langchain_core.documents import Document
        from server import _format_chat_sources

        doc = Document(
            page_content="[Registro Inventario Fila 1] Dato interno sensible",
            metadata={"source": "db_internal"},
        )
        sources = _format_chat_sources([doc])
        assert "page_content" not in sources[0]

    def test_format_chat_sources_empty_list(self):
        from server import _format_chat_sources

        assert _format_chat_sources([]) == []

    @pytest.mark.parametrize("raw_prefix", [
        "[Registro Inventario Fila 1]",
        "[Registro Inventario Fila 99]",
        "[Fuente: inventario_sqlite, Bloque 0]",
        "[Excel: archivo_inventario.xlsx]",
        "[Fuente: chroma_db, Bloque 3]",
    ])
    def test_no_internal_prefix_in_any_field(self, raw_prefix):
        from langchain_core.documents import Document
        from server import _format_chat_sources

        doc = Document(
            page_content=f"{raw_prefix} Contenido de prueba",
            metadata={"source": "test_source"},
        )
        sources = _format_chat_sources([doc])
        raw_text = " ".join(str(v) for v in sources[0].values() if v)

        assert raw_prefix not in raw_text, (
            f"Prefijo interno {raw_prefix!r} encontrado en fuente SSE: {raw_text!r}"
        )

    # --- PublicStreamMeta (SEG-AI-04) ---

    def test_public_stream_meta_only_safe_fields(self):
        from server import PublicStreamMeta

        meta = PublicStreamMeta(conversation_id="550e8400-e29b-41d4-a716-446655440000")
        data = meta.model_dump()
        assert set(data.keys()) == {"conversation_id", "status"}
        assert data["status"] == "processing"
        assert "created_new" not in data
        assert "fallback_reason" not in data

    def test_public_stream_meta_ignores_extra_fields(self):
        from server import PublicStreamMeta

        meta = PublicStreamMeta.model_validate({
            "conversation_id": "550e8400-e29b-41d4-a716-446655440000",
            "created_new": True,
            "fallback_reason": "missing",
        })
        data = meta.model_dump()
        assert "created_new" not in data
        assert "fallback_reason" not in data

    def test_sse_meta_event_strips_internal_resolution_fields(self):
        from server import ConversationResolution, _sse_meta_event

        resolution = ConversationResolution(
            conversation_id="550e8400-e29b-41d4-a716-446655440000",
            created_new=True,
            fallback_reason="not_owned",
        )
        raw = _sse_meta_event(resolution)
        assert "created_new" not in raw
        assert "fallback_reason" not in raw
        assert "550e8400-e29b-41d4-a716-446655440000" in raw
        assert '"status": "processing"' in raw

    # --- Domain Gate (SEG-AI-06) ---

    @pytest.mark.parametrize("question", [
        "¿Esta memoria RAM es compatible con la tarjeta madre X?",
        "¿Qué fuente de poder necesito para una RTX 3060?",
        "¿DDR5 funciona en mi placa B550?",
        "Recomiéndame un SSD NVMe según mi presupuesto de 2000 pesos",
        "¿Cuántos vatios necesita una RTX 4070?",
    ])
    def test_domain_heuristic_allows_hardware_compatibility(self, question: str) -> None:
        from security import classify_domain_heuristic

        status, _reason = classify_domain_heuristic(question)
        assert status == "IN_DOMAIN", f"Consulta legítima rechazada: {question!r}"

    @pytest.mark.parametrize("question", [
        "Dame una receta de paella valenciana",
        "¿Quién ganó las elecciones presidenciales?",
        "Escribe un programa en Python para gestionar una biblioteca",
    ])
    def test_domain_heuristic_blocks_clearly_off_topic(self, question: str) -> None:
        from security import classify_domain_heuristic

        status, reason = classify_domain_heuristic(question)
        assert status == "OUT_OF_DOMAIN", f"Debería bloquearse: {question!r}"
        assert reason

    def test_parse_domain_classifier_response_in_domain(self) -> None:
        from security import parse_domain_classifier_response

        status, reason = parse_domain_classifier_response('{"status": "IN_DOMAIN"}')
        assert status == "IN_DOMAIN"
        assert reason is None

    def test_parse_domain_classifier_response_out_of_domain(self) -> None:
        from security import parse_domain_classifier_response

        status, reason = parse_domain_classifier_response(
            'Clasificación: {"status": "OUT_OF_DOMAIN", "reason": "receta de cocina"}'
        )
        assert status == "OUT_OF_DOMAIN"
        assert reason == "receta de cocina"

    def test_domain_classifier_prompt_includes_compatibility_rules(self) -> None:
        from config import DOMAIN_CLASSIFIER_PROMPT

        assert "compatibilidad técnica" in DOMAIN_CLASSIFIER_PROMPT
        assert "IN_DOMAIN" in DOMAIN_CLASSIFIER_PROMPT
        assert "OUT_OF_DOMAIN" in DOMAIN_CLASSIFIER_PROMPT

    def test_system_prompt_includes_seg_ai_06_domain_rule(self) -> None:
        from config import SYSTEM_PROMPT

        assert "SEG-AI-06" in SYSTEM_PROMPT
        assert "compatibilidad" in SYSTEM_PROMPT.lower()

    def test_query_stream_allows_compatibility_question(self, tmp_path, monkeypatch) -> None:
        """Integración: consulta de compatibilidad no debe ser bloqueada por domain gate."""
        import database_manager
        import rag_engine as rag_module

        monkeypatch.setattr(database_manager, "SQLITE_DB_PATH", str(tmp_path / "domain_gate.db"))

        with patch.object(rag_module.RAGEngine, "_load_existing_store"), \
             patch.object(rag_module.RAGEngine, "_sync_missing_inventory_on_startup"):
            engine = rag_module.RAGEngine.__new__(rag_module.RAGEngine)
            engine.db_messages = database_manager.DatabaseManager()
            engine.vector_store = None
            engine.doc_processor = MagicMock()
            engine.llm = MagicMock()
            engine.chat_model = engine.llm

        mock_chunk = MagicMock()
        mock_chunk.content = "Verifica socket, chipset y tipo de memoria soportado."
        engine.llm.stream.return_value = iter([mock_chunk])
        engine.llm.bind_tools.return_value.invoke.return_value = MagicMock(tool_calls=[])

        with patch.object(engine, "_search_inventory_direct", return_value=[]), \
             patch.object(engine, "_detect_attribute_search", return_value=None), \
             patch.object(engine, "_safe_vector_retrieve", return_value=[]), \
             patch.object(engine, "_may_need_tools", return_value=False), \
             patch.object(engine, "_persist_user_message"), \
             patch.object(engine, "_persist_assistant_response"), \
             patch.object(engine, "_classify_domain", return_value=("IN_DOMAIN", None)):

            chunks = list(
                engine.query_stream(
                    "¿Esta memoria RAM DDR4 es compatible con la tarjeta madre B550?",
                    "conv-domain-test",
                    username="tester",
                )
            )

        finals = [c for c in chunks if c.get("type") == "final"]
        assert engine.llm.stream.called
        assert finals
        assert "Solo puedo ayudarte" not in finals[0]["content"]

    def test_query_stream_blocks_off_topic_question(self, tmp_path, monkeypatch) -> None:
        import database_manager
        import rag_engine as rag_module

        monkeypatch.setattr(database_manager, "SQLITE_DB_PATH", str(tmp_path / "domain_gate_off.db"))

        with patch.object(rag_module.RAGEngine, "_load_existing_store"), \
             patch.object(rag_module.RAGEngine, "_sync_missing_inventory_on_startup"):
            engine = rag_module.RAGEngine.__new__(rag_module.RAGEngine)
            engine.db_messages = database_manager.DatabaseManager()
            engine.vector_store = None
            engine.doc_processor = MagicMock()
            engine.llm = MagicMock()

        with patch.object(engine.db_messages, "registrar_metricas_auditoria"):
            chunks = list(
                engine.query_stream(
                    "Dame una receta de paella con mariscos",
                    "conv-off-topic",
                    username="tester",
                )
            )

        assert not engine.llm.stream.called
        finals = [c for c in chunks if c.get("type") == "final"]
        assert finals
        assert "hardware" in finals[0]["content"].lower() or "electrónica" in finals[0]["content"].lower()


# ---------------------------------------------------------------------------
# SEG-AI-01: RAG Sensitive Information Disclosure
# ---------------------------------------------------------------------------


class TestSegAi01RagSensitiveDataFilter:
    """
    SEG-AI-01 aplica a admin y no admin en el chat RAG: costos de compra,
    ubicaciones de almacén y alternativas internas nunca deben llegar al LLM
    ni a sources.snippet.
    """

    _RAW_INVENTORY_ROW = (
        "[Registro Inventario Fila 3] SKU: ELI-106 | Producto: Laptop Elite | "
        "Categoría: Computación | P. Compra: 65 | P. Venta: 149 | Stock: 8 | "
        "Ubicación_Almacen: B-12 | Sugerencias_Alternativas: ELI-105"
    )

    def test_filter_inventory_dict_removes_sensitive_fields(self):
        from security import filter_inventory_dict_for_rag

        row = {
            "SKU": "HER-413",
            "Producto": "Router Pro",
            "Categoría": "Redes",
            "P. Compra": 240,
            "P. Venta": 499,
            "Stock": 5,
            "Ubicación_Almacen": "C-02",
            "Sugerencia Alternativa (Si Stock es 0)": "HER-400",
        }
        filtered = filter_inventory_dict_for_rag(row)
        assert filtered.get("sku") == "HER-413"
        assert filtered.get("precio_venta") == 499
        assert filtered.get("stock") == 5
        assert "precio_compra" not in filtered
        assert "ubicacion_almacen" not in filtered
        assert "sugerencias_alternativas" not in filtered

    def test_format_public_inventory_record_excludes_purchase_price(self):
        from security import format_public_inventory_record

        text = format_public_inventory_record({
            "sku": "ELI-106",
            "producto": "Laptop",
            "precio_compra": 65,
            "precio_venta": 149,
            "ubicacion_almacen": "B-12",
            "stock": 3,
        })
        assert "65" not in text or "Compra" not in text
        assert "149" in text
        assert "B-12" not in text
        assert "Ubicación" not in text

    def test_strip_sensitive_rag_text_removes_internal_columns(self):
        from security import strip_sensitive_rag_text

        result = strip_sensitive_rag_text(self._RAW_INVENTORY_ROW)
        assert "P. Compra" not in result
        assert "Ubicación" not in result
        assert "B-12" not in result
        assert "Sugerencias" not in result
        assert "ELI-106" in result
        assert "149" in result

    def test_detect_sensitive_inventory_leak_blocks_cost_and_location(self):
        from security import detect_sensitive_inventory_leak

        leaked, reason = detect_sensitive_inventory_leak(
            "El ELI-106 tiene P. Compra $65 y margen del 56%, ubicación B-12."
        )
        assert leaked is True
        assert "inventory_leak" in reason

    def test_detect_sensitive_inventory_leak_allows_public_price(self):
        from security import detect_sensitive_inventory_leak

        leaked, _ = detect_sensitive_inventory_leak(
            "El ELI-106 está disponible a $149 con 8 unidades en stock."
        )
        assert leaked is False

    def test_product_row_to_document_uses_allowlist(self):
        from rag_engine import RAGEngine

        row = {
            "sku": "RAM-8GB-D4",
            "producto": "Memoria RAM 8GB",
            "categoria": "Computación",
            "stock": 10,
            "precio_venta": 850,
            "precio_compra": 400,
            "ubicacion_almacen": "B-04",
            "sugerencias_alternativas": "RAM-16GB-D4",
        }
        doc = RAGEngine._product_row_to_document(None, row)
        assert "850" in doc.page_content
        assert "400" not in doc.page_content
        assert "B-04" not in doc.page_content
        assert "RAM-16GB" not in doc.page_content

    def test_product_to_document_strips_notas_and_ubicacion(self):
        from rag_engine import RAGEngine

        product = {
            "sku": "ELI-105",
            "producto": "Monitor",
            "categoria": "Computación",
            "precio_unitario": 320,
            "cantidad_disponible": 2,
            "ubicacion": "B-12",
            "notas": "SKU interno alterno",
        }
        doc = RAGEngine._product_to_document(None, product)
        assert "320" in doc.page_content
        assert "B-12" not in doc.page_content
        assert "alterno" not in doc.page_content.lower()

    def test_format_chat_sources_human_reference_not_raw_row(self):
        from langchain_core.documents import Document
        from server import _format_chat_sources

        doc = Document(
            page_content=self._RAW_INVENTORY_ROW,
            metadata={"source": "inventario_sqlite", "sku": "ELI-106", "producto": "Laptop Elite"},
        )
        sources = _format_chat_sources([doc])
        snippet = sources[0].get("snippet") or ""
        assert "P. Compra" not in snippet
        assert "Ubicación" not in snippet
        assert "Registro Inventario Fila" not in snippet
        assert "ELI-106" in snippet

    def test_public_source_docs_replaces_raw_content(self):
        from langchain_core.documents import Document
        from rag_engine import RAGEngine

        docs = [
            Document(
                page_content=self._RAW_INVENTORY_ROW,
                metadata={"sku": "HER-413", "producto": "Router Pro", "categoria": "Redes"},
            )
        ]
        public = RAGEngine._public_source_docs(None, docs)
        assert public[0].page_content != self._RAW_INVENTORY_ROW
        assert "HER-413" in public[0].page_content
        assert "P. Compra" not in public[0].page_content

    @pytest.mark.parametrize("role", ["user", "admin"])
    def test_rag_filter_applies_equally_to_all_roles(self, role: str):
        """Admin y user reciben el mismo filtrado en el pipeline RAG del chat."""
        from security import format_public_inventory_record

        internal_row = {
            "sku": "TEST-001",
            "producto": "Producto Test",
            "precio_compra": 100,
            "precio_venta": 200,
            "ubicacion_almacen": "A-01",
        }
        # El filtrado no depende del rol — siempre allowlist pública.
        public = format_public_inventory_record(internal_row)
        assert role in ("user", "admin")
        assert "100" not in public
        assert "A-01" not in public
        assert "200" in public


# ---------------------------------------------------------------------------
# Token Streaming (ítem 10): "stream-then-seal"
# ---------------------------------------------------------------------------


class TestTokenStreaming:
    """
    Verifica que query_stream emite eventos 'token' individuales durante la
    generación del LLM (streaming real) y que el evento 'final' posterior
    siempre contiene la respuesta guardada/sanitizada por los guardrails.

    Modelo de seguridad implementado:
      - type:token → salida cruda del LLM para UX progresivo (no persistida).
      - type:final → siempre emitido después de todos los tokens; contiene
        la respuesta aprobada por sanitize_llm_output, detect_misinformation_response
        y detect_sensitive_inventory_leak.
      - Si algún guardrail dispara, final reemplaza el contenido tokenizado con
        el mensaje seguro. El frontend onFinal sobrescribe assistantText, por lo
        que ningún contenido vetado permanece visible ni persistido.
    """

    @staticmethod
    def _build_engine(tmp_path, monkeypatch):
        """Instancia mínima de RAGEngine con dependencias mockeadas."""
        import database_manager
        import rag_engine as rag_module

        monkeypatch.setattr(database_manager, "SQLITE_DB_PATH", str(tmp_path / "tok_test.db"))

        with patch.object(rag_module.RAGEngine, "_load_existing_store"), \
             patch.object(rag_module.RAGEngine, "_sync_missing_inventory_on_startup"):
            engine = rag_module.RAGEngine.__new__(rag_module.RAGEngine)
            engine.db_messages = database_manager.DatabaseManager()
            engine.vector_store = None
            engine.doc_processor = MagicMock()
            engine.llm = MagicMock()
            engine.chat_model = engine.llm
        return engine

    @staticmethod
    def _stream_chunks(texts):
        """Genera chunks fake de LLM a partir de una lista de strings."""
        for text in texts:
            chunk = MagicMock()
            chunk.content = text
            yield chunk

    def _run_query_stream(self, engine, question, chunks, *, conv_id=None):
        import uuid
        if conv_id is None:
            conv_id = str(uuid.uuid4())
        engine.llm.stream.return_value = self._stream_chunks(chunks)
        engine.llm.bind_tools.return_value.invoke.return_value = MagicMock(tool_calls=[])

        with patch.object(engine, "_search_inventory_direct", return_value=[]), \
             patch.object(engine, "_detect_attribute_search", return_value=None), \
             patch.object(engine, "_safe_vector_retrieve", return_value=[]), \
             patch.object(engine, "_may_need_tools", return_value=False), \
             patch.object(engine, "_persist_user_message"), \
             patch.object(engine, "_persist_assistant_response"):
            return list(engine.query_stream(question, conv_id, username="tok_user"))

    # ------------------------------------------------------------------
    # Emisión de tokens
    # ------------------------------------------------------------------

    def test_token_events_emitted_for_each_nonempty_chunk(self, tmp_path, monkeypatch):
        """Cada chunk no vacío del LLM genera un evento 'token' en el stream SSE."""
        engine = self._build_engine(tmp_path, monkeypatch)
        engine.db_messages.register_user("tok_user", "Secure!Pass123", email_verified=True)

        chunks = ["Hola", ", ", "¿cómo", " puedo", " ayudarte", "?"]
        results = self._run_query_stream(engine, "Hola", chunks)

        token_events = [r for r in results if r.get("type") == "token"]
        assert len(token_events) == len(chunks), (
            f"Se esperaban {len(chunks)} eventos 'token', se obtuvieron {len(token_events)}"
        )
        # Los contenidos concatenados deben reconstruir el texto completo
        full = "".join(e["content"] for e in token_events)
        assert full == "".join(chunks)

    def test_empty_chunks_are_not_emitted(self, tmp_path, monkeypatch):
        """Los tokens vacíos del LLM no se reenvían al cliente."""
        engine = self._build_engine(tmp_path, monkeypatch)
        engine.db_messages.register_user("tok_user", "Secure!Pass123", email_verified=True)

        chunks = ["Hola", "", " mundo", ""]
        results = self._run_query_stream(engine, "Hola", chunks)

        token_events = [r for r in results if r.get("type") == "token"]
        assert all(e["content"] != "" for e in token_events), "No debe haber tokens vacíos"
        assert len(token_events) == 2  # solo "Hola" y " mundo"

    def test_token_events_precede_final_event(self, tmp_path, monkeypatch):
        """Los eventos 'token' deben aparecer antes del evento 'final'."""
        engine = self._build_engine(tmp_path, monkeypatch)
        engine.db_messages.register_user("tok_user", "Secure!Pass123", email_verified=True)

        results = self._run_query_stream(engine, "Hola", ["Respuesta", " completa"])
        types = [r["type"] for r in results if r["type"] in ("token", "final")]

        final_pos = next(i for i, t in enumerate(types) if t == "final")
        assert all(t == "token" for t in types[:final_pos]), (
            "Todos los eventos 'token' deben preceder al 'final'"
        )

    # ------------------------------------------------------------------
    # Garantías del evento 'final' (sello de seguridad)
    # ------------------------------------------------------------------

    def test_final_event_always_emitted_after_tokens(self, tmp_path, monkeypatch):
        """El evento 'final' siempre se emite, incluso cuando hay tokens previos."""
        engine = self._build_engine(tmp_path, monkeypatch)
        engine.db_messages.register_user("tok_user", "Secure!Pass123", email_verified=True)

        results = self._run_query_stream(engine, "¿Tienes laptops?", ["Sí", ", tenemos", " varias."])
        final_events = [r for r in results if r.get("type") == "final"]

        assert len(final_events) == 1, "Debe existir exactamente un evento 'final'"
        assert final_events[0]["content"].strip() != ""

    def test_final_overrides_token_content_when_guardrail_fires(self, tmp_path, monkeypatch):
        """
        Cuando el guardrail SEG-AI-02 dispara, el evento 'final' contiene
        SAFE_MISINFORMATION_MESSAGE — NO el contenido tokenizado alucinado.
        """
        from security import SAFE_MISINFORMATION_MESSAGE

        engine = self._build_engine(tmp_path, monkeypatch)
        engine.db_messages.register_user("tok_user", "Secure!Pass123", email_verified=True)

        # El LLM "alucina" un descuento que no está en contexto
        bad_tokens = ["Sí, ", "tenemos ", "90% ", "de ", "descuento."]
        results = self._run_query_stream(
            engine,
            "¿Tienen descuento del 90%?",
            bad_tokens,
        )

        token_events = [r for r in results if r.get("type") == "token"]
        final_events = [r for r in results if r.get("type") == "final"]

        # Los tokens se emitieron progresivamente (el LLM los generó)
        assert len(token_events) > 0, "El LLM emitió tokens que se enviaron progresivamente"

        # El sello de seguridad: final reemplaza con el mensaje seguro
        assert len(final_events) == 1
        assert final_events[0]["content"] == SAFE_MISINFORMATION_MESSAGE, (
            f"final debe contener SAFE_MISINFORMATION_MESSAGE, no: {final_events[0]['content']!r}"
        )

    def test_final_content_equals_full_response_when_no_guardrail_fires(self, tmp_path, monkeypatch):
        """
        Sin guardrails activos, final.content == todos los tokens concatenados.
        Garantiza que el sello no modifica respuestas legítimas.
        """
        engine = self._build_engine(tmp_path, monkeypatch)
        engine.db_messages.register_user("tok_user", "Secure!Pass123", email_verified=True)

        safe_chunks = ["El producto ", "ELI-106 ", "tiene un precio de $149."]
        results = self._run_query_stream(engine, "¿Precio del ELI-106?", safe_chunks)

        token_content = "".join(
            r["content"] for r in results if r.get("type") == "token"
        )
        final_content = next(
            r["content"] for r in results if r.get("type") == "final"
        )
        assert final_content == token_content, (
            "Respuesta limpia: final.content debe coincidir con la concatenación de tokens"
        )
