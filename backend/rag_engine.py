import os
import json
import time
import gc
import logging
import re
from typing import List, Tuple, Optional, Generator
import requests
from langchain_ollama import ChatOllama
from langchain_chroma import Chroma
from langchain_core.documents import Document
from langchain_core.prompts import ChatPromptTemplate

from config import (
    LLM_MODEL, EMBEDDING_MODEL, CHROMA_PERSIST_DIRECTORY,
    COLLECTION_NAME, RETRIEVAL_TOP_K, RETRIEVAL_SIMILARITY_THRESHOLD,
    SYSTEM_PROMPT, UNTRUSTED_DATA_TEMPLATE, MAX_HISTORY_TURNS,
    PALABRAS_BLOQUEADAS, OLLAMA_BASE_URL
)
from document_processor import DocumentProcessor
from database_manager import DatabaseManager
from security import (
    detect_prompt_injection,
    sanitize_llm_output,
    SAFE_REFUSAL_MESSAGE,
    escape_untrusted_prompt_data,
)

logger = logging.getLogger(__name__)

INVENTORY_CHROMA_SOURCE = "inventario_sqlite"

# --- HERRAMIENTAS MÍNIMAS ---
def consultar_stock_repuesto(codigo_modelo: str) -> str:
    """Consulta la disponibilidad de piezas de repuesto y stock en el almacén central."""
    refacciones = {"moto-2018-bujia": 15, "lavadora-wh-bomba": 4, "laptop-ram-ddr4": 0}
    stock = refacciones.get(codigo_modelo.lower(), 2)
    return json.dumps({"producto": codigo_modelo, "unidades_disponibles": stock, "status": "SUCCESS"})

def verificar_garantia(numero_serie: str) -> str:
    """Verifica si un equipo electrónico o electrodoméstico sigue bajo el periodo de garantía legal."""
    if numero_serie.startswith("99"):
        return json.dumps({"serie": numero_serie, "estado": "ACTIVA", "status": "SUCCESS"})
    return json.dumps({"serie": numero_serie, "estado": "EXPIRADA", "status": "SUCCESS"})

def agendar_visita_tecnica(cliente_id: str, fecha: str) -> str:
    """Agenda una cita a domicilio con un técnico especializado para reparación."""
    return json.dumps({"cliente": cliente_id, "fecha_reserva": fecha, "estatus": "CONFIRMADA", "status": "SUCCESS"})

TOOLS_MAPPING = {
    "consultar_stock_repuesto": consultar_stock_repuesto,
    "verificar_garantia": verificar_garantia,
    "agendar_visita_tecnica": agendar_visita_tecnica
}

class OllamaEmbeddingAdapter:
    def __init__(self, model: str, base_url: str):
        self.model = model
        self.base_url = base_url.rstrip("/")

    def embed_query(self, text: str) -> List[float]:
        response = requests.post(
            f"{self.base_url}/api/embeddings",
            json={"model": self.model, "prompt": text},
            timeout=60
        )
        response.raise_for_status()
        payload = response.json()
        return payload.get("embedding", [])

    def embed_documents(self, texts: List[str]) -> List[List[float]]:
        return [self.embed_query(text) for text in texts]


OLLAMA_TOOLS_DEFINITIONS = [
    {
        'type': 'function',
        'function': {
            'name': 'consultar_stock_repuesto',
            'description': 'Consulta la disponibilidad de piezas de repuesto y stock en el almacén central.',
            'parameters': {
                'type': 'object',
                'properties': {'codigo_modelo': {'type': 'string', 'description': 'Código alfanumérico del producto.'}},
                'required': ['codigo_modelo']
            }
        }
    },
    {
        'type': 'function',
        'function': {
            'name': 'verificar_garantia',
            'description': 'Verifica si un equipo electrónico o electrodoméstico sigue bajo el periodo de garantía legal.',
            'parameters': {
                'type': 'object',
                'properties': {'numero_serie': {'type': 'string', 'description': 'Código único de serie del producto.'}},
                'required': ['numero_serie']
            }
        }
    },
    {
        'type': 'function',
        'function': {
            'name': 'agendar_visita_tecnica',
            'description': 'Agenda una cita a domicilio con un técnico especializado.',
            'parameters': {
                'type': 'object',
                'properties': {
                    'cliente_id': {'type': 'string', 'description': 'Nombre o ID identificador del cliente.'},
                    'fecha': {'type': 'string', 'description': 'Fecha en formato AAAA-MM-DD.'}
                },
                'required': ['cliente_id', 'fecha']
            }
        }
    }
]

class RAGEngine:
    def __init__(self):
        ollama_url = os.getenv("OLLAMA_BASE_URL", "http://ollama:11434")
        llm_model = os.getenv("LLM_MODEL", "qwen2.5:3b-instruct")

        self.embeddings = OllamaEmbeddingAdapter(
            model=EMBEDDING_MODEL,
            base_url=ollama_url
        )

        self.llm = ChatOllama(
            model=llm_model,
            base_url=ollama_url,
            temperature=0.2,
            num_predict=150,
            timeout=120.0
        )
        self.chat_model = self.llm

        self.doc_processor = DocumentProcessor()
        self.db_messages = DatabaseManager()  
        self.vector_store: Optional[Chroma] = None
        self._load_existing_store()
        self._sync_missing_inventory_on_startup()
    
    def _load_existing_store(self):
        if os.path.exists(CHROMA_PERSIST_DIRECTORY):
            try:
                self.vector_store = Chroma(
                    persist_directory=CHROMA_PERSIST_DIRECTORY,
                    embedding_function=self.embeddings,
                    collection_name=COLLECTION_NAME
                )
            except Exception as e:
                self.vector_store = None

    def add_documents(self, documents: List[Document]) -> int:
        if not documents: return 0
        if self.vector_store is None:
            self.vector_store = Chroma.from_documents(
                documents=documents, embedding=self.embeddings,
                persist_directory=CHROMA_PERSIST_DIRECTORY, collection_name=COLLECTION_NAME
            )
        else:
            self.vector_store.add_documents(documents)
        return len(documents)
    
    def _is_excel(self, file_path: str = None, uploaded_file = None) -> bool:
        file_name = uploaded_file.name if uploaded_file else os.path.basename(file_path)
        ext = os.path.splitext(file_name)[1].lower()
        return ext in ['.xlsx', '.xls']

    def ingest_file(self, file_path: str = None, uploaded_file = None) -> Tuple[int, str]:
        documents = self.doc_processor.process_document(file_path=file_path, uploaded_file=uploaded_file)
        num_added = self.add_documents(documents)
        source_name = uploaded_file.name if uploaded_file else os.path.basename(file_path)

        if self._is_excel(file_path=file_path, uploaded_file=uploaded_file):
            try:
                if uploaded_file is not None:
                    rows = self.doc_processor.load_excel_rows(uploaded_file)
                else:
                    rows = self.doc_processor.load_excel_rows(file_path)
                self.db_messages.save_excel_rows(source_name, rows)
            except Exception:
                pass

        return num_added, source_name

    def validar_entrada_guardrail(self, prompt_usuario: str) -> bool:
        """
        Filtra y bloquea de manera preventiva ataques de Prompt Injection (CWE-912).
        Delega en security.detect_prompt_injection, que normaliza el texto (acentos,
        mayúsculas, espaciado) y usa expresiones regulares con límites de palabra en
        vez de una simple sublista de frases (trivialmente evadible).
        """
        blocked, _pattern = detect_prompt_injection(prompt_usuario)
        return not blocked

    def _filter_untrusted_context(self, items: list, text_getter, source: str) -> list:
        """Descarta historial o documentos que intenten introducir instrucciones al LLM."""
        safe_items = []
        for item in items:
            text = str(text_getter(item) or "")
            blocked, pattern = detect_prompt_injection(text)
            if blocked:
                logger.warning(
                    "Contexto no confiable descartado (%s, patrón=%s)",
                    source,
                    pattern,
                )
                continue
            safe_items.append(item)
        return safe_items

    def _is_generic_or_greeting(self, question: str) -> bool:
        question_lower = question.lower().strip()
        greetings = [
            "hola", "hola", "buenos dias", "buenas tardes", "buenas noches", "qué tal", "que tal",
            "como estas", "cómo estás", "quién eres", "quien eres", "who are you", "hello", "hi"
        ]
        return any(question_lower == greeting or question_lower.startswith(greeting) for greeting in greetings)

    def _persist_user_message(self, conversation_id: str, question: str, username: str | None) -> None:
        try:
            self.db_messages.save_message(conversation_id, "user", question, username=username)
        except Exception as err:
            logger.warning(
                "pipeline[persist] no se pudo guardar mensaje de usuario | conv=%s | %s",
                conversation_id,
                err,
            )

    def _persist_assistant_response(
        self,
        conversation_id: str,
        question: str,
        response: str,
        ttft_ms: float,
        total_latency_ms: float,
        token_count: int,
        output_was_leaked: bool,
        tools_executed_log: list,
        username: str | None,
    ) -> None:
        try:
            self.db_messages.save_message(conversation_id, "assistant", response, username=username)
            self.db_messages.registrar_metricas_auditoria(
                conversation_id,
                question,
                response,
                ttft_ms,
                total_latency_ms,
                token_count,
                output_was_leaked,
                tools_executed_log,
                username=username,
            )
        except Exception as err:
            logger.warning(
                "pipeline[persist] no se pudo guardar respuesta del asistente | conv=%s | %s",
                conversation_id,
                err,
            )

    def query_stream(self, question: str, conversation_id: str, username: str = None) -> Generator[dict, None, None]:
        """Ejecuta la query aplicando estructura nativa de mensajes de chat y streaming."""
        start_time = time.time()
        tools_executed_log = []
        
        # 1. Guardrail de Seguridad (CWE-912 - Prompt Injection)
        if not self.validar_entrada_guardrail(question):
            error_msg = SAFE_REFUSAL_MESSAGE
            latency_ms = (time.time() - start_time) * 1000.0
            self.db_messages.registrar_metricas_auditoria(
                conversation_id, question, error_msg, 0.0, latency_ms, 0, True,
                [{"status": "BLOCKED_BY_GUARDRAIL"}], username=username
            )
            yield {"type": "token", "content": error_msg}
            yield {"type": "final", "content": error_msg}
            return

        # 2. Recuperar hilos conversacionales históricos PRIMERO
        yield {"type": "phase", "content": "📂 Recuperando hilos conversacionales históricos..."}
        history_msgs = []
        try:
            history_msgs = self.db_messages.get_history(
                conversation_id, limit=MAX_HISTORY_TURNS * 2, username=username
            )
        except Exception as err:
            logger.warning(
                "pipeline[history] lectura fallida, continuando sin memoria | conv=%s | %s",
                conversation_id,
                err,
            )
        history_msgs = self._filter_untrusted_context(
            history_msgs,
            lambda msg: msg.get("content", ""),
            "historial",
        )
        chat_history = "\n".join([f"{msg['role']}: {msg['content']}" for msg in history_msgs])

        # 2a. Búsqueda directa en inventario SQLite (fuente autoritativa del panel admin)
        logger.debug("pipeline[inventario_sqlite] inicio búsqueda directa | conv=%s", conversation_id)
        yield {"type": "phase", "content": "📦 Analizando la base de conocimientos..."}
        context = ""
        relevant_docs = []
        inventory_results = self._search_inventory_direct(question)
        if inventory_results:
            inventory_results = self._filter_untrusted_context(
                inventory_results,
                lambda doc: doc.page_content,
                "inventario",
            )
            relevant_docs.extend(inventory_results)
            context = "\n\n".join([doc.page_content for doc in inventory_results])

        # Ruta rápida: SQLite ya resolvió la consulta de catálogo (p. ej. "¿tienes foco smart?").
        # Omite embeddings, ChromaDB y Excel redundantes para evitar timeouts en CPU.
        fast_catalog_path = bool(inventory_results) and not self._is_generic_or_greeting(question)

        # 2b. Búsquedas por atributos (más caro, categorías…) — solo si no hay hit directo en inventario
        if not fast_catalog_path and not self._has_sku_in_question(question):
            attribute_search_info = self._detect_attribute_search(question, chat_history)
            if attribute_search_info:
                yield {"type": "phase", "content": "🎯 Analizando características del producto..."}
                attribute_results = self._execute_attribute_search(attribute_search_info)
                if attribute_results:
                    attribute_results = self._filter_untrusted_context(
                        attribute_results,
                        lambda doc: doc.page_content,
                        "atributos",
                    )
                    relevant_docs.extend(attribute_results)
                    attribute_context = "\n\n".join([doc.page_content for doc in attribute_results])
                    context = (
                        f"{context}\n\n---\n\n{attribute_context}" if context else attribute_context
                    )

        # 2c. Búsqueda vectorial — respaldo cuando SQLite no encontró coincidencias
        if not fast_catalog_path:
            logger.debug("pipeline[chromadb] iniciando recuperación vectorial | conv=%s | k=%s", conversation_id, RETRIEVAL_TOP_K)
            yield {"type": "phase", "content": "🔍 Buscando información relevante..."}
            retrieval_threshold = min(RETRIEVAL_SIMILARITY_THRESHOLD, 0.1)
            retrieved_docs = self._safe_vector_retrieve(
                question, k=RETRIEVAL_TOP_K, threshold=retrieval_threshold
            )
            if retrieved_docs:
                retrieved_docs = self._filter_untrusted_context(
                    retrieved_docs,
                    lambda doc: doc.page_content,
                    "vector-store",
                )
                vector_context = self._format_vector_docs(retrieved_docs)
                context = f"{context}\n\n---\n\n{vector_context}" if context else vector_context
                relevant_docs = self._merge_docs_dedup(relevant_docs, retrieved_docs)

        # 2d. Fuentes de datos adicionales — respaldo cuando no hubo hit rápido en inventario
        if not fast_catalog_path:
            logger.debug("pipeline[excel_rows] consultando filas Excel en SQLite | conv=%s", conversation_id)
            yield {"type": "phase", "content": "📊 Consultando fuentes de datos adicionales..."}
            excel_rows = self.db_messages.query_excel_rows(question, limit=5)
            excel_rows = self._filter_untrusted_context(
                excel_rows,
                lambda row: row.get("row_text", ""),
                "excel",
            )
            if excel_rows:
                excel_context = "\n\n".join([
                    f"[Excel: {row['source']}] {row['row_text']}" for row in excel_rows
                ])
                context = f"{excel_context}\n\n---\n\n{context}" if context else excel_context
                relevant_docs.extend([
                    Document(page_content=row['row_text'], metadata={
                        'source': row['source'],
                        'chunk_id': 'excel'
                    })
                    for row in excel_rows
                ])
        
        if self._is_generic_or_greeting(question):
            context = (
                "Interacción de cortesía o pregunta general. No se requiere inventario para responder. "
                "Mantén el rol de asesor técnico y comercial de electrónica."
            )
        elif not relevant_docs:
            context = (
                "Sin coincidencias de productos en el inventario para esta consulta. "
                "Categorías disponibles en la tienda: Computación, Audio, Seguridad, Domótica y Herramientas. "
                "Si el usuario solicita un producto fuera de catálogo, responde que no lo vendemos y ofrece alternativas de categorías disponibles."
            )

        prompt_template = ChatPromptTemplate.from_messages([
            ("system", SYSTEM_PROMPT),
            ("human", UNTRUSTED_DATA_TEMPLATE)
        ])
        messages_ollama = prompt_template.format_messages(
            context=escape_untrusted_prompt_data(context),
            chat_history=escape_untrusted_prompt_data(chat_history),
            question=escape_untrusted_prompt_data(question, max_length=5000)
        )

        self._persist_user_message(conversation_id, question, username)

        # 4. Inferencia — una sola pasada al LLM; tools solo si la pregunta lo requiere
        try:
            if self._may_need_tools(question):
                logger.debug("pipeline[tools] invocando bind_tools (Ollama) | conv=%s", conversation_id)
                yield {"type": "phase", "content": "🤖 Procesando consulta..."}
                response = self.llm.bind_tools(OLLAMA_TOOLS_DEFINITIONS).invoke(messages_ollama)
                tool_calls = getattr(response, "tool_calls", None) or []

                for tool in tool_calls:
                    func_name = getattr(tool, "name", None)
                    arguments = getattr(tool, "args", None) or {}
                    if isinstance(tool, dict):
                        func_name = tool.get("name") or tool.get("function", {}).get("name")
                        arguments = tool.get("args") or tool.get("function", {}).get("arguments", {}) or {}

                    yield {"type": "phase", "content": "⚙️ Consultando información relevante..."}

                    try:
                        if func_name in TOOLS_MAPPING:
                            logger.debug("pipeline[tool_exec] func=%s args=%s | conv=%s", func_name, arguments, conversation_id)
                            result_str = TOOLS_MAPPING[func_name](**arguments)
                            logger.debug("pipeline[tool_result] func=%s result=%s | conv=%s", func_name, result_str, conversation_id)
                            messages_ollama.append({'role': 'assistant', 'content': f"Ejecutando {func_name}"})
                            messages_ollama.append({'role': 'user', 'content': f"[RESULTADO]: {result_str}"})
                            tools_executed_log.append({"name": func_name, "params": arguments, "status": "SUCCESS"})
                    except Exception as err:
                        logger.warning("pipeline[tool_error] func=%s | conv=%s | %s", func_name, conversation_id, err)
                        tools_executed_log.append({"name": func_name, "params": arguments, "status": "ERROR", "detail": str(err)})

            yield {"type": "phase", "content": "✍️ Transmitiendo respuesta en streaming..."}
            try:
                stream = self.llm.stream(messages_ollama)
            except Exception as e:
                logger.error("Error al iniciar stream LLM: %s", e)
                raise

            ttft_captured = False
            ttft_ms = 0.0
            full_response = ""
            token_count = 0

            for chunk in stream:
                if not ttft_captured:
                    ttft_ms = (time.time() - start_time) * 1000.0
                    ttft_captured = True
                    yield {"type": "ttft", "content": ttft_ms}

                token = getattr(chunk, "content", "") or ""
                if isinstance(token, list):
                    token = "".join([part.get("text", "") if isinstance(part, dict) else str(part) for part in token])
                full_response += token
                token_count += 1
            
            total_latency_ms = (time.time() - start_time) * 1000.0

            # Filtrado de salida (OWASP LLM02 / CWE-912): si el modelo, pese a las
            # defensas de entrada, terminó filtrando el system prompt o confirmando un
            # jailbreak, se sustituye la respuesta por un mensaje seguro antes de
            # persistirla o devolverla al cliente.
            safe_response, output_was_leaked = sanitize_llm_output(full_response)

            self._persist_assistant_response(
                conversation_id,
                question,
                safe_response,
                ttft_ms,
                total_latency_ms,
                token_count,
                output_was_leaked,
                tools_executed_log,
                username,
            )

            logger.debug(
                "pipeline[metrics] ttft=%.1fms total=%.1fms tokens=%d leaked=%s | conv=%s",
                ttft_ms, total_latency_ms, token_count, output_was_leaked, conversation_id,
            )
            if output_was_leaked:
                yield {"type": "final", "content": safe_response}
            else:
                yield {"type": "final", "content": full_response}
            yield {"type": "sources", "content": relevant_docs}
            yield {"type": "latency", "content": total_latency_ms}

        except Exception as global_err:
            logger.warning("Error en inferencia LLM: %s", global_err)
            if relevant_docs:
                fallback = self._build_fallback_response(question, relevant_docs)
                latency_ms = (time.time() - start_time) * 1000.0
                self._persist_assistant_response(
                    conversation_id,
                    question,
                    fallback,
                    0.0,
                    latency_ms,
                    0,
                    False,
                    [{"status": "OLLAMA_UNAVAILABLE", "detail": str(global_err)}],
                    username,
                )
                yield {"type": "final", "content": fallback}
                yield {"type": "sources", "content": relevant_docs}
                yield {"type": "latency", "content": latency_ms}
                return
            logger.error("Error en RAG engine (inferencia): %s", global_err)
            raise

    def _safe_vector_retrieve(self, question: str, k: int = None, threshold: float = None) -> list:
        """Búsqueda vectorial tolerante a fallos de Ollama (embeddings)."""
        if self.vector_store is None:
            return []
        k = k or RETRIEVAL_TOP_K
        threshold = threshold if threshold is not None else min(RETRIEVAL_SIMILARITY_THRESHOLD, 0.1)
        try:
            retriever = self.vector_store.as_retriever(
                search_type="similarity_score_threshold",
                search_kwargs={"k": k, "score_threshold": threshold},
            )
            return retriever.invoke(question) or []
        except Exception as e:
            logger.warning("Búsqueda vectorial omitida (Ollama/ChromaDB no disponible): %s", e)
            return []

    def _format_vector_docs(self, docs: list) -> str:
        return "\n\n---\n\n".join([
            f"[Fuente: {doc.metadata.get('source', 'Desconocido')}, Bloque {doc.metadata.get('chunk_id', '?')}]\n{doc.page_content}"
            for doc in docs
        ])

    def _merge_docs_dedup(self, existing: list, new_docs: list) -> list:
        seen_skus = {d.metadata.get("sku") for d in existing if d.metadata.get("sku")}
        merged = list(existing)
        for doc in new_docs:
            sku = doc.metadata.get("sku")
            if sku and sku in seen_skus:
                continue
            if sku:
                seen_skus.add(sku)
            merged.append(doc)
        return merged

    def _build_fallback_response(self, question: str, relevant_docs: list) -> str:
        """Respuesta estructurada cuando Ollama no está disponible pero hay datos de inventario."""
        if not relevant_docs:
            return (
                "No pude contactar con Ollama en este momento. El servicio puede estar ocupado "
                "o no disponible. Intenta de nuevo en unos segundos."
            )
        lines = [doc.page_content for doc in relevant_docs[:5]]
        inventory_text = "\n".join(lines)
        q_lower = question.lower()
        if any(w in q_lower for w in ("tienes", "tienen", "hay", "disponible", "stock", "tengo")):
            return f"Sí, según nuestro inventario:\n{inventory_text}"
        return f"Encontré esta información en el inventario:\n{inventory_text}"

    def _has_sku_in_question(self, question: str) -> bool:
        return bool(re.search(r'\b[A-Z][A-Z0-9]*-\d+\b', (question or "").upper()))

    def _may_need_tools(self, question: str) -> bool:
        """True solo para consultas que requieren herramientas (garantía, citas, repuestos)."""
        q = (question or "").lower()
        tool_signals = (
            "garantía", "garantia", "numero de serie", "número de serie",
            "visita técnica", "visita tecnica", "agendar", "cita técnica", "cita tecnica",
            "repuesto", "pieza de repuesto",
        )
        return any(signal in q for signal in tool_signals)

    def _detect_attribute_search(self, question: str, chat_history: str) -> Optional[dict]:
        """Detecta búsquedas por atributos (precio, categoría, disponibilidad) vía keywords."""
        question_lower = question.lower()

        # Orden importa: frases más específicas primero; evitar 'tienes' suelto en consultas por SKU/producto.
        patterns = {
            'most_expensive': [
                'más caro', 'mas caro', 'precio más alto', 'precio mas alto',
                'el más costoso', 'el mas costoso', 'cuál cuesta más', 'cual cuesta mas',
            ],
            'cheapest': [
                'más barato', 'mas barato', 'precio más bajo', 'precio mas bajo',
                'el más económico', 'el mas economico', 'cuál cuesta menos', 'cual cuesta menos',
            ],
            'available': [
                'tienes disponible', 'tienes en stock', 'hay disponible', 'hay en stock',
                'qué hay disponible', 'que hay disponible', 'está en stock', 'esta en stock',
            ],
            'categories': [
                'qué categorías', 'que categorias', 'qué productos', 'que productos',
                'cuáles productos', 'cuales productos', 'qué me recomiendas', 'que me recomiendas',
            ],
        }

        detected_type = None
        for search_type, keywords in patterns.items():
            if any(keyword in question_lower for keyword in keywords):
                detected_type = search_type
                break

        if not detected_type:
            return None
        
        # Detectar categoría en historial o en la pregunta actual
        last_category = None
        last_product = None
        
        combined_lower = f"{chat_history}\n{question}".lower()
        products_by_category = {
            'mouse': 'computación',
            'audífono': 'audio',
            'altavoz': 'audio',
            'cámara': 'seguridad',
            'monitor': 'computación',
            'teclado': 'computación',
            'memoria': 'computación',
            'disco': 'computación',
            'foco': 'domótica',
            'cautín': 'herramientas'
        }
        
        for product_term, category in products_by_category.items():
            if product_term in combined_lower:
                last_category = category
                last_product = product_term
                break
        
        # Si no encontramos categoría por productos, buscar referencias directas
        if not last_category:
            category_keywords = ['audio', 'computación', 'seguridad', 'domótica', 'herramientas']
            for line in combined_lower.split('\n'):
                for cat in category_keywords:
                    if cat in line:
                        last_category = cat
                        break
                if last_category:
                    break
        
        return {
            'type': detected_type,
            'category': last_category,
            'question': question,
            'product_context': last_product
        }

    def _execute_attribute_search(self, search_info: dict) -> list:
        """Ejecuta una búsqueda por atributos y retorna resultados."""
        search_type = search_info.get('type')
        category = search_info.get('category')
        
        try:
            if search_type == 'most_expensive':
                product = self.db_messages.get_most_expensive_in_category(category)
                if not product:
                    return [Document(
                        page_content=f"No disponemos de productos en la categoría {category or 'general'}.",
                        metadata={'source': 'attribute_search', 'type': 'most_expensive'}
                    )]
                return [Document(
                    page_content=f"Producto más caro: {product['producto']} (SKU: {product['sku']}) - Precio: ${product['precio_venta']} - Categoría: {product['categoria']} - Stock: {product['stock']}",
                    metadata={'source': 'attribute_search', 'type': 'most_expensive', 'sku': product['sku']}
                )]
            
            elif search_type == 'cheapest':
                product = self.db_messages.get_cheapest_in_category(category)
                if not product:
                    return [Document(
                        page_content=f"No disponemos de productos en la categoría {category or 'general'}.",
                        metadata={'source': 'attribute_search', 'type': 'cheapest'}
                    )]
                return [Document(
                    page_content=f"Producto más barato: {product['producto']} (SKU: {product['sku']}) - Precio: ${product['precio_venta']} - Categoría: {product['categoria']} - Stock: {product['stock']}",
                    metadata={'source': 'attribute_search', 'type': 'cheapest', 'sku': product['sku']}
                )]
            
            elif search_type == 'available':
                products = self.db_messages.get_available_in_category(category, limit=5)
                if not products:
                    return [Document(
                        page_content=f"No hay productos disponibles en la categoría {category or 'inventario completo'}.",
                        metadata={'source': 'attribute_search', 'type': 'available'}
                    )]
                
                product_list = ", ".join([
                    f"{p['producto']} (SKU: {p['sku']}) - ${p['precio_venta']} (Stock: {p['stock']})"
                    for p in products
                ])
                return [Document(
                    page_content=f"Productos disponibles en {category or 'nuestro inventario'}: {product_list}",
                    metadata={'source': 'attribute_search', 'type': 'available'}
                )]
            
            elif search_type == 'categories':
                products = self.db_messages.get_products_by_category(category, limit=10) if category else self.db_messages.get_all_products(limit=10)
                if not products:
                    return [Document(
                        page_content=f"No encontramos productos en la categoría {category}.",
                        metadata={'source': 'attribute_search', 'type': 'category'}
                    )]
                
                product_list = ", ".join([
                    f"{p['producto']} (${p['precio_venta']}, Stock: {p['stock']})"
                    for p in products[:5]
                ])
                return [Document(
                    page_content=f"Productos en {category or 'inventario'}: {product_list}",
                    metadata={'source': 'attribute_search', 'type': 'category'}
                )]
        
        except Exception as e:
            print(f"Error en búsqueda de atributos: {e}")
            import traceback
            traceback.print_exc()
            return []
        
        return []

    def _product_to_document(self, product: dict) -> Document:
        stock = product.get('cantidad_disponible', product.get('stock', 0))
        price = product.get('precio_unitario', product.get('precio_venta', 0))
        content = (
            f"Producto: {product.get('producto')} (SKU: {product.get('sku')}) - "
            f"Categoría: {product.get('categoria')} - Precio: ${price} - Stock: {stock}"
        )
        if product.get('descripcion'):
            content += f" - Descripción: {product['descripcion']}"
        if product.get('notas'):
            content += f" - Alternativas: {product['notas']}"
        return Document(
            page_content=content,
            metadata={
                'source': INVENTORY_CHROMA_SOURCE,
                'sku': product.get('sku'),
                'chunk_id': 'inventory',
            },
        )

    def _product_row_to_document(self, row: dict) -> Document:
        """Documento enriquecido para indexación semántica en ChromaDB."""
        parts = [
            f"Producto: {row.get('producto', '')}",
            f"SKU: {row.get('sku', '')}",
            f"Categoría: {row.get('categoria', '')}",
        ]
        optional_fields = (
            ('tipo', 'Tipo'),
            ('especificacion', 'Especificación'),
            ('compatibilidad', 'Compatibilidad'),
            ('stock', 'Stock'),
            ('precio_venta', 'Precio de venta'),
            ('ubicacion_almacen', 'Ubicación'),
            ('estado_producto', 'Estado'),
            ('descripcion', 'Descripción'),
            ('sugerencias_alternativas', 'Alternativas'),
        )
        for field, label in optional_fields:
            value = row.get(field)
            if value not in (None, '', 0, 0.0):
                parts.append(f"{label}: {value}")
        return Document(
            page_content=" | ".join(parts),
            metadata={
                'source': INVENTORY_CHROMA_SOURCE,
                'sku': row.get('sku'),
                'chunk_id': 'inventory',
            },
        )

    def _get_indexed_inventory_skus(self) -> set:
        if self.vector_store is None:
            return set()
        try:
            result = self.vector_store._collection.get(
                where={"source": INVENTORY_CHROMA_SOURCE},
                include=["metadatas"],
            )
            skus = set()
            for meta in result.get("metadatas") or []:
                if meta and meta.get("sku"):
                    skus.add(meta["sku"])
            return skus
        except Exception as e:
            logger.warning("No se pudieron leer SKUs indexados en ChromaDB: %s", e)
            return set()

    def _delete_inventory_chunks(self, sku: str) -> None:
        if self.vector_store is None or not sku:
            return
        try:
            collection = self.vector_store._collection
            result = collection.get(
                where={"$and": [{"source": INVENTORY_CHROMA_SOURCE}, {"sku": sku}]},
                include=[],
            )
            ids = result.get("ids") or []
            if ids:
                collection.delete(ids=ids)
        except Exception as e:
            logger.warning("No se pudieron eliminar chunks de ChromaDB para SKU %s: %s", sku, e)

    def sync_product_to_chroma(self, sku: str) -> bool:
        """Indexa o actualiza un producto del inventario en ChromaDB."""
        row = self.db_messages.get_product_row_by_sku(sku)
        if not row:
            return self.remove_product_from_chroma(sku)
        try:
            self._delete_inventory_chunks(sku)
            doc = self._product_row_to_document(row)
            self.add_documents([doc])
            logger.info("Producto %s sincronizado con ChromaDB", sku)
            return True
        except Exception as e:
            logger.error("Error sincronizando producto %s con ChromaDB: %s", sku, e)
            return False

    def remove_product_from_chroma(self, sku: str) -> bool:
        """Elimina de ChromaDB los chunks asociados a un SKU de inventario."""
        if not sku:
            return False
        try:
            self._delete_inventory_chunks(sku)
            logger.info("Producto %s eliminado de ChromaDB", sku)
            return True
        except Exception as e:
            logger.error("Error eliminando producto %s de ChromaDB: %s", sku, e)
            return False

    def sync_all_inventory_to_chroma(self) -> int:
        """Sincroniza todo el inventario SQLite con ChromaDB."""
        synced = 0
        products = self.db_messages.get_all_products(limit=10000)
        for product in products:
            sku = product.get("sku")
            if sku and self.sync_product_to_chroma(sku):
                synced += 1
        return synced

    def _sync_missing_inventory_on_startup(self) -> None:
        """Indexa en ChromaDB productos que existen en SQLite pero aún no están vectorizados."""
        try:
            products = self.db_messages.get_all_products(limit=10000)
            indexed_skus = self._get_indexed_inventory_skus()
            missing = [p for p in products if p.get("sku") and p["sku"] not in indexed_skus]
            if not missing:
                return
            for product in missing:
                self.sync_product_to_chroma(product["sku"])
            logger.info(
                "Sincronización inicial: %d producto(s) de inventario indexados en ChromaDB",
                len(missing),
            )
        except Exception as e:
            logger.warning("Sincronización inicial de inventario con ChromaDB omitida: %s", e)

    def _search_inventory_direct(self, question: str) -> list:
        """Consulta la tabla inventario (misma fuente que el panel admin)."""
        docs = []
        seen_skus = set()

        for sku in re.findall(r'\b[A-Z][A-Z0-9]*-\d+\b', (question or "").upper()):
            product = self.db_messages.get_product_by_sku(sku)
            if product and product.get('sku') not in seen_skus:
                seen_skus.add(product['sku'])
                docs.append(self._product_to_document(product))

        if docs:
            return docs

        for product in self.db_messages.search_products(question, limit=5):
            if product.get('sku') not in seen_skus:
                seen_skus.add(product['sku'])
                docs.append(self._product_to_document(product))

        return docs

    def get_collection_stats(self) -> dict:
        if self.vector_store is None: return {"status": "empty", "num_chunks": 0}
        return {"status": "ready", "num_chunks": self.vector_store._collection.count()}
        
    def clear_database(self):
        if self.vector_store is not None:
            self.vector_store = None
        gc.collect()
        self.db_messages.clear_history()  
        import shutil
        if os.path.exists(CHROMA_PERSIST_DIRECTORY):
            try:
                shutil.rmtree(CHROMA_PERSIST_DIRECTORY)
            except PermissionError:
                time.sleep(0.5)
                try:
                    shutil.rmtree(CHROMA_PERSIST_DIRECTORY)
                except Exception:
                    pass