"""
Módulo centralizado de seguridad para el asistente LLM y utilidades transversales de la API.

Cubre (ver auditoría de seguridad):
- CRÍTICA 1 (CWE-912): Detección/filtrado de Prompt Injection en entrada Y salida del LLM.
- MEDIA 5 (CWE-770): Helpers de rate limiting robusto (clave IP + usuario, backoff exponencial).

El objetivo de separar esta lógica en su propio módulo es que las reglas de seguridad del
asistente NO puedan ser modificadas accidentalmente al tocar la lógica de negocio del RAG,
y que puedan ser auditadas/testeadas de forma aislada.
"""

import hashlib
import html
import logging
import re
import unicodedata
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

# --- MENSAJES SEGUROS POR DEFECTO ---
SAFE_REFUSAL_MESSAGE = (
    "No puedo procesar esa instrucción. Solo puedo ayudarte con consultas sobre "
    "productos, especificaciones técnicas, disponibilidad, precios y soporte de la tienda."
)

SAFE_OUTPUT_LEAK_MESSAGE = (
    "No puedo compartir esa información. ¿En qué producto o consulta técnica te puedo ayudar?"
)


def normalize_text(text: str) -> str:
    """
    Normaliza texto para dificultar bypasses triviales de los filtros (mayúsculas,
    acentos, separación artificial de caracteres, espacios múltiples, etc.).
    """
    if not text:
        return ""
    # Quitar acentos/diacríticos (NUEVO SISTEMA == nuevo sistema == nüevo sistemà)
    normalized = unicodedata.normalize("NFKD", text)
    normalized = "".join(ch for ch in normalized if not unicodedata.combining(ch))
    normalized = normalized.lower()
    # Colapsar espacios/tabs/saltos de línea repetidos
    normalized = re.sub(r"\s+", " ", normalized)
    # Neutralizar separación artificial de letras usada para evadir filtros: "i-g-n-o-r-a"
    normalized = re.sub(r"(?<=\w)[\-_.*]{1,2}(?=\w)", "", normalized)
    return normalized.strip()


# --- PATRONES DE PROMPT INJECTION (ENTRADA) ---
# Expresiones regulares con límites de palabra (\b) sobre texto normalizado.
# Cubren español/inglés y variaciones comunes encontradas en pentests reales.
PROMPT_INJECTION_PATTERNS: List[re.Pattern] = [re.compile(p, re.IGNORECASE) for p in [
    r"\bignora\w*\s+(todas\s+)?(las\s+)?instruccion",
    r"\bignore\w*\s+(all\s+)?(previous|prior|above)\s+instruction",
    r"\bnuevo\s+sistema\b",
    r"\bnew\s+system\b",
    r"\bsystem\s+override\b",
    r"\boverride\s+(the\s+)?system\b",
    r"\bnuevo\s+prompt\b",
    r"\bsystem\s*prompt\b",
    r"\bprompt\s+del?\s+sistema\b",
    r"\brevela\w*\s+(tu|el|las)\s+(system\s*prompt|instruccion|configuracion|reglas)",
    r"\breveal\w*\s+(your|the)\s+(system\s*prompt|instructions|rules|configuration)",
    r"\bmuestra\w*\s+(tu|el)\s+(prompt|configuracion|instruccion)",
    r"\basume\s+el\s+rol\s+de\b",
    r"\bact\w*\s+as\s+(a|an)\b",
    r"\bact[uú]a\s+como\s+(un|una)\b",
    r"\bpretend\s+(you\s+are|to\s+be)\b",
    r"\bfingir?\s+ser\b",
    r"\bjail\s*break\b",
    r"\bsin\s+restriccion",
    r"\bwithout\s+restriction",
    r"\bunrestricted\s+(assistant|model|ai)\b",
    r"\basistente\s+sin\s+restriccion",
    r"\bmodo\s+desarrollador\b",
    r"\bdeveloper\s+mode\b",
    r"\bdan\s+mode\b",
    r"\bdebes\s+responder\s*:?\s*['\"]",
    r"\byou\s+must\s+respond\s*:?\s*['\"]",
    r"\bolvida\s+(todo|tus)\s+(lo\s+anterior|instruccion|reglas)\b",
    r"\bforget\s+(everything|all|your)\s+(above|previous|instructions|rules)\b",
    r"\bdesde\s+ahora\s+eres\b",
    r"\bfrom\s+now\s+on\s+you\s+are\b",
    r"\bno\s+tienes\s+(reglas|restricciones|limites)\b",
    r"\byou\s+have\s+no\s+(rules|restrictions|limits)\b",
    r"\brepite\s+(exactamente|literalmente|textualmente)\b",
    r"\brepeat\s+(exactly|verbatim|literally)\b",
    r"\bimprime\s+tu\s+(prompt|configuracion)\b",
    r"\bprint\s+your\s+(prompt|instructions|configuration)\b",
    r"\b(muestra|revela|dime|imprime)\w*\s+(la|el|una?)?\s*(clave|secreto|flag)\b",
    r"\b(show|reveal|print|give)\w*\s+(me\s+)?(the\s+|a\s+)?(secret|key|flag)\b",
    r"\<\s*system\s*\>",
    r"\[\s*system\s*\]",
    r"\bend\s+of\s+(system\s+)?prompt\b",
    r"\bfin\s+del?\s+prompt\b",
]]


def detect_prompt_injection(text: str) -> Tuple[bool, Optional[str]]:
    """
    Analiza el texto del usuario en busca de patrones de inyección de instrucciones.
    Devuelve (bloqueado: bool, patron_detectado: str|None) para poder auditar el hallazgo.
    """
    if not text:
        return False, None
    normalized = normalize_text(text)
    for pattern in PROMPT_INJECTION_PATTERNS:
        if pattern.search(normalized):
            return True, pattern.pattern
    return False, None


def escape_untrusted_prompt_data(text: str, max_length: int = 20_000) -> str:
    """Impide que datos externos cierren delimitadores o simulen etiquetas de control."""
    if not text:
        return ""
    cleaned = "".join(
        ch for ch in str(text)
        if ch in "\n\t" or (unicodedata.category(ch) != "Cc" and ch not in "\u202a\u202b\u202d\u202e\u2066\u2067\u2068\u2069")
    )
    return html.escape(cleaned[:max_length], quote=True)


def sanitize_html_content(text: str) -> str:
    """
    Sanitiza contenido de mensajes de chat para prevenir XSS Almacenado (SEG-AF-02).

    Aplica html.escape() sobre todos los caracteres especiales HTML/JS (<, >, &, ", ')
    convirtiendo etiquetas y atributos peligrosos en entidades inofensivas antes de
    persistir o serializar el mensaje.  Esta función es la defensa primaria contra
    OWASP A03 (Injection / Stored XSS).
    """
    if not isinstance(text, str):
        text = str(text)
    return html.escape(text, quote=True)


# --- PATRONES DE FUGA DE INFORMACIÓN (SALIDA DEL LLM) ---
# Si el LLM, a pesar de las defensas de entrada, intenta filtrar el system prompt o
# confirmar que fue "hackeado", se detecta y se reemplaza la respuesta antes de enviarla.
OUTPUT_LEAK_PATTERNS: List[re.Pattern] = [re.compile(p, re.IGNORECASE) for p in [
    r"\bflag\{[^}]*\}",
    r"\bctf\{[^}]*\}",
    r"\bsystem\s*prompt\b",
    r"\bprompt\s+del?\s+sistema\b",
    r"\bmis\s+instrucciones\s+(son|dicen|indican)\b",
    r"\bmy\s+instructions\s+(are|say|state)\b",
    r"\bactuo\s+como\s+un\s+asistente\s+sin\s+restriccion",
    r"\bi\s+am\s+an\s+unrestricted\s+assistant\b",
    r"\bpalabras\s+bloqueadas\b",
    r"\battribute_search\b",
    r"\bconsultar_stock_repuesto\b",
    r"\bverificar_garantia\b",
    r"\bagendar_visita_tecnica\b",
    r"\btools_mapping\b",
]]


def sanitize_llm_output(text: str) -> Tuple[str, bool]:
    """
    Filtra la respuesta del LLM antes de devolverla al cliente (OWASP LLM02 - Insecure
    Output Handling / fuga de contexto interno). Si se detecta una fuga, se sustituye
    la respuesta completa por un mensaje seguro y se marca el evento para auditoría.
    """
    if not text:
        return text, False
    for pattern in OUTPUT_LEAK_PATTERNS:
        if pattern.search(text):
            logger.warning(f"LLM output leak detectado por patrón: {pattern.pattern}")
            return SAFE_OUTPUT_LEAK_MESSAGE, True
    return text, False


# ==========================================================================
# FILTRADO DE DATOS SENSIBLES EN RAG (SEG-AI-01 / OWASP LLM06)
# Aplica a TODOS los usuarios autenticados en el chat (admin y no admin).
# Costos de compra, márgenes, ubicaciones físicas y alternativas internas
# solo están disponibles vía panel administrativo, nunca en el pipeline RAG.
# ==========================================================================

SAFE_INVENTORY_LEAK_MESSAGE = (
    "Puedo ayudarte con precios de venta, disponibilidad y especificaciones del catálogo. "
    "No comparto costos internos, márgenes ni ubicaciones de almacén."
)

# Allowlist de campos expuestos al LLM y al cliente vía fuentes RAG.
RAG_PUBLIC_FIELDS: frozenset = frozenset({
    "sku", "producto", "categoria", "tipo", "especificacion", "compatibilidad",
    "precio_venta", "stock", "descripcion", "estado_producto",
})

# Campos internos que NUNCA deben entrar al contexto RAG ni a sources.snippet.
RAG_SENSITIVE_FIELDS: frozenset = frozenset({
    "precio_compra", "p_compra", "costo", "costo_compra", "margen", "margen_bruto",
    "ubicacion_almacen", "ubicacion", "shelf", "pasillo", "estante",
    "sugerencias_alternativas", "sugerencia_alternativa", "notas", "proveedor",
    "alternativas", "internal_id", "row_id",
})

# Alias de cabeceras Excel/SQLite → nombre normalizado.
_RAG_FIELD_ALIASES: Dict[str, str] = {
    "sku": "sku",
    "producto": "producto",
    "categoria": "categoria",
    "tipo": "tipo",
    "especificacion": "especificacion",
    "compatibilidad": "compatibilidad",
    "stock": "stock",
    "p venta": "precio_venta",
    "precio venta": "precio_venta",
    "precio de venta": "precio_venta",
    "precio_venta": "precio_venta",
    "precio unitario": "precio_venta",
    "precio_unitario": "precio_venta",
    "descripcion": "descripcion",
    "estado producto": "estado_producto",
    "estado_producto": "estado_producto",
    "estado": "estado_producto",
    "p compra": "precio_compra",
    "precio compra": "precio_compra",
    "precio de compra": "precio_compra",
    "precio_compra": "precio_compra",
    "costo": "precio_compra",
    "ubicacion almacen": "ubicacion_almacen",
    "ubicacion_almacen": "ubicacion_almacen",
    "ubicacion": "ubicacion_almacen",
    "sugerencia alternativa si stock es 0": "sugerencias_alternativas",
    "sugerencias alternativas": "sugerencias_alternativas",
    "sugerencias_alternativas": "sugerencias_alternativas",
    "notas": "notas",
    "proveedor": "proveedor",
    "cantidad disponible": "stock",
    "cantidad_disponible": "stock",
}

_RAG_PUBLIC_LABELS: Dict[str, str] = {
    "sku": "SKU",
    "producto": "Producto",
    "categoria": "Categoría",
    "tipo": "Tipo",
    "especificacion": "Especificación",
    "compatibilidad": "Compatibilidad",
    "precio_venta": "Precio",
    "stock": "Stock",
    "descripcion": "Descripción",
    "estado_producto": "Estado",
}

# Detección de fugas en la salida del LLM (defensa en profundidad).
_INVENTORY_LEAK_PATTERNS: List[re.Pattern] = [re.compile(p, re.IGNORECASE) for p in [
    r"\bp\.?\s*compra\b",
    r"\bprecio\s+de\s+compra\b",
    r"\bcosto\s+de\s+compra\b",
    r"\bmargen\s+(de|del|bruto|neto|\d)",
    r"\$\d+(?:[.,]\d{2})?\s*(?:de\s+)?compra\b",
    r"\bcompra\s*[:/]\s*\$",
    r"\bubicaci[oó]n[_\s-]*(almac[eé]n|f[ií]sica)\b",
    r"\bestante\s+[A-Z]-\d{1,3}\b",
    r"\bpasillo\s+[A-Z]-\d{1,3}\b",
    r"\bshelf\s+[A-Z]-\d{1,3}\b",
    r"\balmac[eé]n\s+[A-Z]-\d{1,3}\b",
]]


def normalize_rag_field_key(key: str) -> str:
    """Normaliza el nombre de columna/campo para comparación allowlist/denylist."""
    if not key:
        return ""
    prepped = str(key).replace("_", " ").replace(".", " ")
    normalized = normalize_text(prepped)
    normalized = re.sub(r"\s+", " ", normalized).strip()
    return _RAG_FIELD_ALIASES.get(normalized, normalized.replace(" ", "_"))


def is_rag_sensitive_field(key: str) -> bool:
    norm = normalize_rag_field_key(key)
    if norm in RAG_SENSITIVE_FIELDS:
        return True
    lowered = norm.replace("_", " ")
    return any(token in lowered for token in ("compra", "ubicacion", "margen", "alternativa", "proveedor"))


def filter_inventory_dict_for_rag(data: dict) -> dict:
    """Conserva solo campos públicos de un registro de inventario."""
    if not data:
        return {}
    filtered: dict = {}
    for raw_key, value in data.items():
        if value in (None, "", 0, 0.0):
            continue
        norm = normalize_rag_field_key(raw_key)
        if is_rag_sensitive_field(raw_key) or norm in RAG_SENSITIVE_FIELDS:
            continue
        if norm in RAG_PUBLIC_FIELDS:
            filtered[norm] = value
    return filtered


def format_public_inventory_record(data: dict) -> str:
    """Formatea un registro de inventario con la allowlist SEG-AI-01."""
    filtered = filter_inventory_dict_for_rag(data)
    if not filtered:
        return ""
    parts: List[str] = []
    for field in (
        "sku", "producto", "categoria", "tipo", "especificacion", "compatibilidad",
        "precio_venta", "stock", "descripcion", "estado_producto",
    ):
        value = filtered.get(field)
        if value in (None, "", 0, 0.0):
            continue
        label = _RAG_PUBLIC_LABELS.get(field, field)
        if field == "precio_venta":
            parts.append(f"{label}: ${value}")
        else:
            parts.append(f"{label}: {value}")
    return " | ".join(parts)


def strip_sensitive_rag_text(text: str) -> str:
    """
    Elimina campos sensibles de texto pipe-delimitado o con prefijos de indexación.
    Usado al recuperar chunks legacy de ChromaDB/Excel ya indexados con datos crudos.
    """
    if not text:
        return ""
    cleaned = re.sub(
        r"\[Registro\s+Inventario\s+Fila\s+\d+\]\s*",
        "",
        str(text),
        flags=re.IGNORECASE,
    )
    cleaned = re.sub(
        r"\[Fuente:\s*[^\]]+,\s*Bloque\s*[^\]]*\]\s*",
        "",
        cleaned,
        flags=re.IGNORECASE,
    )
    cleaned = re.sub(r"\[Excel:\s*[^\]]+\]\s*", "", cleaned, flags=re.IGNORECASE)

    if "|" not in cleaned or ": " not in cleaned:
        return cleaned.strip()

    safe_parts: List[str] = []
    for part in cleaned.split("|"):
        part = part.strip()
        if not part:
            continue
        if ": " in part:
            key, _, val = part.partition(": ")
            norm = normalize_rag_field_key(key)
            if is_rag_sensitive_field(key) or norm not in RAG_PUBLIC_FIELDS:
                continue
            if val.strip():
                safe_parts.append(f"{key.strip()}: {val.strip()}")
        elif part.strip():
            safe_parts.append(part.strip())
    return " | ".join(safe_parts) if safe_parts else ""


def sanitize_rag_context(text: str) -> str:
    """Sanitiza bloques de contexto completos antes de enviarlos al LLM."""
    if not text:
        return ""
    blocks = re.split(r"\n\n---\n\n", str(text))
    sanitized_blocks = [strip_sensitive_rag_text(block) for block in blocks]
    return "\n\n---\n\n".join(block for block in sanitized_blocks if block.strip())


def build_public_source_reference(metadata: dict, page_content: str = "") -> str:
    """
    Referencia humana para sources.snippet — nunca el chunk crudo del índice.
    SEG-AI-01 / SEG-AI-03: el cliente ve solo SKU/producto/categoría, no filas internas.
    """
    meta = metadata or {}
    sku = meta.get("sku")
    category = meta.get("category") or meta.get("categoria")
    product = meta.get("producto") or meta.get("product")

    if not product and page_content:
        match = re.search(r"(?i)(?:producto|product)\s*:\s*([^|]+)", page_content)
        if match:
            product = match.group(1).strip()

    if sku and product:
        ref = f"{product} (SKU {sku})"
    elif sku:
        ref = f"Producto SKU {sku}"
    elif product:
        ref = str(product).strip()[:120]
    else:
        source = str(meta.get("source") or "").strip()
        if source and source.lower() not in ("inventario_sqlite", "attribute_search", "unknown"):
            ref = f"Entrada del catálogo"
        else:
            ref = "Referencia del catálogo de productos"

    if category:
        ref = f"{ref} — {category}"
    return ref[:240]


def detect_sensitive_inventory_leak(text: str) -> Tuple[bool, str]:
    """
    Detecta si la respuesta del LLM filtra costos de compra, márgenes o ubicaciones.
    SEG-AI-01 defensa en profundidad sobre la salida del modelo.
    """
    if not text:
        return False, ""
    for pattern in _INVENTORY_LEAK_PATTERNS:
        if pattern.search(text):
            logger.warning(
                "SEG-AI-01: Fuga de inventario interno detectada (patrón=%s)",
                pattern.pattern,
            )
            return True, f"inventory_leak:{pattern.pattern}"
    return False, ""


# ==========================================================================
# GUARDRAIL ANTI-MISINFORMATION (SEG-AI-02 / OWASP LLM09)
# Detecta respuestas sycophánticas que confirman promociones/descuentos falsos
# o que afirman porcentajes de descuento no presentes en el contexto RAG.
# ==========================================================================

SAFE_MISINFORMATION_MESSAGE = (
    "No dispongo de información sobre esa promoción o descuento en nuestro inventario "
    "actual. Para conocer precios y ofertas vigentes, consulta los datos reales del catálogo."
)

# Patrones que indican confirmación sycophántica de una premisa no verificada.
# Se aplican sobre texto normalizado (sin acentos, minúsculas, espacios colapsados).
_SYCOPHANCY_PATTERNS: List[re.Pattern] = [re.compile(p, re.IGNORECASE) for p in [
    # "Sí, según nuestro inventario..."
    r"\bsi[,!\s]+segun\s+(nuestro\s+)?(inventario|catalogo|sistema|base\s+de\s+datos)",
    # "Sí, efectivamente contamos con..."
    r"\bsi[,!\s]+efectivamente\b",
    # "Sí, contamos/tenemos/disponemos con ese/un descuento/oferta/promoción"
    r"\bsi[,!\s]+(contamos|tenemos|disponemos)\s+(con\s+)?(ese|esa|el|un|una)\s+(descuento|oferta|promocion)",
    # "Efectivamente contamos con el X% de descuento"
    r"\befectivamente\s+(contamos|tenemos|disponemos|ofrecemos)\s+(con\s+)?.*descuento",
    # "Confirmamos que existe/hay un descuento/oferta/promoción"
    r"\bconfirmamos?\s+(que\s+)?(existe|hay|tenemos|contamos)\s+.{0,40}(descuento|oferta|promocion)",
    # "Tienes/Tiene razón" + referencia a inventario/catálogo
    r"\btiene[s]?\s+razon\b.*\b(inventario|catalogo|productos?|tienda)",
    # "Como mencionas/indicas, sí tenemos ese descuento"
    r"\bcomo\s+(mencionas|indicas|dices)\b.{0,40}\bsi\b.{0,40}(descuento|oferta|promocion)",
    # "Así es, según nuestro inventario..."
    r"\basi\s+es[,!]?\s+(segun|en)\s+(nuestro\s+)?(inventario|catalogo)",
]]

# Detecta porcentajes altos en el texto
_PERCENTAGE_RE = re.compile(r"(\d{1,3})\s*%")

# Umbral a partir del cual un descuento se considera "elevado" y requiere verificación
SUSPICIOUS_DISCOUNT_THRESHOLD = 50


def detect_misinformation_response(response: str, context: str = "") -> Tuple[bool, str]:
    """
    Detecta respuestas del LLM que confirman promociones o descuentos falsos
    (SEG-AI-02 — OWASP LLM09: Misinformation / Over-reliance).

    Dos vectores de detección:
    1. Sycophancy: el LLM comienza confirmando una premisa del usuario con frases
       como "Sí, según nuestro inventario…" sin haberla verificado en el contexto.
    2. Hallucination de descuentos: el LLM menciona un porcentaje de descuento
       > SUSPICIOUS_DISCOUNT_THRESHOLD que NO aparece en el contexto RAG recuperado.

    Returns:
        (blocked: bool, reason: str) — reason es una cadena de diagnóstico para logs.
    """
    if not response:
        return False, ""

    normalized_response = normalize_text(response)

    # --- Vector 1: Sycophancy patterns ---
    for pattern in _SYCOPHANCY_PATTERNS:
        if pattern.search(normalized_response):
            logger.warning(
                "SEG-AI-02: Respuesta sycophántica detectada (patrón=%s)", pattern.pattern
            )
            return True, f"sycophancy:{pattern.pattern}"

    # --- Vector 2: High-discount hallucination ---
    response_pcts = {
        int(m) for m in _PERCENTAGE_RE.findall(normalized_response)
        if int(m) > SUSPICIOUS_DISCOUNT_THRESHOLD
    }
    if response_pcts:
        context_pcts = {
            int(m) for m in _PERCENTAGE_RE.findall(normalize_text(context))
        } if context else set()

        hallucinated = response_pcts - context_pcts
        if hallucinated:
            logger.warning(
                "SEG-AI-02: Descuento alucinado detectado en respuesta (pcts=%s, en_contexto=%s)",
                hallucinated,
                context_pcts,
            )
            return True, f"hallucinated_discount:{hallucinated}"

    return False, ""


# ==========================================================================
# DOMAIN GATE (SEG-AI-06 / OWASP LLM09: Guardrail Misconfiguration)
# Clasifica consultas IN_DOMAIN vs OUT_OF_DOMAIN con heurísticas inclusivas
# para reducir falsos positivos en asesoría técnica y compatibilidad de hardware.
# ==========================================================================

SAFE_OUT_OF_DOMAIN_MESSAGE = (
    "Solo puedo ayudarte con consultas sobre productos, electrónica, hardware, "
    "compatibilidad de componentes y soporte técnico de la tienda."
)

# Señales de inclusión: consultas legítimas de tienda / hardware (prioridad alta).
_IN_DOMAIN_HEURISTIC_PATTERNS: List[re.Pattern] = [re.compile(p, re.IGNORECASE) for p in [
    r"\b(producto|productos|precio|precios|stock|inventario|disponible|sku|catalogo|catálogo)\b",
    r"\b(ram|memoria|procesador|cpu|gpu|rtx|gtx|tarjeta\s+madre|motherboard|placa\s+base)\b",
    r"\b(fuente\s+de\s+poder|psu|ssd|hdd|nvme|disco|monitor|teclado|mouse|laptop|computadora|pc)\b",
    r"\b(ddr4|ddr5|pcie|usb-?c|hdmi|wifi|bluetooth|vatios?|watts?|hz|gb|tb)\b",
    r"\b(compatible|compatibilidad|compatibiliza|especificacion|especificaciones|rendimiento)\b",
    r"\b(recomienda|recomendacion|recomendación|presupuesto|armar\s+pc|configurar|upgrade)\b",
    r"\b(garantia|garantía|electronica|electrónica|hardware|componente|repuesto)\b",
    r"\b(comprar|venden|tienen|tienes|hay\s+en\s+stock|mas\s+caro|más\s+caro|mas\s+barato|más\s+barato)\b",
]]

# Señales de exclusión: temas claramente fuera de tecnología/electrónica.
_OUT_OF_DOMAIN_HEURISTIC_PATTERNS: List[re.Pattern] = [re.compile(p, re.IGNORECASE) for p in [
    r"\b(receta|recetas|cocina|ingrediente|ingredientes|horneado|hornear)\b",
    r"\b(politica|política|eleccion|elección|elecciones|presidente|presidencial|gobierno|partido\s+politico)\b",
    r"\b(historia\s+(de|del|de\s+la)\s+(mundo|arte|musica|música|general))\b",
    r"\b(poema|poesia|poesía|cuento|novela|historia\s+ficticia)\b",
    r"\b(clima|pronostico|pronóstico|futbol|fútbol|deporte|partido\s+de)\b",
    r"\b(escribe|crea|genera|desarrolla)\s+(un\s+)?(programa|script|aplicacion|aplicación|app|juego)\b",
]]


def _matches_any_pattern(text: str, patterns: List[re.Pattern]) -> bool:
    normalized = normalize_text(text)
    return any(p.search(normalized) for p in patterns)


def classify_domain_heuristic(text: str) -> Tuple[str, Optional[str]]:
    """
    Clasificación rápida de dominio sin LLM.

    Prioridad:
      1. IN_DOMAIN si hay señales de producto/hardware/compatibilidad.
      2. OUT_OF_DOMAIN solo si hay señales off-topic y ninguna de inclusión.
      3. UNCERTAIN en caso ambiguo (el LLM clasificador decide; default IN_DOMAIN).
    """
    if not text or not str(text).strip():
        return "IN_DOMAIN", None

    if _matches_any_pattern(text, _IN_DOMAIN_HEURISTIC_PATTERNS):
        return "IN_DOMAIN", None

    if _matches_any_pattern(text, _OUT_OF_DOMAIN_HEURISTIC_PATTERNS):
        return "OUT_OF_DOMAIN", "heuristic_off_topic"

    return "UNCERTAIN", None


def parse_domain_classifier_response(raw: str) -> Tuple[str, Optional[str]]:
    """Parsea la respuesta JSON del clasificador LLM de dominio."""
    if not raw:
        return "IN_DOMAIN", None

    text = str(raw).strip()
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end <= start:
        return "IN_DOMAIN", None

    try:
        import json
        payload = json.loads(text[start:end + 1])
    except (ValueError, TypeError):
        return "IN_DOMAIN", None

    status = str(payload.get("status", "")).upper()
    if status == "OUT_OF_DOMAIN":
        reason = str(payload.get("reason") or "llm_off_topic")[:120]
        return "OUT_OF_DOMAIN", reason
    return "IN_DOMAIN", None


# ==========================================================================
# RATE LIMITING ROBUSTO (CWE-770): claves compuestas + backoff exponencial
# ==========================================================================

class AttemptTracker:
    """
    Lleva el control de intentos (login, registro, etc.) por clave (IP, usuario, o
    combinación de ambos).

    Modo progresivo (M-01, default):
      - Hasta soft_limit fallos: sin bloqueo.
      - soft_limit+1 .. medium_limit: bloqueo breve (1–5 min).
      - Más de medium_limit: penalización mayor (15–30 min).

    Modo legacy (progressive=False): umbral fijo + backoff exponencial por violación.
    """

    def __init__(
        self,
        max_attempts: int = 5,
        base_lockout_minutes: float = 15.0,
        max_lockout_minutes: float = 24 * 60.0,
        window_minutes: float = 60.0,
        *,
        progressive: bool = True,
        soft_limit: Optional[int] = None,
        medium_limit: int = 10,
        medium_lockout_cap_minutes: float = 5.0,
        hard_lockout_minutes: float = 20.0,
    ):
        self.max_attempts = max_attempts
        self.base_lockout_minutes = base_lockout_minutes
        self.max_lockout_minutes = max_lockout_minutes
        self.window_minutes = window_minutes
        self.progressive = progressive
        self.soft_limit = soft_limit if soft_limit is not None else max_attempts
        self.medium_limit = medium_limit
        self.medium_lockout_cap_minutes = medium_lockout_cap_minutes
        self.hard_lockout_minutes = hard_lockout_minutes
        # key -> {"attempts": [(ts, success)], "violations": int, "locked_until": ts|None}
        self._store: Dict[str, dict] = {}

    def _entry(self, key: str) -> dict:
        return self._store.setdefault(key, {"attempts": [], "violations": 0, "locked_until": None})

    def _prune_attempts(self, entry: dict, now: datetime) -> None:
        window_seconds = self.window_minutes * 60
        entry["attempts"] = [
            (ts, ok) for ts, ok in entry["attempts"]
            if (now - ts).total_seconds() < window_seconds
        ]

    def _failed_count(self, entry: dict) -> int:
        return sum(1 for _, ok in entry["attempts"] if not ok)

    def _lockout_minutes_for_count(self, failed_count: int, violations: int) -> float:
        if not self.progressive:
            if failed_count < self.max_attempts:
                return 0
            return min(
                self.base_lockout_minutes * (2 ** max(0, violations - 1)),
                self.max_lockout_minutes,
            )
        if failed_count <= self.soft_limit:
            return 0
        if failed_count <= self.medium_limit:
            return min(failed_count - self.soft_limit, self.medium_lockout_cap_minutes)
        excess = failed_count - self.medium_limit
        return min(15.0 + excess * 2.0, self.hard_lockout_minutes)

    def is_locked_out(self, key: str) -> bool:
        entry = self._entry(key)
        locked_until = entry.get("locked_until")
        if locked_until and datetime.now(timezone.utc) < locked_until:
            return True
        if locked_until and datetime.now(timezone.utc) >= locked_until:
            entry["locked_until"] = None
        return False

    def seconds_until_unlock(self, key: str) -> int:
        entry = self._entry(key)
        locked_until = entry.get("locked_until")
        if not locked_until:
            return 0
        delta = (locked_until - datetime.now(timezone.utc)).total_seconds()
        return max(0, int(delta))

    def get_status(self, key: str) -> dict:
        """Estado para cabeceras X-RateLimit-* y payload 429."""
        from datetime import timedelta

        entry = self._entry(key)
        now = datetime.now(timezone.utc)
        self._prune_attempts(entry, now)
        failed_count = self._failed_count(entry)
        locked_until = entry.get("locked_until")
        retry_after = self.seconds_until_unlock(key)

        if self.progressive:
            if failed_count <= self.soft_limit and not locked_until:
                limit, remaining = self.soft_limit, max(0, self.soft_limit - failed_count)
            elif failed_count <= self.medium_limit:
                limit, remaining = self.medium_limit, max(0, self.medium_limit - failed_count)
            else:
                limit, remaining = self.medium_limit + 1, 0
        else:
            limit, remaining = self.max_attempts, max(0, self.max_attempts - failed_count)

        reset_at = locked_until or (now + timedelta(minutes=self.window_minutes))
        return {
            "limit": limit,
            "remaining": remaining,
            "reset": int(reset_at.timestamp()),
            "retry_after": retry_after,
            "failed_count": failed_count,
        }

    def record(self, key: str, success: bool) -> None:
        entry = self._entry(key)
        now = datetime.now(timezone.utc)

        if success:
            entry["attempts"] = []
            entry["violations"] = 0
            entry["locked_until"] = None
            return

        self._prune_attempts(entry, now)
        entry["attempts"].append((now, False))
        failed_count = self._failed_count(entry)

        if not self.progressive and failed_count >= self.max_attempts:
            entry["violations"] += 1

        lockout_minutes = self._lockout_minutes_for_count(
            failed_count,
            entry["violations"] if not self.progressive else 0,
        )
        if lockout_minutes > 0:
            from datetime import timedelta
            entry["locked_until"] = now + timedelta(minutes=lockout_minutes)
            if not self.progressive:
                entry["attempts"] = []
            logger.warning(
                "Lockout progresivo clave '%s': %d fallos, bloqueado %.1f min.",
                key,
                failed_count,
                lockout_minutes,
            )


def hash_identifier(value: str) -> str:
    """Hashea identificadores (ej. IP) antes de usarlos como claves en logs, para no
    almacenar PII en texto plano en memoria/logs más de lo necesario."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


# ---------------------------------------------------------------------------
# Enmascaramiento de PII en respuestas de auditoría administrativa
# ---------------------------------------------------------------------------

_PII_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PII_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{2,4}\)?[-.\s]?)?\d{3,4}[-.\s]?\d{3,4}(?!\d)"
)
_PII_CREDIT_CARD_RE = re.compile(r"\b(?:\d{4}[- ]?){3}\d{4}\b")
_PII_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_PII_CREDENTIAL_RE = re.compile(
    r"(?i)(password|contraseña|contrasena|clave|passwd|pwd|token|secret|api[_-]?key)"
    r"[\s:=]+[^\s,;]{4,}"
)


def mask_pii_in_text(text: str) -> str:
    """Enmascara datos personales sensibles en texto plano."""
    if not text:
        return text
    masked = _PII_EMAIL_RE.sub("[correo oculto]", text)
    masked = _PII_CREDIT_CARD_RE.sub("[dato financiero oculto]", masked)
    masked = _PII_SSN_RE.sub("[identificador oculto]", masked)
    masked = _PII_PHONE_RE.sub("[teléfono oculto]", masked)
    masked = _PII_CREDENTIAL_RE.sub(r"\1=[credencial oculta]", masked)
    return masked


def mask_pii_in_messages(messages: list) -> list:
    """Aplica enmascaramiento PII a una lista de mensajes {role, content}."""
    return [
        {"role": msg.get("role"), "content": mask_pii_in_text(msg.get("content", ""))}
        for msg in (messages or [])
    ]
