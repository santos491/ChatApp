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
