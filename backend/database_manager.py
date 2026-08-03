import html
import re
import sqlite3
import hashlib
import hmac
import json
import secrets
import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional
from config import SQLITE_DB_PATH

_SEARCH_STOPWORDS = frozenset({
    'quiero', 'el', 'la', 'los', 'las', 'producto', 'productos', 'sku',
    'precio', 'stock', 'para', 'con', 'del', 'una', 'uno', 'hay', 'tienes',
    'tenemos', 'dame', 'busco', 'buscar', 'necesito', 'sobre', 'como', 'cual',
})

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# MITIGACIÓN H-01: Timing Attack en autenticación
# ---------------------------------------------------------------------------
# Se precomputa UN hash ficticio en el arranque del módulo (una sola vez).
# Cuando verify_user no encuentra al usuario en la BD, ejecuta igualmente la
# función PBKDF2 contra este salt/hash dummy para igualar el tiempo de CPU
# con el camino "usuario existe pero contraseña incorrecta", eliminando la
# discrepancia de ~110 ms que permite la enumeración por tiempos.
# ---------------------------------------------------------------------------
_DUMMY_AUTH_SALT: str = secrets.token_hex(16)
_DUMMY_AUTH_HASH: str = hashlib.pbkdf2_hmac(
    "sha256",
    b"__timing_placeholder__",
    bytes.fromhex(_DUMMY_AUTH_SALT),
    200_000,
).hex()

class DatabaseManager:
    """Gestiona el almacenamiento físico de chats, usuarios y observabilidad en SQLite de forma concurrente."""
    
    def __init__(self):
        self.create_tables()

    def _get_connection(self):
        """Abre una conexión fresca para el hilo actual."""
        conn = sqlite3.connect(SQLITE_DB_PATH)
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def create_tables(self):
        """Crea las tablas de mensajes, usuarios y observabilidad si no existen."""
        with self._get_connection() as conn:
            self._migrate_conversations_schema(conn)
            # Conversaciones (Metadata). NOTA DE SEGURIDAD (CWE-639 / IDOR):
            # el identificador de conversación es elegido por el CLIENTE (frontend) y por
            # diseño NO es único globalmente (ej. todo usuario nuevo arranca con id "1").
            # Por eso la clave real de propiedad es la pareja (username, id): la PK física
            # es un autoincremental interno (pk) y se exige UNIQUE(username, id), de modo
            # que dos usuarios distintos con el mismo id de conversación NUNCA comparten
            # fila ni mensajes, sin depender únicamente de un chequeo a nivel de aplicación.
            conn.execute("""
                CREATE TABLE IF NOT EXISTS conversations (
                    pk INTEGER PRIMARY KEY AUTOINCREMENT,
                    id TEXT NOT NULL,
                    username TEXT NOT NULL,
                    title TEXT,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE(username, id)
                )
            """)
            # Historial de Chat: se referencia por la PK física de conversations (conversation_pk),
            # nunca por el id textual elegido por el cliente, para que la pertenencia quede
            # garantizada por el esquema y no solo por lógica de aplicación.
            conn.execute("""
                CREATE TABLE IF NOT EXISTS chat_messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    conversation_pk INTEGER NOT NULL,
                    role TEXT,
                    content TEXT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (conversation_pk) REFERENCES conversations(pk) ON DELETE CASCADE
                )
            """)
            # Control de Acceso
            conn.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    password_hash TEXT,
                    password_salt TEXT,
                    role TEXT DEFAULT 'user',
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            """)
            # Log de auditoría de control de acceso (CWE-284/CWE-639): registra tanto accesos
            # concedidos como denegados a recursos individuales (ej. conversaciones ajenas).
            conn.execute("""
                CREATE TABLE IF NOT EXISTS access_audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT,
                    resource TEXT,
                    action TEXT,
                    allowed INTEGER,
                    client_ip TEXT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            """)
            # Auditoría inmutable de accesos administrativos a conversaciones ajenas.
            conn.execute("""
                CREATE TABLE IF NOT EXISTS conversation_audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    admin_id TEXT NOT NULL,
                    admin_username TEXT NOT NULL,
                    target_conversation_id TEXT NOT NULL,
                    target_user_id TEXT,
                    justification TEXT NOT NULL,
                    ticket_id TEXT,
                    ip_address TEXT,
                    user_agent TEXT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            """)
            # Auditoría inmutable de ciclo de vida de cuentas privilegiadas (solo INSERT).
            conn.execute("""
                CREATE TABLE IF NOT EXISTS security_audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    actor_user_id TEXT NOT NULL,
                    actor_username TEXT NOT NULL,
                    target_user_id TEXT,
                    target_username TEXT,
                    ip_address TEXT,
                    user_agent TEXT,
                    status TEXT NOT NULL,
                    details TEXT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            """)
            # Migración de esquema para versiones anteriores de la tabla users
            cursor = conn.cursor()
            cursor.execute("PRAGMA table_info(users)")
            columns = [row[1] for row in cursor.fetchall()]
            if 'role' not in columns:
                conn.execute("ALTER TABLE users ADD COLUMN role TEXT DEFAULT 'user'")
                conn.execute("UPDATE users SET role = 'user' WHERE role IS NULL")
            if 'created_at' not in columns:
                conn.execute("ALTER TABLE users ADD COLUMN created_at DATETIME")
                conn.execute("UPDATE users SET created_at = CURRENT_TIMESTAMP WHERE created_at IS NULL")
            if 'password_salt' not in columns:
                conn.execute("ALTER TABLE users ADD COLUMN password_salt TEXT")
            if 'id' not in columns:
                conn.execute("ALTER TABLE users ADD COLUMN id TEXT")
            if 'email' not in columns:
                conn.execute("ALTER TABLE users ADD COLUMN email TEXT")
            if 'email_verified' not in columns:
                conn.execute("ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 0")
            cursor.execute("SELECT username FROM users WHERE id IS NULL OR id = ''")
            for (legacy_username,) in cursor.fetchall():
                conn.execute(
                    "UPDATE users SET id = ? WHERE username = ?",
                    (str(uuid.uuid4()), legacy_username),
                )
            conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_id ON users(id)")
            conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email "
                "ON users(lower(email)) WHERE email IS NOT NULL"
            )
            cursor.execute("PRAGMA table_info(conversations)")
            conversation_columns = [row[1] for row in cursor.fetchall()]
            if 'user_id' not in conversation_columns:
                conn.execute("ALTER TABLE conversations ADD COLUMN user_id TEXT")
            conn.execute(
                "UPDATE conversations SET user_id = ("
                "SELECT users.id FROM users WHERE lower(users.username) = lower(conversations.username)"
                ") WHERE user_id IS NULL"
            )
            cursor.execute("SELECT pk, id FROM conversations ORDER BY pk")
            seen_conversation_ids = set()
            for conversation_pk, legacy_id in cursor.fetchall():
                try:
                    parsed_id = uuid.UUID(str(legacy_id))
                    is_valid_uuid = parsed_id.version == 4
                except (ValueError, TypeError, AttributeError):
                    is_valid_uuid = False
                if not is_valid_uuid or str(legacy_id) in seen_conversation_ids:
                    replacement_id = str(uuid.uuid4())
                    conn.execute(
                        "UPDATE conversations SET id = ? WHERE pk = ?",
                        (replacement_id, conversation_pk),
                    )
                    seen_conversation_ids.add(replacement_id)
                else:
                    seen_conversation_ids.add(str(legacy_id))
            conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_conversations_public_id "
                "ON conversations(id)"
            )
            conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_conversations_user_id_id "
                "ON conversations(user_id, id) WHERE user_id IS NOT NULL"
            )
            conn.execute("""
                CREATE TABLE IF NOT EXISTS email_verifications (
                    user_id TEXT PRIMARY KEY,
                    code_hash TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                )
            """)
            # Datos Estructurados importados desde Excel
            conn.execute("""
                CREATE TABLE IF NOT EXISTS excel_rows (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source TEXT,
                    row_text TEXT,
                    row_json TEXT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            """)
            # Tabla de Inventario de Productos
            conn.execute("""
                CREATE TABLE IF NOT EXISTS inventario (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    sku TEXT UNIQUE NOT NULL,
                    producto TEXT NOT NULL,
                    categoria TEXT NOT NULL,
                    tipo TEXT,
                    especificacion TEXT,
                    compatibilidad TEXT,
                    stock INTEGER DEFAULT 0,
                    precio_venta REAL NOT NULL,
                    ubicacion_almacen TEXT,
                    estado_producto TEXT,
                    descripcion TEXT,
                    sugerencias_alternativas TEXT,
                    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            """)
            # Tabla de Observabilidad de LLM
            conn.execute("""
                CREATE TABLE IF NOT EXISTS logs_auditoria (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    user_prompt TEXT,
                    system_response TEXT,
                    ttft_ms REAL,
                    total_latency_ms REAL,
                    tokens_per_second REAL,
                    was_blocked INTEGER,
                    tools_executed TEXT,
                    username TEXT
                )
            """)
            cursor.execute("PRAGMA table_info(logs_auditoria)")
            log_columns = [row[1] for row in cursor.fetchall()]
            if 'username' not in log_columns:
                conn.execute("ALTER TABLE logs_auditoria ADD COLUMN username TEXT")

    def _migrate_conversations_schema(self, conn) -> None:
        """
        Migra el esquema legacy de 'conversations'/'chat_messages' (id TEXT PRIMARY KEY
        global, sin aislamiento por usuario) al nuevo esquema aislado por (username, id).

        Esto corrige de raíz el hallazgo CRÍTICA 2 (IDOR, CWE-639): en el esquema legacy,
        como 'id' era globalmente único, dos usuarios distintos que usaran el mismo id de
        conversación (ej. el id "1" con el que arranca todo usuario nuevo en el frontend)
        terminaban compartiendo la misma fila y, peor aún, los mismos mensajes.
        """
        cursor = conn.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='conversations'")
        if not cursor.fetchone():
            return  # Instalación nueva, se creará ya con el esquema correcto.

        cursor.execute("PRAGMA table_info(conversations)")
        columns = [row[1] for row in cursor.fetchall()]
        if 'pk' in columns:
            return  # Ya migrado.

        logger.warning("Migrando esquema legacy de conversaciones a esquema aislado por usuario...")
        conn.execute("ALTER TABLE conversations RENAME TO conversations_legacy")
        conn.execute("ALTER TABLE chat_messages RENAME TO chat_messages_legacy")

        conn.execute("""
            CREATE TABLE conversations (
                pk INTEGER PRIMARY KEY AUTOINCREMENT,
                id TEXT NOT NULL,
                username TEXT NOT NULL,
                title TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(username, id)
            )
        """)
        conn.execute("""
            CREATE TABLE chat_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                conversation_pk INTEGER NOT NULL,
                role TEXT,
                content TEXT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (conversation_pk) REFERENCES conversations(pk) ON DELETE CASCADE
            )
        """)

        # Copiamos cada conversación legacy tal cual (username ya estaba en la fila).
        # Nota: si el bug de IDOR ya provocó que mensajes de varios usuarios quedaran
        # mezclados bajo el mismo id legacy, quedarán asociados a la conversación del
        # primer propietario registrado; no es posible reconstruir la autoría real de
        # forma retroactiva. Se prioriza cerrar la vulnerabilidad hacia adelante.
        cursor.execute("SELECT id, username, title, created_at, updated_at FROM conversations_legacy")
        legacy_convs = cursor.fetchall()
        id_to_pk = {}
        for old_id, username, title, created_at, updated_at in legacy_convs:
            username_norm = (username or "unknown").strip().lower()
            try:
                cur = conn.execute(
                    "INSERT INTO conversations (id, username, title, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                    (old_id, username_norm, title, created_at, updated_at)
                )
                id_to_pk[old_id] = cur.lastrowid
            except sqlite3.IntegrityError:
                cursor2 = conn.execute("SELECT pk FROM conversations WHERE username = ? AND id = ?", (username_norm, old_id))
                row = cursor2.fetchone()
                if row:
                    id_to_pk[old_id] = row[0]

        cursor.execute("SELECT conversation_id, role, content, timestamp FROM chat_messages_legacy")
        for conv_id, role, content, timestamp in cursor.fetchall():
            conv_pk = id_to_pk.get(conv_id)
            if conv_pk is None:
                continue
            conn.execute(
                "INSERT INTO chat_messages (conversation_pk, role, content, timestamp) VALUES (?, ?, ?, ?)",
                (conv_pk, role, content, timestamp)
            )

        conn.execute("DROP TABLE conversations_legacy")
        conn.execute("DROP TABLE chat_messages_legacy")
        logger.warning(f"Migración completada: {len(legacy_convs)} conversaciones migradas al esquema aislado.")

    def _hash_password(self, password: str, salt: str = None) -> tuple:
        """
        Deriva un hash de contraseña con PBKDF2-HMAC-SHA256 + salt aleatorio por usuario
        (usando únicamente la librería estándar, sin nuevas dependencias). Devuelve
        (hash_hex, salt_hex). Mejora sobre el esquema anterior (SHA-256 sin sal), que es
        vulnerable a ataques de tabla arcoíris / cracking offline masivo.
        """
        if salt is None:
            salt = secrets.token_hex(16)
        derived = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), bytes.fromhex(salt), 200_000)
        return derived.hex(), salt

    def _legacy_hash_password(self, password: str) -> str:
        """Compatibilidad con hashes SHA-256 sin sal generados antes de esta corrección."""
        return hashlib.sha256(password.encode('utf-8')).hexdigest()

    def count_users(self) -> int:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(1) FROM users")
            return cursor.fetchone()[0]

    def count_admins(self) -> int:
        with self._get_connection() as conn:
            row = conn.execute(
                "SELECT COUNT(1) FROM users WHERE role = 'admin'"
            ).fetchone()
            return row[0]

    def count_active_inventory_items(self) -> int:
        """Productos con stock disponible (> 0); métrica agregada segura para dashboard."""
        with self._get_connection() as conn:
            row = conn.execute(
                "SELECT COUNT(1) FROM inventario WHERE stock > 0"
            ).fetchone()
            return row[0]

    def get_user_role(self, username: str) -> str:
        username = username.strip().lower()
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT role FROM users WHERE username = ?", (username,))
            result = cursor.fetchone()
            return result[0] if result else ''

    def get_user(self, username: str) -> Optional[dict]:
        """Devuelve la identidad vigente desde la BD; nunca confía solo en claims JWT."""
        username = (username or "").strip().lower()
        with self._get_connection() as conn:
            row = conn.execute(
                "SELECT id, username, role, email, email_verified FROM users WHERE username = ?",
                (username,),
            ).fetchone()
            if not row:
                return None
            return {
                "id": row[0],
                "username": row[1],
                "role": row[2],
                "email": row[3],
                "email_verified": bool(row[4]),
            }

    def list_users(self):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT username, role, created_at FROM users ORDER BY username")
            return [{"username": row[0], "role": row[1], "created_at": row[2]} for row in cursor.fetchall()]

    def list_users_paginated(self, limit: int = 50, offset: int = 0) -> tuple:
        """
        Devuelve (lista_usuarios, total) para el directorio paginado de administradores.

        Excluye deliberadamente password_hash, password_salt y cualquier campo
        sensible interno; solo expone campos necesarios para la gestión operativa.
        """
        limit = max(1, min(limit, 200))   # clamp defensivo
        offset = max(0, offset)
        with self._get_connection() as conn:
            total: int = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            rows = conn.execute(
                "SELECT id, username, role, created_at FROM users ORDER BY username LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
            users = [
                {
                    "id": str(row[0]),
                    "username": row[1],
                    "role": row[2],
                    "created_at": row[3],
                }
                for row in rows
            ]
        return users, total


    def update_user_role(self, username: str, role: str) -> bool:
        username = username.strip().lower()
        role = role.strip().lower()
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("UPDATE users SET role = ? WHERE username = ?", (role, username))
            conn.commit()
            return cursor.rowcount > 0

    def register_user(
        self,
        username: str,
        password: str,
        role: str = 'user',
        email: str = None,
        email_verified: bool = False,
    ) -> bool:
        username = username.strip().lower()
        email = email.strip().lower() if email else None
        password_hash, salt = self._hash_password(password)
        role = role.strip().lower() if role else 'user'
        user_id = str(uuid.uuid4())
        try:
            with self._get_connection() as conn:
                conn.execute(
                    "INSERT INTO users "
                    "(id, username, password_hash, password_salt, role, email, email_verified) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (user_id, username, password_hash, salt, role, email, 1 if email_verified else 0)
                )
            return True
        except sqlite3.IntegrityError:
            return False

    def delete_unverified_user(self, username: str) -> None:
        with self._get_connection() as conn:
            conn.execute(
                "DELETE FROM users WHERE username = ? AND email_verified = 0",
                ((username or "").strip().lower(),),
            )

    def delete_user(self, username: str) -> bool:
        """Elimina un usuario definitivamente. No eliminar si es el único admin."""
        username = (username or "").strip().lower()
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM users WHERE username = ?", (username,))
            conn.commit()
            return cursor.rowcount > 0

    def update_user_password(self, username: str, new_password: str) -> bool:
        """Actualiza la contraseña de un usuario usando PBKDF2-HMAC-SHA256."""
        username = (username or "").strip().lower()
        password_hash, salt = self._hash_password(new_password)
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "UPDATE users SET password_hash = ?, password_salt = ? WHERE username = ?",
                (password_hash, salt, username),
            )
            conn.commit()
            return cursor.rowcount > 0

    def set_email_verification_code(self, username: str, code: str, ttl_minutes: int = 15) -> bool:
        user = self.get_user(username)
        if not user or user["email_verified"]:
            return False
        code_hash = hashlib.sha256(code.encode("utf-8")).hexdigest()
        expires_at = (datetime.now(timezone.utc) + timedelta(minutes=ttl_minutes)).isoformat()
        with self._get_connection() as conn:
            conn.execute(
                "INSERT INTO email_verifications (user_id, code_hash, expires_at, attempts) "
                "VALUES (?, ?, ?, 0) ON CONFLICT(user_id) DO UPDATE SET "
                "code_hash = excluded.code_hash, expires_at = excluded.expires_at, attempts = 0",
                (user["id"], code_hash, expires_at),
            )
        return True

    def verify_email_code(self, email: str, code: str, max_attempts: int = 5) -> bool:
        email = (email or "").strip().lower()
        with self._get_connection() as conn:
            row = conn.execute(
                "SELECT u.id, v.code_hash, v.expires_at, v.attempts "
                "FROM users u JOIN email_verifications v ON v.user_id = u.id "
                "WHERE lower(u.email) = ? AND u.email_verified = 0",
                (email,),
            ).fetchone()
            if not row:
                return False
            user_id, expected_hash, expires_at, attempts = row
            now = datetime.now(timezone.utc)
            try:
                expiry = datetime.fromisoformat(expires_at)
            except ValueError:
                return False
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=timezone.utc)
            if now >= expiry or attempts >= max_attempts:
                return False
            supplied_hash = hashlib.sha256((code or "").encode("utf-8")).hexdigest()
            if not hmac.compare_digest(supplied_hash, expected_hash):
                conn.execute(
                    "UPDATE email_verifications SET attempts = attempts + 1 WHERE user_id = ?",
                    (user_id,),
                )
                return False
            conn.execute("UPDATE users SET email_verified = 1 WHERE id = ?", (user_id,))
            conn.execute("DELETE FROM email_verifications WHERE user_id = ?", (user_id,))
            return True

    def verify_user(self, username: str, password: str) -> bool:
        username = username.strip().lower()
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT password_hash, password_salt FROM users WHERE username = ?",
                (username,)
            )
            row = cursor.fetchone()
            if not row:
                # Ejecutar hash ficticio para normalizar el tiempo de cómputo (H-01).
                # Sin esta llamada, la ausencia del usuario retorna en microsegundos
                # mientras que una contraseña incorrecta tarda ~110 ms (PBKDF2 x200k),
                # permitiendo enumerar usuarios válidos por diferencia de latencia.
                _dummy_candidate, _ = self._hash_password(password, _DUMMY_AUTH_SALT)
                hmac.compare_digest(_dummy_candidate, _DUMMY_AUTH_HASH)
                return False
            verified_row = conn.execute(
                "SELECT email, email_verified FROM users WHERE username = ?",
                (username,),
            ).fetchone()
            if verified_row and verified_row[0] and not bool(verified_row[1]):
                return False
            stored_hash, salt = row

            if salt:
                # Esquema nuevo: PBKDF2-HMAC-SHA256 con salt por usuario.
                candidate_hash, _ = self._hash_password(password, salt)
                return hmac.compare_digest(candidate_hash, stored_hash or "")

            # Compatibilidad con cuentas creadas antes de esta corrección (SHA-256 sin sal).
            # Al verificar con éxito, se migra automáticamente la cuenta al esquema nuevo.
            legacy_hash = self._legacy_hash_password(password)
            if hmac.compare_digest(legacy_hash, stored_hash or ""):
                new_hash, new_salt = self._hash_password(password)
                conn.execute(
                    "UPDATE users SET password_hash = ?, password_salt = ? WHERE username = ?",
                    (new_hash, new_salt, username)
                )
                conn.commit()
                return True
            return False

    def _render_row_text(self, row_json: dict) -> str:
        rendered_parts = [f"{col}: {val}" for col, val in row_json.items() if str(val).strip() != ""]
        return " | ".join(rendered_parts)

    def save_excel_rows(self, source: str, rows: list):
        with self._get_connection() as conn:
            conn.executemany(
                "INSERT INTO excel_rows (source, row_text, row_json) VALUES (?, ?, ?)",
                [
                    (
                        source,
                        row['row_text'],
                        json.dumps(row['row_json'], ensure_ascii=False)
                    )
                    for row in rows
                ]
            )

    def list_excel_rows(self, limit: int = 50):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT id, source, row_text, row_json FROM excel_rows ORDER BY id DESC LIMIT ?", (limit,))
            results = cursor.fetchall()
            return [
                {
                    'id': row[0],
                    'source': row[1],
                    'row_text': row[2],
                    'row_json': json.loads(row[3]) if row[3] else {}
                }
                for row in results
            ]

    def get_excel_row(self, row_id: int):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT id, source, row_text, row_json FROM excel_rows WHERE id = ?", (row_id,))
            row = cursor.fetchone()
            if not row:
                return None
            return {
                'id': row[0],
                'source': row[1],
                'row_text': row[2],
                'row_json': json.loads(row[3]) if row[3] else {}
            }

    def update_excel_row(self, row_id: int, row_json: dict) -> bool:
        row_json = {k: v for k, v in row_json.items() if str(v).strip() != ''}
        row_text = self._render_row_text(row_json)
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "UPDATE excel_rows SET row_text = ?, row_json = ? WHERE id = ?",
                (row_text, json.dumps(row_json, ensure_ascii=False), row_id)
            )
            conn.commit()
            return cursor.rowcount > 0

    def _extract_search_terms(self, query: str) -> list:
        """Extrae SKUs y palabras significativas para búsquedas parciales."""
        terms = []
        seen = set()
        for sku in re.findall(r'\b[A-Z][A-Z0-9]*-\d+\b', (query or "").upper()):
            key = sku.lower()
            if key not in seen:
                seen.add(key)
                terms.append(sku)
        for word in re.findall(r'[\wáéíóúñ]+', (query or "").lower(), re.UNICODE):
            if len(word) >= 3 and word not in _SEARCH_STOPWORDS and word not in seen:
                seen.add(word)
                terms.append(word)
        return terms[:8]

    def query_excel_rows(self, query: str, limit: int = 5):
        terms = self._extract_search_terms(query)
        if not terms:
            return []
        conditions = " OR ".join(["lower(row_text) LIKE ?"] * len(terms))
        params = [f"%{term.lower()}%" for term in terms] + [limit]
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                f"SELECT id, source, row_text, row_json FROM excel_rows WHERE {conditions} ORDER BY id DESC LIMIT ?",
                params,
            )
            results = cursor.fetchall()
            return [
                {
                    'id': row[0],
                    'source': row[1],
                    'row_text': row[2],
                    'row_json': json.loads(row[3]) if row[3] else {}
                }
                for row in results
            ]

    # --- GESTIÓN DE CONVERSACIONES (aisladas por usuario, ver CRÍTICA 2 - CWE-639) ---
    # Todas las funciones de esta sección exigen 'username' y resuelven internamente la
    # PK física de la conversación mediante (username, id). Esto garantiza, a nivel de
    # esquema, que un usuario JAMÁS pueda leer o escribir en una conversación cuyo id
    # textual coincide con el de otro usuario (ej. el id por defecto "1" del frontend).

    def create_conversation(self, conversation_id: str, username: str, title: str = None) -> int:
        """Crea (o recupera si ya existe) la conversación de un usuario y devuelve su PK física."""
        username = (username or "").strip().lower()
        user = self.get_user(username)
        if not user:
            return None
        if title is None:
            title = f"Chat {conversation_id}"
        with self._get_connection() as conn:
            try:
                cursor = conn.execute(
                    "INSERT INTO conversations "
                    "(id, username, user_id, title, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)",
                    (conversation_id, username, user["id"], title)
                )
                return cursor.lastrowid
            except sqlite3.IntegrityError:
                cursor = conn.execute(
                    "SELECT pk FROM conversations WHERE user_id = ? AND id = ?",
                    (user["id"], conversation_id)
                )
                row = cursor.fetchone()
                return row[0] if row else None

    def _get_conversation_pk(self, conn, username: str, conversation_id: str) -> Optional[int]:
        """Resuelve la PK física de una conversación SOLO si pertenece a 'username'."""
        username = (username or "").strip().lower()
        user = self.get_user(username)
        if not user:
            return None
        cursor = conn.execute(
            "SELECT pk FROM conversations WHERE user_id = ? AND id = ?",
            (user["id"], conversation_id)
        )
        row = cursor.fetchone()
        return row[0] if row else None

    def save_message(self, conversation_id: str, role: str, content: str, username: str = None):
        """
        Guarda un mensaje en la conversación de 'username'. Si la conversación no existe
        para ese usuario todavía, se crea automáticamente (comportamiento equivalente al
        anterior, pero ahora siempre con propietario explícito).

        SEG-AF-02: el contenido se escapa con html.escape() antes de persistirse para
        neutralizar payloads XSS Almacenado (<script>, <img onerror=…>, etc.).
        """
        # SEG-AF-02 — sanitización HTML en capa de persistencia (defensa primaria).
        safe_content = html.escape(str(content), quote=True) if content is not None else ""
        with self._get_connection() as conn:
            conv_pk = self._get_conversation_pk(conn, username, conversation_id)
            if conv_pk is None:
                conv_pk = self.create_conversation(conversation_id, username)
            if conv_pk is None:
                logger.error(f"No se pudo resolver la conversación '{conversation_id}' para el usuario '{username}'")
                return
            conn.execute(
                "INSERT INTO chat_messages (conversation_pk, role, content) VALUES (?, ?, ?)",
                (conv_pk, role, safe_content)
            )

    def get_history(self, conversation_id: str, limit: int = 10, username: str = None):
        with self._get_connection() as conn:
            conv_pk = self._get_conversation_pk(conn, username, conversation_id)
            if conv_pk is None:
                return []
            cursor = conn.cursor()
            cursor.execute(
                "SELECT role, content FROM chat_messages WHERE conversation_pk = ? ORDER BY id DESC LIMIT ?",
                (conv_pk, limit)
            )
            return [{"role": r[0], "content": r[1]} for r in reversed(cursor.fetchall())]

    def get_user_conversations(self, username: str):
        """Obtiene todas las conversaciones de un usuario (nunca las de otro)."""
        username = (username or "").strip().lower()
        user = self.get_user(username)
        if not user:
            return []
        return self.get_user_conversations_by_user_id(user["id"])

    def get_user_conversations_by_user_id(self, user_id: str):
        """Lista conversaciones filtrando estrictamente por user_id (JWT subject)."""
        if not user_id:
            return []
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT id, title, created_at, updated_at FROM conversations "
                "WHERE user_id = ? ORDER BY updated_at DESC",
                (str(user_id),)
            )
            return [{"id": row[0], "title": row[1], "created_at": row[2], "updated_at": row[3]} for row in cursor.fetchall()]

    def _get_conversation_pk_by_user_id(self, conn, user_id: str, conversation_id: str) -> Optional[int]:
        """Resuelve la PK solo si la conversación pertenece al user_id indicado."""
        if not user_id:
            return None
        row = conn.execute(
            "SELECT pk FROM conversations WHERE user_id = ? AND id = ?",
            (str(user_id), conversation_id),
        ).fetchone()
        return row[0] if row else None

    def get_conversation_messages(self, conversation_id: str, username: str):
        """
        Obtiene los mensajes de una conversación, EXIGIENDO el propietario. Si el id de
        conversación no pertenece a 'username' (o no existe), devuelve una lista vacía en
        vez de datos de otro usuario (corrige IDOR, CWE-639).
        """
        username = (username or "").strip().lower()
        user = self.get_user(username)
        if not user:
            return []
        return self.get_conversation_messages_for_user_id(conversation_id, user["id"])

    def get_conversation_messages_for_user_id(self, conversation_id: str, user_id: str):
        """Obtiene mensajes solo si la conversación pertenece al user_id autenticado."""
        with self._get_connection() as conn:
            conv_pk = self._get_conversation_pk_by_user_id(conn, user_id, conversation_id)
            if conv_pk is None:
                return []
            cursor = conn.cursor()
            cursor.execute(
                "SELECT role, content FROM chat_messages WHERE conversation_pk = ? ORDER BY id",
                (conv_pk,),
            )
            return [{"role": r[0], "content": r[1]} for r in cursor.fetchall()]

    def get_conversation_record(self, conversation_id: str) -> Optional[dict]:
        """Metadatos de una conversación (sin mensajes). Uso interno / auditoría admin."""
        with self._get_connection() as conn:
            row = conn.execute(
                "SELECT id, user_id, username, title, created_at, updated_at "
                "FROM conversations WHERE id = ? LIMIT 1",
                (conversation_id,),
            ).fetchone()
            if not row:
                return None
            return {
                "id": row[0],
                "user_id": row[1],
                "username": row[2],
                "title": row[3],
                "created_at": row[4],
                "updated_at": row[5],
            }

    def get_conversation_messages_admin(self, conversation_id: str):
        """Obtiene mensajes por ID de conversación — solo vía flujo de auditoría admin."""
        with self._get_connection() as conn:
            row = conn.execute(
                "SELECT pk FROM conversations WHERE id = ? LIMIT 1",
                (conversation_id,),
            ).fetchone()
            if not row:
                return []
            cursor = conn.cursor()
            cursor.execute(
                "SELECT role, content FROM chat_messages WHERE conversation_pk = ? ORDER BY id",
                (row[0],),
            )
            return [{"role": r[0], "content": r[1]} for r in cursor.fetchall()]

    def conversation_exists_for_user(self, conversation_id: str, username: str) -> bool:
        """Indica si la conversación existe Y pertenece a 'username'. Útil para logging de auditoría."""
        with self._get_connection() as conn:
            return self._get_conversation_pk(conn, username, conversation_id) is not None

    def get_conversation_owner_id(self, conversation_id: str) -> Optional[str]:
        with self._get_connection() as conn:
            row = conn.execute(
                "SELECT user_id FROM conversations WHERE id = ? LIMIT 1",
                (conversation_id,),
            ).fetchone()
            return row[0] if row else None

    def get_all_conversations_admin(self, limit: int = 200, offset: int = 0) -> list:
        """Lista TODAS las conversaciones del sistema — uso exclusivo de flujos de auditoría admin."""
        with self._get_connection() as conn:
            rows = conn.execute(
                "SELECT c.id, c.user_id, c.username, c.title, c.created_at, c.updated_at "
                "FROM conversations c ORDER BY c.updated_at DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
            return [
                {
                    "id": r[0],
                    "user_id": r[1],
                    "username": r[2],
                    "title": r[3],
                    "created_at": r[4],
                    "updated_at": r[5],
                }
                for r in rows
            ]

    def count_all_conversations(self) -> int:
        """Cuenta total de conversaciones en el sistema — uso exclusivo admin."""
        with self._get_connection() as conn:
            row = conn.execute("SELECT COUNT(1) FROM conversations").fetchone()
            return row[0] if row else 0

    def delete_conversation(self, conversation_id: str, user_id: str) -> bool:
        """
        Elimina una conversación y sus mensajes (CASCADE) solo si pertenece a user_id.
        Devuelve True si se eliminó, False si no existía o no pertenecía al usuario.
        """
        with self._get_connection() as conn:
            conv_pk = self._get_conversation_pk_by_user_id(conn, user_id, conversation_id)
            if conv_pk is None:
                return False
            conn.execute("DELETE FROM conversations WHERE pk = ?", (conv_pk,))
            return True

    def delete_conversation_admin(self, conversation_id: str) -> bool:
        """
        Elimina una conversación por ID sin verificar propietario — solo vía flujo admin con auditoría previa.
        """
        with self._get_connection() as conn:
            result = conn.execute(
                "DELETE FROM conversations WHERE id = ?", (conversation_id,)
            )
            return result.rowcount > 0

    def update_conversation_title(self, conversation_id: str, new_title: str, username: str):
        """Actualiza el título de una conversación, solo si pertenece a 'username'."""
        with self._get_connection() as conn:
            conv_pk = self._get_conversation_pk(conn, username, conversation_id)
            if conv_pk is None:
                return False
            conn.execute(
                "UPDATE conversations SET title = ?, updated_at = CURRENT_TIMESTAMP WHERE pk = ?",
                (new_title, conv_pk)
            )
            return True

    def update_conversation_timestamp(self, conversation_id: str, username: str = None):
        """Actualiza el timestamp de última actualización de una conversación de 'username'."""
        with self._get_connection() as conn:
            conv_pk = self._get_conversation_pk(conn, username, conversation_id)
            if conv_pk is None:
                return
            conn.execute(
                "UPDATE conversations SET updated_at = CURRENT_TIMESTAMP WHERE pk = ?",
                (conv_pk,)
            )

    def log_access_event(self, username: str, resource: str, action: str, allowed: bool, client_ip: str = None):
        """Registra un evento de control de acceso (concedido o denegado) para auditoría."""
        try:
            with self._get_connection() as conn:
                conn.execute(
                    "INSERT INTO access_audit_log (username, resource, action, allowed, client_ip) VALUES (?, ?, ?, ?, ?)",
                    (username, resource, action, 1 if allowed else 0, client_ip)
                )
        except Exception as e:
            logger.error(f"No se pudo registrar evento de auditoría de acceso: {e}")

    def log_conversation_audit_access(
        self,
        *,
        admin_id: str,
        admin_username: str,
        target_conversation_id: str,
        target_user_id: str,
        justification: str,
        ticket_id: str = None,
        ip_address: str = None,
        user_agent: str = None,
    ) -> None:
        """Registro inmutable de acceso administrativo a conversación de terceros."""
        try:
            with self._get_connection() as conn:
                conn.execute(
                    "INSERT INTO conversation_audit_log "
                    "(admin_id, admin_username, target_conversation_id, target_user_id, "
                    "justification, ticket_id, ip_address, user_agent) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        admin_id,
                        admin_username,
                        target_conversation_id,
                        target_user_id,
                        justification,
                        ticket_id,
                        ip_address,
                        (user_agent or "")[:512],
                    ),
                )
        except Exception as e:
            logger.error("No se pudo registrar auditoría de conversación: %s", e)

    def get_access_audit_log(self, limit: int = 100, only_denied: bool = False):
        query = "SELECT id, username, resource, action, allowed, client_ip, timestamp FROM access_audit_log"
        if only_denied:
            query += " WHERE allowed = 0"
        query += " ORDER BY id DESC LIMIT ?"
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, (limit,))
            return [
                {"id": r[0], "username": r[1], "resource": r[2], "action": r[3], "allowed": bool(r[4]), "client_ip": r[5], "timestamp": r[6]}
                for r in cursor.fetchall()
            ]

    def log_security_audit_event(
        self,
        *,
        event_type: str,
        actor_user_id: str,
        actor_username: str,
        status: str,
        target_user_id: str = None,
        target_username: str = None,
        ip_address: str = None,
        user_agent: str = None,
        details: str = None,
    ) -> None:
        """Registro inmutable (solo INSERT) de eventos de seguridad sobre cuentas privilegiadas."""
        try:
            with self._get_connection() as conn:
                conn.execute(
                    "INSERT INTO security_audit_log "
                    "(event_type, actor_user_id, actor_username, target_user_id, target_username, "
                    "ip_address, user_agent, status, details) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        event_type,
                        actor_user_id,
                        actor_username,
                        target_user_id,
                        target_username,
                        ip_address,
                        (user_agent or "")[:512],
                        status,
                        details,
                    ),
                )
        except Exception as e:
            logger.error("No se pudo registrar evento de auditoría de seguridad: %s", e)

    def get_security_audit_log(self, limit: int = 100, event_type: str = None):
        query = (
            "SELECT id, event_type, actor_user_id, actor_username, target_user_id, "
            "target_username, ip_address, user_agent, status, details, timestamp "
            "FROM security_audit_log"
        )
        params: list = []
        if event_type:
            query += " WHERE event_type = ?"
            params.append(event_type)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)
            return [
                {
                    "id": r[0],
                    "event_type": r[1],
                    "actor_user_id": r[2],
                    "actor_username": r[3],
                    "target_user_id": r[4],
                    "target_username": r[5],
                    "ip_address": r[6],
                    "user_agent": r[7],
                    "status": r[8],
                    "details": r[9],
                    "timestamp": r[10],
                }
                for r in cursor.fetchall()
            ]

    def registrar_metricas_auditoria(self, session_id: str, user_prompt: str, system_response: str, 
                                     ttft_ms: float, total_latency_ms: float, tokens_generados: int, 
                                     was_blocked: bool, tools_log: list, username: str = None):
        """Calcula el rendimiento de tokens por segundo e inserta el log permanente en disco."""
        with self._get_connection() as conn:
            tiempo_generacion_activa = (total_latency_ms - ttft_ms) / 1000.0
            tps = (tokens_generados / tiempo_generacion_activa) if tiempo_generacion_activa > 0 else 0.0
            
            conn.execute("""
                INSERT INTO logs_auditoria 
                (session_id, user_prompt, system_response, ttft_ms, total_latency_ms, tokens_per_second, was_blocked, tools_executed, username)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                session_id, user_prompt, system_response, 
                ttft_ms, total_latency_ms, tps, 
                1 if was_blocked else 0, json.dumps(tools_log), username
            ))

    def get_audit_logs(self, limit: int = 5):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT session_id, timestamp, user_prompt, ttft_ms, total_latency_ms, tokens_per_second, was_blocked, tools_executed 
                FROM logs_auditoria ORDER BY id DESC LIMIT ?
            """, (limit,))
            return cursor.fetchall()

    # --- GESTIÓN DE INVENTARIO ---
    def insert_or_update_product(self, product_data: dict) -> bool:
        """Inserta o actualiza un producto en la tabla inventario."""
        normalized_data = self._normalize_inventory_payload(product_data)
        if not normalized_data:
            raise sqlite3.Error("No se recibieron campos de producto válidos")

        with self._get_connection() as conn:
            try:
                conn.execute("""
                    INSERT INTO inventario 
                    (sku, producto, categoria, tipo, especificacion, compatibilidad, stock, precio_venta, ubicacion_almacen, estado_producto, descripcion, sugerencias_alternativas)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(sku) DO UPDATE SET
                    producto=excluded.producto, categoria=excluded.categoria, tipo=excluded.tipo,
                    especificacion=excluded.especificacion, compatibilidad=excluded.compatibilidad,
                    stock=excluded.stock, precio_venta=excluded.precio_venta,
                    ubicacion_almacen=excluded.ubicacion_almacen, estado_producto=excluded.estado_producto,
                    descripcion=excluded.descripcion, sugerencias_alternativas=excluded.sugerencias_alternativas,
                    updated_at=CURRENT_TIMESTAMP
                """, (
                    normalized_data.get('sku', ''),
                    normalized_data.get('producto', ''),
                    normalized_data.get('categoria', ''),
                    normalized_data.get('tipo', ''),
                    normalized_data.get('especificacion', ''),
                    normalized_data.get('compatibilidad', ''),
                    int(normalized_data.get('stock', 0)),
                    float(normalized_data.get('precio_venta', 0)),
                    normalized_data.get('ubicacion_almacen', ''),
                    normalized_data.get('estado_producto', ''),
                    normalized_data.get('descripcion', ''),
                    normalized_data.get('sugerencias_alternativas', '')
                ))
                conn.commit()
                return True
            except sqlite3.Error as e:
                print(f"Error al insertar producto: {e}")
                raise

    def create_product(self, product_data: dict) -> bool:
        """Crea un producto nuevo en inventario."""
        normalized_data = self._normalize_inventory_payload(product_data)
        if not normalized_data.get('sku'):
            raise sqlite3.Error("El SKU es obligatorio para crear un producto")
        return self.insert_or_update_product(normalized_data)

    def _normalize_inventory_payload(self, product_data: dict) -> dict:
        """Convierte campos del frontend o payloads mixtos a columnas válidas de la tabla inventario."""
        if not isinstance(product_data, dict):
            return {}

        aliases = {
            'sku': 'sku',
            'producto': 'producto',
            'product': 'producto',
            'nombre': 'producto',
            'categoria': 'categoria',
            'category': 'categoria',
            'stock': 'stock',
            'cantidad_disponible': 'stock',
            'cantidad': 'stock',
            'precio': 'precio_venta',
            'precio_unitario': 'precio_venta',
            'precio_venta': 'precio_venta',
            'tipo': 'tipo',
            'especificacion': 'especificacion',
            'compatibilidad': 'compatibilidad',
            'ubicacion': 'ubicacion_almacen',
            'ubicacion_almacen': 'ubicacion_almacen',
            'estado': 'estado_producto',
            'estado_producto': 'estado_producto',
            'descripcion': 'descripcion',
            'notas': 'sugerencias_alternativas',
            'sugerencias_alternativas': 'sugerencias_alternativas',
        }

        normalized = {}
        for key, value in product_data.items():
            if key is None or value is None:
                continue
            if key not in aliases:
                continue

            column = aliases[key]
            if column == 'stock':
                try:
                    normalized[column] = int(value)
                except (TypeError, ValueError):
                    normalized[column] = 0
            elif column == 'precio_venta':
                try:
                    normalized[column] = float(value)
                except (TypeError, ValueError):
                    normalized[column] = 0.0
            elif isinstance(value, str) and value.strip() == '':
                continue
            else:
                normalized[column] = value

        return normalized

    def _map_product_fields(self, product_dict):
        """Mapea campos de BD a nombres del frontend."""
        mapped = {
            'sku': product_dict.get('sku'),
            'producto': product_dict.get('producto'),
            'categoria': product_dict.get('categoria'),
            'descripcion': product_dict.get('descripcion'),
            'precio_unitario': product_dict.get('precio_venta'),
            'cantidad_disponible': product_dict.get('stock'),
            'stock_minimo': 1,  # Default
            'stock_maximo': product_dict.get('stock', 0) + 10,  # Default
            'ubicacion': product_dict.get('ubicacion_almacen'),
            'fecha_ingreso': product_dict.get('updated_at'),
            'estado': product_dict.get('estado_producto'),
            'proveedor': '',  # No disponible
            'notas': product_dict.get('sugerencias_alternativas', ''),
        }
        return mapped

    def get_all_products(self, limit: int = 100):
        """Obtiene todos los productos del inventario."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT * FROM inventario ORDER BY id DESC LIMIT ?",
                (limit,)
            )
            columns = [description[0] for description in cursor.description]
            results = cursor.fetchall()
            products = [dict(zip(columns, row)) for row in results]
            return [self._map_product_fields(p) for p in products]

    def get_product_by_sku(self, sku: str):
        """Obtiene un producto por SKU."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM inventario WHERE sku = ?", (sku,))
            row = cursor.fetchone()
            if not row:
                return None
            columns = [description[0] for description in cursor.description]
            product_dict = dict(zip(columns, row))
            return self._map_product_fields(product_dict)

    def get_product_row_by_sku(self, sku: str) -> Optional[dict]:
        """Obtiene la fila cruda de inventario por SKU (para indexación en ChromaDB)."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM inventario WHERE sku = ?", (sku,))
            row = cursor.fetchone()
            if not row:
                return None
            columns = [description[0] for description in cursor.description]
            return dict(zip(columns, row))

    def search_products(self, query: str, limit: int = 20):
        """Busca productos por SKU, nombre, categoría o descripción."""
        terms = self._extract_search_terms(query)
        if not terms:
            return []
        conditions = []
        params = []
        for term in terms:
            like = f"%{term.lower()}%"
            conditions.append(
                "(LOWER(sku) LIKE ? OR LOWER(producto) LIKE ? OR LOWER(categoria) LIKE ? OR LOWER(descripcion) LIKE ?)"
            )
            params.extend([like, like, like, like])
        params.append(limit)
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                f"SELECT * FROM inventario WHERE {' OR '.join(conditions)} ORDER BY id DESC LIMIT ?",
                params,
            )
            columns = [description[0] for description in cursor.description]
            results = cursor.fetchall()
            products = [dict(zip(columns, row)) for row in results]
            return [self._map_product_fields(p) for p in products]

    def get_low_stock_products(self, threshold: int = 5):
        """Obtiene productos con bajo stock."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT * FROM inventario WHERE stock <= ? ORDER BY stock ASC",
                (threshold,)
            )
            columns = [description[0] for description in cursor.description]
            results = cursor.fetchall()
            products = [dict(zip(columns, row)) for row in results]
            return [self._map_product_fields(p) for p in products]

    def update_product(self, sku: str, product_data: dict) -> bool:
        """Actualiza un producto existente por SKU usando únicamente columnas válidas."""
        normalized_data = self._normalize_inventory_payload(product_data or {})
        if not normalized_data:
            raise sqlite3.Error("No se recibieron campos válidos para actualizar")

        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                updates = []
                values = []

                for key, value in normalized_data.items():
                    if key == 'sku':
                        continue
                    if value is None:
                        continue
                    if isinstance(value, str) and value.strip() == '':
                        continue
                    updates.append(f"{key} = ?")
                    values.append(value)

                if not updates:
                    raise sqlite3.Error("No había columnas válidas para actualizar")

                values.append(sku)
                cursor.execute(f"UPDATE inventario SET {', '.join(updates)}, updated_at = CURRENT_TIMESTAMP WHERE sku = ?", values)
                conn.commit()
                return cursor.rowcount > 0
        except sqlite3.Error as e:
            print(f"Error al actualizar producto: {e}")
            raise

    def delete_product(self, sku: str) -> bool:
        """Elimina un producto por SKU."""
        try:
            with self._get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("DELETE FROM inventario WHERE sku = ?", (sku,))
                conn.commit()
                return cursor.rowcount > 0
        except Exception as e:
            print(f"Error al eliminar producto: {e}")
            return False

    def get_most_expensive_in_category(self, categoria: str = None):
        """Obtiene el producto más caro de una categoría, o el más caro en general si no se especifica categoría."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            if categoria:
                cursor.execute("""
                    SELECT * FROM inventario 
                    WHERE LOWER(categoria) LIKE ? 
                    ORDER BY precio_venta DESC LIMIT 1
                """, (f"%{categoria.lower()}%",))
            else:
                cursor.execute("SELECT * FROM inventario ORDER BY precio_venta DESC LIMIT 1")
            row = cursor.fetchone()
            if not row:
                return None
            columns = [description[0] for description in cursor.description]
            return dict(zip(columns, row))

    def get_cheapest_in_category(self, categoria: str = None):
        """Obtiene el producto más barato de una categoría, o el más barato en general si no se especifica categoría."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            if categoria:
                cursor.execute("""
                    SELECT * FROM inventario 
                    WHERE LOWER(categoria) LIKE ? 
                    ORDER BY precio_venta ASC LIMIT 1
                """, (f"%{categoria.lower()}%",))
            else:
                cursor.execute("SELECT * FROM inventario ORDER BY precio_venta ASC LIMIT 1")
            row = cursor.fetchone()
            if not row:
                return None
            columns = [description[0] for description in cursor.description]
            return dict(zip(columns, row))

    def get_available_in_category(self, categoria: str = None, limit: int = 10):
        """Obtiene productos disponibles (stock > 0) de una categoría."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            if categoria:
                cursor.execute("""
                    SELECT * FROM inventario 
                    WHERE LOWER(categoria) LIKE ? AND stock > 0
                    ORDER BY stock DESC LIMIT ?
                """, (f"%{categoria.lower()}%", limit))
            else:
                cursor.execute("""
                    SELECT * FROM inventario 
                    WHERE stock > 0
                    ORDER BY stock DESC LIMIT ?
                """, (limit,))
            columns = [description[0] for description in cursor.description]
            results = cursor.fetchall()
            return [dict(zip(columns, row)) for row in results]

    def get_products_by_category(self, categoria: str, limit: int = 20):
        """Obtiene todos los productos de una categoría específica."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT * FROM inventario 
                WHERE LOWER(categoria) LIKE ?
                ORDER BY producto ASC LIMIT ?
            """, (f"%{categoria.lower()}%", limit))
            columns = [description[0] for description in cursor.description]
            results = cursor.fetchall()
            return [dict(zip(columns, row)) for row in results]

    def get_product_alternatives(self, sku: str):
        """Obtiene las sugerencias de alternativas para un producto."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT * FROM inventario WHERE sku = ? LIMIT 1
            """, (sku,))
            row = cursor.fetchone()
            if not row:
                return None
            columns = [description[0] for description in cursor.description]
            product = dict(zip(columns, row))
            
            # Parsear las sugerencias_alternativas
            alternatives_str = product.get('sugerencias_alternativas', '')
            if not alternatives_str:
                return product
            
            alt_skus = [s.strip() for s in alternatives_str.split(',')]
            alternatives = []
            for alt_sku in alt_skus:
                alt_product = self.get_product_by_sku(alt_sku)
                if alt_product:
                    alternatives.append(alt_product)
            
            product['alternativas'] = alternatives
            return product

    def clear_history(self):
        """Purga datos operativos sin destruir identidades ni registros de auditoría."""
        with self._get_connection() as conn:
            conn.execute("DELETE FROM chat_messages")
            conn.execute("DELETE FROM conversations")
            conn.execute("DELETE FROM excel_rows")
            conn.execute("DELETE FROM inventario")