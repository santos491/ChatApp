"""
Suite de pruebas automatizadas — SEG-IDOR-02 (Enumeración de usuarios)
                                  SEG-A-01 (Creación privilegiada de usuarios)
=============================================================================
Verifica que el directorio de usuarios solo es accesible para administradores
y que cualquier usuario autenticado puede consultar su propio perfil.
Verifica además que el endpoint de creación privilegiada aplica RBAC correcto
y que el rol por defecto de las cuentas nuevas es ``user``.

Casos cubiertos
---------------
1. Denegación a rol ``user`` (SEG-IDOR-02):
   - GET /api/users con token de usuario estándar → HTTP 403.
   - Cuerpo exacto: {"detail": "Acceso denegado: se requieren privilegios de administrador"}.
2. Acceso permitido a rol ``admin``:
   - GET /api/users con token de admin → HTTP 200 con estructura paginada.
   - La respuesta incluye ``users``, ``total``, ``limit`` y ``offset``.
   - Los campos de respuesta no contienen password_hash, salt ni tokens.
3. Paginación:
   - Parámetros ``limit`` y ``offset`` son respetados.
   - ``limit`` fuera de rango devuelve 422 (validación Pydantic).
4. Perfil propio (GET /api/users/me):
   - Accesible con cualquier rol autenticado → HTTP 200.
   - Solo devuelve los datos del usuario que envía el token.
   - No es posible alterar la identidad mediante parámetros de URL o cuerpo.
5. Sin autenticación:
   - GET /api/users sin token → HTTP 401.
   - GET /api/users/me sin token → HTTP 401.
"""

from __future__ import annotations

import os
import sys
import tempfile
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

# ---------------------------------------------------------------------------
# Bootstrap — entorno aislado, debe ejecutarse antes de importar server
# ---------------------------------------------------------------------------
_TEMP_DIR = tempfile.TemporaryDirectory()
_BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(_BACKEND_DIR))

os.environ.setdefault("JWT_SECRET", "rbac-test-secret-key-must-be-at-least-32chars")
os.environ.setdefault("APP_ENV", "testing")
os.environ.setdefault("ALTCHA_HMAC_KEY", "rbac-test-altcha-key-min-32chars-ok!")
os.environ.setdefault("ALTCHA_SKIP_VERIFY", "true")
os.environ.setdefault("SQLITE_DB_PATH", str(Path(_TEMP_DIR.name) / "rbac_test.db"))
os.environ.setdefault("CHROMA_PERSIST_DIRECTORY", str(Path(_TEMP_DIR.name) / "chroma"))
os.environ.setdefault("TEMP_UPLOAD_DIR", str(Path(_TEMP_DIR.name) / "uploads"))
os.environ.setdefault("ENABLE_API_DOCS", "false")

import server  # noqa: E402
from auth import generate_access_token  # noqa: E402

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

_SETUP_DONE = False
_USERNAMES = {
    "user": "rbac_testuser",
    "admin": "rbac_testadmin",
}


def _bootstrap_db() -> None:
    global _SETUP_DONE
    if _SETUP_DONE:
        return
    db = server.rag_engine.db_messages
    db.register_user(
        _USERNAMES["user"],
        "Strong!User1Pass",
        role="user",
        email="rbac_user@test.test",
        email_verified=True,
    )
    db.register_user(
        _USERNAMES["admin"],
        "Strong!Admin1Pass",
        role="admin",
        email="rbac_admin@test.test",
        email_verified=True,
    )
    _SETUP_DONE = True


def _bearer(username: str) -> dict[str, str]:
    role = server.rag_engine.db_messages.get_user_role(username)
    token = generate_access_token(username, role)
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture(scope="module", autouse=True)
def bootstrap():
    _bootstrap_db()


@pytest.fixture(scope="module")
def client():
    with TestClient(server.app, base_url="http://localhost") as c:
        yield c


@pytest.fixture(scope="module")
def user_headers() -> dict[str, str]:
    _bootstrap_db()
    return _bearer(_USERNAMES["user"])


@pytest.fixture(scope="module")
def admin_headers() -> dict[str, str]:
    _bootstrap_db()
    return _bearer(_USERNAMES["admin"])


# ---------------------------------------------------------------------------
# Limpieza del rate limiter entre clases de prueba
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _clear_limiter():
    storage = getattr(server.limiter, "_storage", None)
    if storage is not None and hasattr(storage, "storage"):
        storage.storage.clear()
    yield
    if storage is not None and hasattr(storage, "storage"):
        storage.storage.clear()


# ---------------------------------------------------------------------------
# Test 1: Denegación a rol ``user`` — SEG-IDOR-02
# ---------------------------------------------------------------------------

class TestUserRoleDenied:
    """Un usuario estándar no puede acceder al directorio de usuarios."""

    def test_get_users_returns_403_for_user_role(self, client, user_headers):
        """
        SEG-IDOR-02: GET /api/users con rol ``user`` debe devolver HTTP 403
        con el cuerpo exacto especificado en la remediación.
        """
        resp = client.get("/api/users", headers=user_headers)
        assert resp.status_code == 403, (
            f"Esperado 403, obtenido {resp.status_code}. "
            f"Respuesta: {resp.text[:300]}"
        )

    def test_get_users_403_body_message(self, client, user_headers):
        """El cuerpo de la respuesta 403 contiene el mensaje de error correcto."""
        resp = client.get("/api/users", headers=user_headers)
        body = resp.json()
        assert body.get("detail") == "Acceso denegado: se requieren privilegios de administrador", (
            f"Mensaje 403 incorrecto: {body}"
        )

    def test_get_user_list_alias_returns_403_for_user_role(self, client, user_headers):
        """El alias legacy /api/user/list también aplica la restricción de rol."""
        resp = client.get("/api/user/list", headers=user_headers)
        assert resp.status_code == 403

    def test_get_users_no_token_returns_401(self, client):
        """Sin token de autenticación el directorio devuelve 401, no 403 ni 200."""
        resp = client.get("/api/users")
        assert resp.status_code == 401


# ---------------------------------------------------------------------------
# Test 2: Acceso permitido a rol ``admin``
# ---------------------------------------------------------------------------

class TestAdminRoleAllowed:
    """Un administrador puede acceder al directorio paginado de usuarios."""

    def test_get_users_returns_200_for_admin(self, client, admin_headers):
        """GET /api/users con rol ``admin`` devuelve HTTP 200."""
        resp = client.get("/api/users", headers=admin_headers)
        assert resp.status_code == 200, (
            f"Admin debería obtener 200, obtenido {resp.status_code}. "
            f"Respuesta: {resp.text[:300]}"
        )

    def test_get_users_response_has_paginated_structure(self, client, admin_headers):
        """La respuesta incluye los campos de paginación definidos en UserListResponse."""
        resp = client.get("/api/users", headers=admin_headers)
        body = resp.json()
        assert "users" in body, "Falta campo 'users' en la respuesta"
        assert "total" in body, "Falta campo 'total' en la respuesta"
        assert "limit" in body, "Falta campo 'limit' en la respuesta"
        assert "offset" in body, "Falta campo 'offset' en la respuesta"
        assert isinstance(body["users"], list)
        assert isinstance(body["total"], int)
        assert body["total"] >= 2  # al menos los dos usuarios de prueba

    def test_get_users_response_does_not_expose_passwords(self, client, admin_headers):
        """
        El DTO de respuesta nunca incluye password_hash, password_salt
        ni ningún campo sensible interno.
        """
        resp = client.get("/api/users", headers=admin_headers)
        body = resp.json()
        sensitive_fields = {"password", "password_hash", "password_salt", "token", "secret"}
        for user_record in body["users"]:
            found = sensitive_fields & set(user_record.keys())
            assert not found, (
                f"Campo sensible encontrado en respuesta de usuario: {found}"
            )

    def test_get_users_user_records_have_expected_fields(self, client, admin_headers):
        """Cada registro de usuario expone id, username, role y created_at."""
        resp = client.get("/api/users", headers=admin_headers)
        for record in resp.json()["users"]:
            assert "id" in record
            assert "username" in record
            assert "role" in record
            # created_at puede ser None pero debe estar presente como clave
            assert "created_at" in record

    def test_get_users_pagination_limit_respected(self, client, admin_headers):
        """El parámetro ``limit`` controla el número máximo de registros devueltos."""
        resp = client.get("/api/users?limit=1", headers=admin_headers)
        body = resp.json()
        assert resp.status_code == 200
        assert len(body["users"]) <= 1
        assert body["limit"] == 1

    def test_get_users_pagination_offset_respected(self, client, admin_headers):
        """El parámetro ``offset`` desplaza el inicio de la lista."""
        resp_all = client.get("/api/users?limit=200&offset=0", headers=admin_headers)
        resp_offset = client.get("/api/users?limit=200&offset=1", headers=admin_headers)
        all_body = resp_all.json()
        offset_body = resp_offset.json()
        assert resp_all.status_code == 200
        assert resp_offset.status_code == 200
        if len(all_body["users"]) > 1:
            # El primer usuario de offset=1 debe coincidir con el segundo de offset=0
            assert offset_body["users"][0]["username"] == all_body["users"][1]["username"]

    def test_get_users_limit_out_of_range_returns_422(self, client, admin_headers):
        """Un limit=0 o limit>200 es rechazado con 422 por validación Pydantic."""
        assert client.get("/api/users?limit=0", headers=admin_headers).status_code == 422
        assert client.get("/api/users?limit=201", headers=admin_headers).status_code == 422

    def test_get_users_offset_negative_returns_422(self, client, admin_headers):
        """Un offset negativo es rechazado con 422."""
        assert client.get("/api/users?offset=-1", headers=admin_headers).status_code == 422


# ---------------------------------------------------------------------------
# Test 3: Perfil propio — GET /api/users/me
# ---------------------------------------------------------------------------

class TestUsersMe:
    """Cualquier usuario autenticado puede consultar su propio perfil."""

    def test_users_me_returns_200_for_user_role(self, client, user_headers):
        """GET /api/users/me con rol ``user`` devuelve HTTP 200."""
        resp = client.get("/api/users/me", headers=user_headers)
        assert resp.status_code == 200, (
            f"Esperado 200, obtenido {resp.status_code}. Respuesta: {resp.text[:300]}"
        )

    def test_users_me_returns_own_profile(self, client, user_headers):
        """La respuesta contiene los datos del usuario autenticado, no de otro."""
        resp = client.get("/api/users/me", headers=user_headers)
        body = resp.json()
        assert body["username"] == _USERNAMES["user"], (
            f"Perfil devuelto no coincide: {body}"
        )
        assert body["role"] == "user"

    def test_users_me_returns_200_for_admin_role(self, client, admin_headers):
        """GET /api/users/me también funciona para administradores."""
        resp = client.get("/api/users/me", headers=admin_headers)
        assert resp.status_code == 200
        assert resp.json()["username"] == _USERNAMES["admin"]

    def test_users_me_no_token_returns_401(self, client):
        """Sin autenticación GET /api/users/me devuelve 401."""
        resp = client.get("/api/users/me")
        assert resp.status_code == 401

    def test_users_me_does_not_expose_passwords(self, client, user_headers):
        """El perfil propio nunca incluye campos sensibles."""
        resp = client.get("/api/users/me", headers=user_headers)
        body = resp.json()
        sensitive = {"password", "password_hash", "password_salt", "token", "secret"}
        assert not (sensitive & set(body.keys())), (
            f"Campos sensibles en /me: {sensitive & set(body.keys())}"
        )

    def test_users_me_identity_from_jwt_not_url(self, client, user_headers):
        """
        La identidad no puede ser alterada por parámetros de URL:
        pasar ?username=otro no debe devolver el perfil de ese usuario.
        """
        resp = client.get(
            f"/api/users/me?username={_USERNAMES['admin']}",
            headers=user_headers,
        )
        # Independientemente del parámetro, debe devolver el perfil del token
        body = resp.json()
        assert body.get("username") == _USERNAMES["user"], (
            "El endpoint /me tomó la identidad de un parámetro de URL en lugar del JWT"
        )


# ---------------------------------------------------------------------------
# SEG-A-01 — POST /api/admin/system/users
# ---------------------------------------------------------------------------

# Contraseña del admin de prueba (registrada en _bootstrap_db).
_ADMIN_PASSWORD = "Strong!Admin1Pass"


class TestPrivilegedUserCreation:
    """
    Verifica RBAC y el valor por defecto de rol en POST /api/admin/system/users.

    Diseño del endpoint (SEG-A-01):
    - Solo admins pueden ejecutarlo (403 para rol ``user``).
    - El rol por defecto de las cuentas creadas es ``user``.
    - Un admin puede crear una cuenta ``admin`` enviando ``"role": "admin"`` explícitamente.
    - La re-autenticación es obligatoria (current_admin_password del actor).
    """

    _ENDPOINT = "/api/admin/system/users"

    def _unique_user(self, suffix: str) -> str:
        """Genera un nombre de usuario único para cada test."""
        import uuid as _uuid
        return f"priv_{suffix}_{_uuid.uuid4().hex[:6]}"

    def test_user_role_cannot_access_privileged_create(self, client, user_headers):
        """
        SEG-A-01 — Bloqueo a rol ``user``:
        POST /api/admin/system/users con token de usuario estándar → HTTP 403.
        El usuario objetivo no debe crearse en la BD.
        """
        target = self._unique_user("blocked")
        resp = client.post(
            self._ENDPOINT,
            json={
                "username": target,
                "password": "Blocked!Pass1",
                "current_admin_password": "irrelevant",
            },
            headers=user_headers,
        )
        assert resp.status_code == 403, (
            f"Esperado 403 para rol 'user', obtenido {resp.status_code}. "
            f"Respuesta: {resp.text[:300]}"
        )
        # Confirmar que el usuario NO fue creado en la BD
        created = server.rag_engine.db_messages.get_user(target)
        assert created is None, (
            f"El usuario '{target}' fue creado a pesar del 403"
        )

    def test_user_role_403_body_contains_admin_required_message(self, client, user_headers):
        """El cuerpo 403 incluye el mensaje de acceso denegado definido en SEG-IDOR-02."""
        resp = client.post(
            self._ENDPOINT,
            json={
                "username": self._unique_user("msg"),
                "password": "Blocked!Pass2",
                "current_admin_password": "irrelevant",
            },
            headers=user_headers,
        )
        assert resp.status_code == 403
        body = resp.json()
        assert body.get("detail") == "Acceso denegado: se requieren privilegios de administrador"

    def test_admin_creates_user_with_default_role(self, client, admin_headers):
        """
        SEG-A-01 — Rol por defecto:
        POST /api/admin/system/users sin campo ``role`` → HTTP 201 con role == 'user'.
        """
        target = self._unique_user("default")
        resp = client.post(
            self._ENDPOINT,
            json={
                "username": target,
                "password": "Default!Pass1",
                "current_admin_password": _ADMIN_PASSWORD,
                # Campo "role" omitido deliberadamente
            },
            headers=admin_headers,
        )
        assert resp.status_code == 201, (
            f"Esperado 201, obtenido {resp.status_code}. Respuesta: {resp.text[:300]}"
        )
        # Verificar rol en la BD
        created = server.rag_engine.db_messages.get_user(target)
        assert created is not None, f"Usuario '{target}' no encontrado en BD tras creación"
        assert created["role"] == "user", (
            f"Se esperaba role='user' por defecto, obtenido '{created['role']}'"
        )

    def test_admin_creates_user_with_explicit_user_role(self, client, admin_headers):
        """Admin puede crear cuentas ``user`` pasando role='user' explícitamente."""
        target = self._unique_user("expl_user")
        resp = client.post(
            self._ENDPOINT,
            json={
                "username": target,
                "password": "Explicit!Pass1",
                "role": "user",
                "current_admin_password": _ADMIN_PASSWORD,
            },
            headers=admin_headers,
        )
        assert resp.status_code == 201
        created = server.rag_engine.db_messages.get_user(target)
        assert created is not None
        assert created["role"] == "user"

    def test_admin_creates_admin_account_explicitly(self, client, admin_headers):
        """
        SEG-A-01 — Creación explícita de admin:
        POST /api/admin/system/users con ``"role": "admin"`` → HTTP 201 con role == 'admin'.
        """
        target = self._unique_user("newadmin")
        resp = client.post(
            self._ENDPOINT,
            json={
                "username": target,
                "password": "AdminEx!Pass1",
                "role": "admin",
                "current_admin_password": _ADMIN_PASSWORD,
            },
            headers=admin_headers,
        )
        assert resp.status_code == 201, (
            f"Esperado 201, obtenido {resp.status_code}. Respuesta: {resp.text[:300]}"
        )
        created = server.rag_engine.db_messages.get_user(target)
        assert created is not None, f"Usuario admin '{target}' no encontrado en BD"
        assert created["role"] == "admin", (
            f"Se esperaba role='admin', obtenido '{created['role']}'"
        )

    def test_invalid_role_value_returns_422(self, client, admin_headers):
        """
        Un valor de role fuera del conjunto permitido ('user', 'admin')
        es rechazado por la validación Pydantic con HTTP 422.
        """
        resp = client.post(
            self._ENDPOINT,
            json={
                "username": self._unique_user("badrole"),
                "password": "BadRole!Pass1",
                "role": "superadmin",
                "current_admin_password": _ADMIN_PASSWORD,
            },
            headers=admin_headers,
        )
        assert resp.status_code == 422, (
            f"Un rol inválido debería devolver 422, obtenido {resp.status_code}"
        )

    def test_without_auth_returns_401(self, client):
        """Sin token de autenticación el endpoint devuelve 401."""
        resp = client.post(
            self._ENDPOINT,
            json={
                "username": self._unique_user("noauth"),
                "password": "NoAuth!Pass1",
                "current_admin_password": "anything",
            },
        )
        assert resp.status_code == 401
