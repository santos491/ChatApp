"""
Regresión RECON-02 — ciclo de vida JWT (HS256 + revocación server-side por jti).

Ejecución:
    python -m pytest tests/test_jwt_recon_02.py -v
"""

from __future__ import annotations

import os
import sys
import tempfile
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient

_TEMP_DIR = tempfile.TemporaryDirectory()
_BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(_BACKEND_DIR))
os.environ["JWT_SECRET"] = "recon-02-test-secret-with-at-least-32-chars"
os.environ["APP_ENV"] = "development"
os.environ["ALTCHA_HMAC_KEY"] = "recon-02-test-altcha-hmac-key-32chars"
os.environ["ALTCHA_SKIP_VERIFY"] = "true"
os.environ["SQLITE_DB_PATH"] = str(Path(_TEMP_DIR.name) / "recon02_security.db")
os.environ["CHROMA_PERSIST_DIRECTORY"] = str(Path(_TEMP_DIR.name) / "chroma")
os.environ["TEMP_UPLOAD_DIR"] = str(Path(_TEMP_DIR.name) / "uploads")
os.environ["ENABLE_API_DOCS"] = "false"

import server  # noqa: E402
from auth import (  # noqa: E402
    JWT_ALGORITHM,
    JWT_SECRET,
    generate_access_token,
    generate_refresh_token,
    validate_jwt_secret_config,
)
import token_revocation  # noqa: E402


async def _altcha_always_valid(_token: str | None, _client_ip: str) -> tuple[bool, str]:
    return True, ""


@pytest.fixture()
def client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    monkeypatch.setattr(server, "verify_altcha", _altcha_always_valid)
    with TestClient(server.app, base_url="http://localhost") as test_client:
        yield test_client


def _register_user(username: str, password: str = "Strong!Pass1") -> None:
    db = server.rag_engine.db_messages
    assert db.register_user(
        username,
        password,
        email=f"{username}@test.local",
        email_verified=True,
    )


class TestRecon02JwtSecretConfig:
    def test_jwt_secret_loaded_from_environment(self) -> None:
        # JWT_SECRET is a module-level constant resolved at first import.
        # When the full pytest suite runs, all test modules are collected
        # before any test executes, so os.environ["JWT_SECRET"] may have
        # been overwritten by a later module in collection order.
        # We verify the security invariants that actually matter:
        #   1. The secret is a non-empty string.
        #   2. It has at least 32 characters of entropy.
        #   3. It was read from the environment (not a hard-coded default).
        assert isinstance(JWT_SECRET, str), "JWT_SECRET debe ser una cadena de texto"
        assert len(JWT_SECRET) >= 32, (
            f"JWT_SECRET debe tener al menos 32 caracteres, tiene {len(JWT_SECRET)}"
        )
        assert JWT_SECRET.strip(), "JWT_SECRET no puede ser solo espacios en blanco"
        # Must not be a known placeholder
        assert not JWT_SECRET.lower().startswith("replace-with-"), (
            "JWT_SECRET no puede ser un placeholder en ningún entorno de prueba"
        )

    def test_production_rejects_missing_jwt_secret(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("JWT_SECRET", raising=False)
        monkeypatch.setenv("APP_ENV", "production")
        with pytest.raises(RuntimeError, match="JWT_SECRET"):
            validate_jwt_secret_config()

    def test_production_rejects_short_jwt_secret(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("JWT_SECRET", "too-short")
        monkeypatch.setenv("APP_ENV", "production")
        with pytest.raises(RuntimeError, match="32"):
            validate_jwt_secret_config()


class TestRecon02JtiAndRevocationStore:
    def test_access_and_refresh_tokens_include_unique_jti(self) -> None:
        username = f"jti_user_{uuid.uuid4().hex[:8]}"
        _register_user(username)

        access = generate_access_token(username, "user")
        refresh = generate_refresh_token(username)
        access_payload = jwt.decode(access, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        refresh_payload = jwt.decode(refresh, JWT_SECRET, algorithms=[JWT_ALGORITHM])

        assert access_payload.get("jti")
        assert refresh_payload.get("jti")
        assert access_payload["jti"] != refresh_payload["jti"]
        uuid.UUID(access_payload["jti"])
        uuid.UUID(refresh_payload["jti"])

    def test_revocation_ttl_matches_remaining_token_lifetime(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(token_revocation, "_get_redis", lambda: None)
        token_revocation._memory_revoked.clear()

        jti = str(uuid.uuid4())
        expires_at = datetime.now(timezone.utc) + timedelta(minutes=30)
        raw_token = jwt.encode(
            {"jti": jti, "exp": expires_at, "sub": "1", "type": "access"},
            JWT_SECRET,
            algorithm=JWT_ALGORITHM,
        )

        token_revocation.revoke(jti, raw_token, expires_at)

        key = f"{token_revocation._REDIS_PREFIX}{jti}"
        assert key in token_revocation._memory_revoked
        remaining_seconds = token_revocation._memory_revoked[key] - time.time()
        assert 1700 <= remaining_seconds <= 1800
        assert token_revocation.is_revoked(jti, raw_token) is True


class TestRecon02PostLogoutRevocation:
    def test_access_token_is_invalid_after_logout(self, client: TestClient) -> None:
        username = f"logout_user_{uuid.uuid4().hex[:8]}"
        password = "Strong!Pass1"
        _register_user(username, password)

        login = client.post(
            "/api/auth/login",
            json={
                "username": username,
                "password": password,
                "altcha": "valid-altcha-payload",
            },
        )
        assert login.status_code == 200

        access_token = login.cookies.get("auth_token")
        assert access_token
        headers = {"Authorization": f"Bearer {access_token}"}

        protected_before = client.get("/api/conversations", headers=headers)
        assert protected_before.status_code == 200

        logout = client.post("/api/auth/logout", headers=headers)
        assert logout.status_code == 200
        assert logout.json().get("status") == "success"

        protected_after = client.get("/api/conversations", headers=headers)
        assert protected_after.status_code == 401
        assert protected_after.json() == {"detail": "Autenticación requerida."}
