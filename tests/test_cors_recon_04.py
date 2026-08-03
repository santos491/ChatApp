"""
Regresión RECON-04 — cabeceras CORS consistentes con whitelist explícita.

Ejecución:
    python -m pytest tests/test_cors_recon_04.py -v
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

_TEMP_DIR = tempfile.TemporaryDirectory()
_BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(_BACKEND_DIR))

ALLOWED_ORIGIN = "https://dominio-permitido.com"
EVIL_ORIGIN = "https://evil-attacker-domain.com"

os.environ["JWT_SECRET"] = "recon-04-test-secret-with-at-least-32-chars"
os.environ["APP_ENV"] = "development"
os.environ["ALTCHA_HMAC_KEY"] = "recon-04-test-altcha-hmac-key-32chars"
os.environ["ALTCHA_SKIP_VERIFY"] = "true"
os.environ["SQLITE_DB_PATH"] = str(Path(_TEMP_DIR.name) / "recon04_security.db")
os.environ["CHROMA_PERSIST_DIRECTORY"] = str(Path(_TEMP_DIR.name) / "chroma")
os.environ["TEMP_UPLOAD_DIR"] = str(Path(_TEMP_DIR.name) / "uploads")
os.environ["ENABLE_API_DOCS"] = "false"
os.environ.pop("FRONTEND_URL", None)
os.environ["ALLOWED_CORS_ORIGINS"] = f"{ALLOWED_ORIGIN},http://localhost:3000"

import server  # noqa: E402
from cors_policy import load_allowed_cors_origins  # noqa: E402


@pytest.fixture()
def client() -> TestClient:
    with TestClient(server.app, base_url="http://localhost") as test_client:
        yield test_client


class TestRecon04CorsPolicy:
    def test_allowed_origins_loaded_from_environment(self) -> None:
        origins = load_allowed_cors_origins()
        assert ALLOWED_ORIGIN in origins
        assert EVIL_ORIGIN not in origins

    def test_allowed_origin_receives_cors_headers(self, client: TestClient) -> None:
        response = client.get("/", headers={"Origin": ALLOWED_ORIGIN})
        assert response.status_code == 200
        assert response.headers.get("access-control-allow-origin") == ALLOWED_ORIGIN
        assert response.headers.get("access-control-allow-credentials") == "true"

    def test_disallowed_origin_has_no_cors_credentials_header(self, client: TestClient) -> None:
        response = client.get("/", headers={"Origin": EVIL_ORIGIN})
        assert response.status_code == 200
        assert response.headers.get("access-control-allow-origin") is None
        assert response.headers.get("access-control-allow-credentials") is None

    def test_disallowed_origin_preflight_has_no_cors_credentials_header(
        self, client: TestClient
    ) -> None:
        response = client.options(
            "/api/auth/login",
            headers={
                "Origin": EVIL_ORIGIN,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type,Authorization",
            },
        )
        assert response.status_code in {200, 400}
        assert response.headers.get("access-control-allow-origin") is None
        assert response.headers.get("access-control-allow-credentials") is None

    def test_allowed_origin_preflight_includes_credentials(self, client: TestClient) -> None:
        response = client.options(
            "/api/auth/login",
            headers={
                "Origin": ALLOWED_ORIGIN,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type,Authorization",
            },
        )
        assert response.status_code == 200
        assert response.headers.get("access-control-allow-origin") == ALLOWED_ORIGIN
        assert response.headers.get("access-control-allow-credentials") == "true"
