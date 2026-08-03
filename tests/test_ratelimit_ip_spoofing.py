"""
Pruebas de seguridad: evasión de rate limiting mediante IP spoofing.

Verifica que _get_client_ip usa CF-Connecting-IP (Cloudflare) o la conexión
TCP directa, e ignora X-Forwarded-For y X-Real-IP para que el rate limiter
no pueda ser evadido con cabeceras falsificadas.

Ejecutar:
    python -m pytest tests/test_ratelimit_ip_spoofing.py -v
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

# ---------------------------------------------------------------------------
# Bootstrap — debe hacerse antes de importar server
# ---------------------------------------------------------------------------
_TEMP_DIR = tempfile.TemporaryDirectory()
_BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(_BACKEND_DIR))

os.environ.setdefault("JWT_SECRET", "test-secret-for-ratelimit-tests-min-32chars")
os.environ.setdefault("APP_ENV", "development")
os.environ.setdefault("ALTCHA_HMAC_KEY", "test-altcha-hmac-key-32chars-minimum!")
os.environ.setdefault("ALTCHA_SKIP_VERIFY", "true")
os.environ.setdefault("SQLITE_DB_PATH", str(Path(_TEMP_DIR.name) / "ratelimit.db"))
os.environ.setdefault("CHROMA_PERSIST_DIRECTORY", str(Path(_TEMP_DIR.name) / "chroma"))
os.environ.setdefault("TEMP_UPLOAD_DIR", str(Path(_TEMP_DIR.name) / "uploads"))
os.environ.setdefault("ENABLE_API_DOCS", "false")
os.environ["TRUST_CF_CONNECTING_IP"] = "true"

import server  # noqa: E402
from starlette.requests import Request  # noqa: E402


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_request(headers: dict, client_host: str = "10.0.0.1") -> Request:
    """Crea un Request de Starlette mínimo con cabeceras y host configurables.

    Starlette lee request.client desde scope["client"] = (host, port), no
    desde un atributo privado, por lo que se fija directamente en el scope.
    """
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/api/login",
        "query_string": b"",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
        # Starlette: Address(*scope["client"]) → client.host = client_host
        "client": (client_host, 12345),
    }
    return Request(scope)


# ---------------------------------------------------------------------------
# Tests unitarios de _get_client_ip
# ---------------------------------------------------------------------------

class TestGetClientIpUnit:
    """Verifica la lógica de selección de IP sin levantar el servidor completo."""

    def test_cf_connecting_ip_tiene_prioridad(self, monkeypatch):
        """CF-Connecting-IP es la fuente preferida cuando Cloudflare está presente."""
        monkeypatch.setattr(server, "TRUST_CF_CONNECTING_IP", True)
        req = _make_request(
            {
                "CF-Connecting-IP": "203.0.113.42",
                "X-Forwarded-For": "1.2.3.4, 5.6.7.8",
                "X-Real-IP": "9.10.11.12",
            },
            client_host="172.16.0.1",
        )
        assert server._get_client_ip(req) == "203.0.113.42"

    def test_sin_cloudflare_usa_conexion_directa(self):
        """Sin CF-Connecting-IP se usa la IP de la conexión TCP (no X-Forwarded-For)."""
        req = _make_request(
            {
                "X-Forwarded-For": "203.0.113.99",
                "X-Real-IP": "203.0.113.100",
            },
            client_host="192.168.1.50",
        )
        ip = server._get_client_ip(req)
        # Debe ser la conexión directa, NO el valor de X-Forwarded-For
        assert ip == "192.168.1.50"
        assert ip != "203.0.113.99"
        assert ip != "203.0.113.100"

    def test_x_forwarded_for_no_afecta_resultado(self):
        """Cambiar X-Forwarded-For no cambia la IP que usa el rate limiter."""
        base_headers = {"X-Real-IP": "10.10.10.10"}
        host = "172.31.0.5"

        ip_original = server._get_client_ip(
            _make_request({**base_headers, "X-Forwarded-For": "1.1.1.1"}, client_host=host)
        )
        ip_falsificada = server._get_client_ip(
            _make_request({**base_headers, "X-Forwarded-For": "2.2.2.2"}, client_host=host)
        )
        assert ip_original == ip_falsificada == host

    def test_x_real_ip_no_afecta_resultado(self):
        """Cambiar X-Real-IP no cambia la IP que usa el rate limiter."""
        host = "172.31.0.6"
        ip_a = server._get_client_ip(
            _make_request({"X-Real-IP": "3.3.3.3"}, client_host=host)
        )
        ip_b = server._get_client_ip(
            _make_request({"X-Real-IP": "4.4.4.4"}, client_host=host)
        )
        assert ip_a == ip_b == host

    def test_sin_cabeceras_proxy_usa_client_host(self):
        """Petición directa sin ninguna cabecera de proxy usa request.client.host."""
        req = _make_request({}, client_host="192.0.2.1")
        assert server._get_client_ip(req) == "192.0.2.1"

    def test_cf_connecting_ip_con_coma_es_rechazado(self):
        """
        CF-Connecting-IP con coma es malformado (Cloudflare nunca envía listas);
        la función debe ignorarlo y usar la conexión directa.
        """
        req = _make_request(
            {"CF-Connecting-IP": "1.2.3.4,5.6.7.8"},
            client_host="10.1.2.3",
        )
        ip = server._get_client_ip(req)
        # Coma indica manipulación: debe usar la conexión directa
        assert ip == "10.1.2.3"

    def test_cf_connecting_ip_con_espacio_es_rechazado(self):
        """CF-Connecting-IP con espacio es malformado y debe ignorarse."""
        req = _make_request(
            {"CF-Connecting-IP": "1.2.3.4 5.6.7.8"},
            client_host="10.5.5.5",
        )
        ip = server._get_client_ip(req)
        assert ip == "10.5.5.5"

    def test_cf_connecting_ip_ipv6(self, monkeypatch):
        """CF-Connecting-IP acepta IPv6 válida."""
        monkeypatch.setattr(server, "TRUST_CF_CONNECTING_IP", True)
        req = _make_request(
            {"CF-Connecting-IP": "2001:db8::1"},
            client_host="10.0.0.1",
        )
        assert server._get_client_ip(req) == "2001:db8::1"

    def test_x_client_ip_ignored(self):
        req = _make_request({"X-Client-IP": "203.0.113.55"}, client_host="10.0.0.2")
        assert server._get_client_ip(req) == "10.0.0.2"

    def test_true_client_ip_ignored(self):
        req = _make_request({"True-Client-IP": "203.0.113.56"}, client_host="10.0.0.3")
        assert server._get_client_ip(req) == "10.0.0.3"

    def test_forwarded_header_ignored(self):
        req = _make_request(
            {"Forwarded": "for=203.0.113.57;proto=https;host=evil.test"},
            client_host="10.0.0.4",
        )
        assert server._get_client_ip(req) == "10.0.0.4"

    def test_cf_connecting_ip_ignored_when_trust_disabled(self, monkeypatch):
        """Sin borde Cloudflare, CF-Connecting-IP inyectada por el cliente se descarta."""
        monkeypatch.setattr(server, "TRUST_CF_CONNECTING_IP", False)
        req = _make_request({"CF-Connecting-IP": "203.0.113.99"}, client_host="10.9.9.9")
        assert server._get_client_ip(req) == "10.9.9.9"


# ---------------------------------------------------------------------------
# Tests de integración: rate limiting no puede evadirse con IP spoofing
# ---------------------------------------------------------------------------

class TestRateLimitCannotBeSpoofed:
    """
    Pruebas de integración contra el servidor FastAPI completo.
    Verifica que el rate limiter cuenta correctamente los intentos
    independientemente de las cabeceras X-Forwarded-For que envíe el cliente.
    """

    LOGIN_PAYLOAD = {"username": "nonexistent_user_rl", "password": "WrongPass1!"}
    # Usar una IP de conexión fija que simula la conexión TCP real
    REAL_CLIENT_HOST = "127.0.0.1"

    @pytest.fixture(autouse=True)
    def _clear_limiter(self):
        """Limpia el estado del limiter y el tracker entre tests."""
        storage = getattr(server.limiter, "_storage", None)
        if storage is not None and hasattr(storage, "storage"):
            storage.storage.clear()
        server.LOGIN_ATTEMPT_TRACKER._store.clear()
        yield
        if storage is not None and hasattr(storage, "storage"):
            storage.storage.clear()
        server.LOGIN_ATTEMPT_TRACKER._store.clear()

    def test_ips_falsas_en_x_forwarded_for_no_evaden_limite(self):
        """
        Un atacante que rota X-Forwarded-For con IPs distintas en cada petición
        no debe obtener ventanas de rate limit independientes; todas las peticiones
        se cuentan contra la misma clave (conexión directa / CF-Connecting-IP).
        """
        with TestClient(server.app, base_url="http://localhost") as client:
            responses = []
            # Enviar MAX_INTENTOS+2 peticiones con X-Forwarded-For diferente cada vez
            for i in range(7):
                fake_ip = f"203.0.113.{i}"
                resp = client.post(
                    "/api/login",
                    json=self.LOGIN_PAYLOAD,
                    headers={"X-Forwarded-For": fake_ip},
                )
                responses.append(resp.status_code)

            # Debe haber al menos un 429 — el límite se alcanzó a pesar del spoofing
            assert 429 in responses, (
                "Esperado un 429 tras múltiples intentos con X-Forwarded-For variado; "
                f"obtenidos: {responses}"
            )

    def test_x_real_ip_rotada_no_evade_limite(self):
        """Rotar X-Real-IP tampoco debe evadir el rate limiting."""
        with TestClient(server.app, base_url="http://localhost") as client:
            responses = []
            for i in range(7):
                resp = client.post(
                    "/api/login",
                    json=self.LOGIN_PAYLOAD,
                    headers={"X-Real-IP": f"198.51.100.{i}"},
                )
                responses.append(resp.status_code)

            assert 429 in responses, (
                f"X-Real-IP rotado eludió el rate limit; estados: {responses}"
            )

    def test_cf_connecting_ip_unica_alcanza_limite(self):
        """
        Con la misma CF-Connecting-IP en todas las peticiones el rate limit
        se aplica correctamente — el contador acumula todos los intentos.
        """
        with TestClient(server.app, base_url="http://localhost") as client:
            responses = []
            for _ in range(7):
                resp = client.post(
                    "/api/login",
                    json=self.LOGIN_PAYLOAD,
                    headers={"CF-Connecting-IP": "203.0.113.77"},
                )
                responses.append(resp.status_code)

            assert 429 in responses, (
                f"Una sola CF-Connecting-IP no activó el rate limit; estados: {responses}"
            )

    def test_cf_connecting_ip_distintas_tienen_ventanas_separadas(self):
        """
        Dos clientes legítimos con CF-Connecting-IP distintas tienen contadores
        de rate limit por IP independientes; uno no queda bloqueado solo por los
        intentos de otro.

        Nota: el tracker de usuario (por hash de nombre de usuario) es compartido
        por diseño para detectar credential stuffing. Por eso IP B usa un nombre
        de usuario diferente, lo que refleja el escenario real donde distintos
        clientes intentan acceder con sus propias cuentas.
        """
        with TestClient(server.app, base_url="http://localhost") as client:
            # IP A agota su cuota con el usuario X
            for _ in range(7):
                client.post(
                    "/api/login",
                    json={"username": "victim_user_rl", "password": "WrongPass1!"},
                    headers={"CF-Connecting-IP": "203.0.113.10"},
                )

            # IP B con un usuario distinto no debe estar bloqueada por los
            # intentos de IP A (los contadores de IP son independientes)
            first_resp_b = client.post(
                "/api/login",
                json={"username": "other_user_rl", "password": "WrongPass2!"},
                headers={"CF-Connecting-IP": "203.0.113.20"},
            )
            assert first_resp_b.status_code != 429, (
                "Una IP diferente fue bloqueada por los intentos de otra IP "
                f"(estado obtenido: {first_resp_b.status_code})"
            )

    def test_sin_cloudflare_limite_se_aplica_a_conexion_directa(self):
        """
        Sin cabeceras Cloudflare el rate limit se aplica a la IP de la
        conexión directa (127.0.0.1 en TestClient), sin importar las
        cabeceras de proxy que se incluyan.
        """
        with TestClient(server.app, base_url="http://localhost") as client:
            responses = []
            for i in range(7):
                resp = client.post(
                    "/api/login",
                    json=self.LOGIN_PAYLOAD,
                    # Sin CF-Connecting-IP; solo cabeceras de proxy falsas
                    headers={
                        "X-Forwarded-For": f"10.20.30.{i}",
                        "X-Real-IP": f"10.20.30.{i}",
                    },
                )
                responses.append(resp.status_code)

            assert 429 in responses, (
                "Sin Cloudflare el rate limit no se activó con cabeceras de proxy falsas; "
                f"estados: {responses}"
            )

    def test_repro_auth_03b_spoofed_headers_cannot_bypass_lockout_with_valid_password(
        self,
    ):
        """
        SEG-AUTH-01 (repro auth/03b): tras agotar el límite, rotar cabeceras proxy
        no debe permitir login exitoso ni para admin ni con credenciales correctas.
        """
        username = "rl_fluxi_repro"
        password = "anthem115!Aa"
        server.rag_engine.db_messages.register_user(
            username,
            password,
            role="admin",
            email="fluxi_rl@test.test",
            email_verified=True,
        )
        wrong_payload = {"username": username, "password": "wrongpass"}
        right_payload = {"username": username, "password": password}

        with TestClient(server.app, base_url="http://localhost") as client:
            for _ in range(6):
                client.post("/api/login", json=wrong_payload)

            bypass = client.post(
                "/api/login",
                json=right_payload,
                headers={
                    "X-Forwarded-For": "203.0.113.7",
                    "X-Real-IP": "203.0.113.8",
                    "X-Client-IP": "203.0.113.9",
                    "True-Client-IP": "203.0.113.10",
                    "Forwarded": "for=203.0.113.11;proto=https",
                },
            )
            assert bypass.status_code == 429, (
                "El bypass con cabeceras proxy + credenciales válidas debe permanecer bloqueado"
            )
            assert bypass.headers.get("Retry-After")

    def test_username_lockout_survives_cf_connecting_ip_rotation(self):
        """
        El tracker por username bloquea credential stuffing aunque roten CF-Connecting-IP.
        """
        username = "rl_stuffing_victim"
        wrong_payload = {"username": username, "password": "WrongPass1!"}

        with TestClient(server.app, base_url="http://localhost") as client:
            for i in range(6):
                client.post(
                    "/api/login",
                    json=wrong_payload,
                    headers={"CF-Connecting-IP": f"198.51.100.{i}"},
                )

            still_blocked = client.post(
                "/api/login",
                json=wrong_payload,
                headers={"CF-Connecting-IP": "198.51.100.99"},
            )
            assert still_blocked.status_code == 429
