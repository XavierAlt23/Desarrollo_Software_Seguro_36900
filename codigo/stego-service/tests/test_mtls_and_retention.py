"""
Canal seguro hacia AUTH (TLS 1.3 + mTLS), estado `error` y retención de la
cuarentena. Los certificados se generan en la propia prueba.
"""

import asyncio
import datetime as dt
import http.server
import json
import os
import ssl
import threading
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from fastapi import HTTPException

from app.clients.auth_service import build_auth_client, check_authorization
from app.core.config import settings
from app.db.session import SessionLocal
from app.models.analysis import Analysis
from app.services.quarantine import purge_expired
from tests.conftest import ANALYST_ID, bearer, sample, upload

SUBJECT = "11111111-1111-4111-8111-111111111111"


# ------------------------------------------------------------ certificados
def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _pem_cert(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def _pem_key(key):
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )


def _make_ca(cn="Test CA"):
    key = _key()
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(_name(cn))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _issue(ca_key, ca_cert, cn, usage, san=None):
    key = _key()
    now = dt.datetime.now(dt.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
    )
    if san:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False
        )
    return key, builder.sign(ca_key, hashes.SHA256())


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    d = tmp_path_factory.mktemp("pki")
    ca_key, ca = _make_ca()
    srv_key, srv = _issue(ca_key, ca, "auth", ExtendedKeyUsageOID.SERVER_AUTH, san="localhost")
    cli_key, cli = _issue(ca_key, ca, "stego-service", ExtendedKeyUsageOID.CLIENT_AUTH)
    _, other_ca = _make_ca("CA no confiable")

    files = {
        "ca": d / "ca.crt",
        "other_ca": d / "other_ca.crt",
        "srv_cert": d / "srv.crt",
        "srv_key": d / "srv.key",
        "cli_cert": d / "cli.crt",
        "cli_key": d / "cli.key",
    }
    files["ca"].write_bytes(_pem_cert(ca))
    files["other_ca"].write_bytes(_pem_cert(other_ca))
    files["srv_cert"].write_bytes(_pem_cert(srv))
    files["srv_key"].write_bytes(_pem_key(srv_key))
    files["cli_cert"].write_bytes(_pem_cert(cli))
    files["cli_key"].write_bytes(_pem_key(cli_key))
    return {k: str(v) for k, v in files.items()}


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        out = json.dumps(
            {
                "subject_id": SUBJECT,
                "action": body["action"],
                "allowed": True,
                "reason": "active_role_grants_permission",
                "roles": ["ANALYST"],
            }
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def mtls_server(pki):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(pki["srv_cert"], pki["srv_key"])
    context.load_verify_locations(pki["ca"])
    context.verify_mode = ssl.CERT_REQUIRED  # exige certificado de cliente

    server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()


def _configure(monkeypatch, port, pki, *, ca="ca", client=True, require=True, scheme="https"):
    monkeypatch.setattr(settings, "AUTH_SERVICE_URL", f"{scheme}://localhost:{port}")
    monkeypatch.setattr(settings, "AUTH_CA_CERT_PATH", pki[ca])
    monkeypatch.setattr(settings, "AUTH_CLIENT_CERT_PATH", pki["cli_cert"] if client else "")
    monkeypatch.setattr(settings, "AUTH_CLIENT_KEY_PATH", pki["cli_key"] if client else "")
    monkeypatch.setattr(settings, "AUTH_REQUIRE_TLS", require)


async def _call():
    client = build_auth_client()
    try:
        return await check_authorization(client, "tok", "steganography.analyze", None, None)
    finally:
        await client.aclose()


# ------------------------------------------------------------------- mTLS
class TestMutualTls:
    def test_con_certificado_de_cliente_funciona(self, monkeypatch, mtls_server, pki):
        _configure(monkeypatch, mtls_server, pki)
        decision = asyncio.run(_call())
        assert decision.allowed is True
        assert str(decision.subject_id) == SUBJECT

    def test_sin_certificado_de_cliente_el_servidor_rechaza_el_handshake(
        self, monkeypatch, mtls_server, pki
    ):
        _configure(monkeypatch, mtls_server, pki, client=False, require=False)
        with pytest.raises(HTTPException) as exc:
            asyncio.run(_call())
        assert exc.value.status_code == 503  # falla cerrada

    def test_ca_no_confiable_se_rechaza(self, monkeypatch, mtls_server, pki):
        _configure(monkeypatch, mtls_server, pki, ca="other_ca")
        with pytest.raises(HTTPException) as exc:
            asyncio.run(_call())
        assert exc.value.status_code == 503

    def test_http_plano_contra_el_puerto_tls_falla(self, monkeypatch, mtls_server, pki):
        _configure(monkeypatch, mtls_server, pki, scheme="http", require=False)
        with pytest.raises(HTTPException) as exc:
            asyncio.run(_call())
        assert exc.value.status_code == 503

    def test_exigir_tls_rechaza_una_url_http(self, monkeypatch, pki):
        _configure(monkeypatch, 3001, pki, scheme="http", require=True)
        with pytest.raises(RuntimeError, match="https"):
            build_auth_client()

    def test_exigir_tls_sin_certificado_de_cliente_no_inicia(self, monkeypatch, pki):
        _configure(monkeypatch, 3443, pki, client=False, require=True)
        with pytest.raises(RuntimeError, match="CLIENT"):
            build_auth_client()


# ------------------------------------------------------------ estado error
class TestErrorStatus:
    def test_si_el_analisis_falla_se_registra_error_y_se_rechaza(self, client, monkeypatch):
        from app.services import lsb_analysis

        def boom(*args, **kwargs):
            raise RuntimeError("fallo interno con detalles que no deben salir")

        monkeypatch.setattr(lsb_analysis, "analyze_lsb", boom)

        r = upload(client, "clean.png")
        assert r.status_code == 201, r.text
        body = r.json()
        assert body["status"] == "error"
        assert body["action"] == "rechazo"
        assert "detalles" not in r.text  # no se filtran detalles internos

        fetched = client.get(
            f"/api/steganography/results/{body['analysis_id']}", headers=bearer("tok-analyst")
        )
        assert fetched.json()["status"] == "error"


# ------------------------------------------------------------- retención
def _record(path, age_days):
    return Analysis(
        user_id=ANALYST_ID,
        filename="x.png",
        sha256="a" * 64,
        content_type="image/png",
        size_bytes=10,
        technique="t",
        indicators={},
        status="sospechoso",
        action="cuarentena",
        limitations="l",
        quarantine_path=path,
        created_at=dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=age_days),
    )


class TestQuarantineRetention:
    @pytest.fixture(autouse=True)
    def _cleanup(self):
        """No deja archivos ni registros que afecten a otras pruebas."""
        self.created = []
        yield
        for path in self.created:
            path.unlink(missing_ok=True)
        db = SessionLocal()
        try:
            db.query(Analysis).filter(Analysis.filename == "x.png").delete()
            db.commit()
        finally:
            db.close()

    def _file(self, name):
        directory = Path(settings.STORAGE_DIR, "quarantine")
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / name
        path.write_bytes(b"datos")
        self.created.append(path)
        return path

    def test_elimina_solo_lo_vencido_y_conserva_el_registro(self, client):
        old = self._file("viejo.bin")
        fresh = self._file("reciente.bin")
        db = SessionLocal()
        try:
            a = _record("quarantine/viejo.bin", settings.QUARANTINE_RETENTION_DAYS + 1)
            b = _record("quarantine/reciente.bin", 1)
            db.add_all([a, b])
            db.commit()

            assert purge_expired(db) >= 1

            db.refresh(a)
            db.refresh(b)
            assert not old.exists()
            assert fresh.exists()
            assert a.quarantine_path is None and a.sha256 == "a" * 64  # evidencia
            assert b.quarantine_path == "quarantine/reciente.bin"
        finally:
            db.close()

    def test_no_borra_fuera_del_almacen(self, client, tmp_path):
        outside = tmp_path / "importante.txt"
        outside.write_text("no tocar")
        relative = os.path.relpath(outside, settings.STORAGE_DIR)
        db = SessionLocal()
        try:
            row = _record(relative, settings.QUARANTINE_RETENTION_DAYS + 5)
            db.add(row)
            db.commit()
            purge_expired(db)
            db.refresh(row)
            assert outside.exists()  # path traversal contenido
            assert row.quarantine_path == relative
        finally:
            db.close()
