import io
import os
from pathlib import Path

import pytest
from PIL import Image

from app.core.config import settings
from tests.conftest import (
    ADMIN_ID,
    ANALYST_ID,
    auth_state,
    bearer,
    calls,
    sample,
    upload,
)


def _quarantine_files():
    directory = Path(settings.STORAGE_DIR, "quarantine")
    return list(directory.glob("*")) if directory.exists() else []


# ---------------------------------------------------------------- T03
class TestAuthentication:
    def test_sin_token_401(self, client):
        r = upload(client, "clean.png", token=None)
        assert r.status_code == 401
        assert calls == []  # ni siquiera se consultó a AUTH

    def test_esquema_invalido_401(self, client):
        r = client.post(
            "/api/steganography/analyze",
            files={"file": ("a.png", sample("clean.png"), "image/png")},
            headers={"Authorization": "Basic abc"},
        )
        assert r.status_code == 401

    def test_token_invalido_401(self, client):
        r = upload(client, "clean.png", token="token-manipulado")
        assert r.status_code == 401

    def test_401_antes_de_procesar_el_cuerpo(self, client):
        # cuerpo basura: debe responder 401, no 422
        r = client.post(
            "/api/steganography/analyze",
            content=b"no-es-multipart",
            headers={"Content-Type": "multipart/form-data; boundary=zzz"},
        )
        assert r.status_code == 401


# ---------------------------------------------------------------- T04
class TestAuthorization:
    def test_rol_user_403(self, client):
        before = len(_quarantine_files())
        r = upload(client, "clean.png", token="tok-user")
        assert r.status_code == 403
        assert len(_quarantine_files()) == before

    def test_analyst_y_admin_permitidos(self, client):
        assert upload(client, "clean.png", token="tok-analyst").status_code == 201
        assert upload(client, "clean.png", token="tok-admin").status_code == 201

    def test_stego_se_identifica_ante_auth(self, client):
        upload(client, "clean.png")
        assert calls[0]["headers"]["x-service-key"] == "test-service-key"
        assert calls[0]["body"]["action"] == "steganography.analyze"

    def test_el_cliente_no_puede_inyectar_permisos(self, client):
        r = client.post(
            "/api/steganography/analyze",
            files={"file": ("a.png", sample("clean.png"), "image/png")},
            headers={**bearer("tok-user"), "X-Roles": "ADMIN", "X-User-Id": str(ADMIN_ID)},
        )
        assert r.status_code == 403


# ---------------------------------------------------------------- T08
class TestFailSafe:
    def test_auth_caido_no_procesa(self, client):
        before = len(_quarantine_files())
        auth_state["down"] = True
        r = upload(client, "clean.png")
        assert r.status_code == 503
        assert len(_quarantine_files()) == before

    def test_respuesta_invalida_de_auth_deniega(self, client):
        auth_state["bad_json"] = True
        assert upload(client, "clean.png").status_code == 503

    def test_decision_de_otra_accion_deniega(self, client):
        auth_state["wrong_action"] = True
        assert upload(client, "clean.png").status_code == 503


# ---------------------------------------------------------------- T09
class TestDetection:
    def test_imagen_limpia_sin_indicios(self, client):
        r = upload(client, "clean.png")
        assert r.status_code == 201, r.text
        body = r.json()
        assert body["status"] == "sin_indicios"
        assert body["action"] == "ninguna"
        assert body["technique"].startswith("lsb")
        assert len(body["sha256"]) == 64
        assert body["user_id"] == str(ANALYST_ID)
        assert body["indicators"]["anomaly_score"] < settings.LSB_THRESHOLD_INCONCLUSIVE
        assert "limitations" in body

    def test_bmp_limpio(self, client):
        r = upload(client, "clean.bmp", content_type="image/bmp")
        assert r.status_code == 201, r.text
        assert r.json()["status"] == "sin_indicios"

    @pytest.mark.parametrize("name", ["lsb_25.png", "lsb_50.png", "lsb_100.png"])
    def test_lsb_detectado_y_en_cuarentena(self, client, name):
        r = upload(client, name)
        assert r.status_code == 201, r.text
        body = r.json()
        assert body["status"] == "sospechoso"
        assert body["action"] == "cuarentena"
        assert body["indicators"]["anomaly_score"] >= settings.LSB_THRESHOLD_SUSPECT
        assert len(_quarantine_files()) >= 1

    def test_puntaje_crece_con_la_carga(self, client):
        scores = [
            upload(client, n).json()["indicators"]["anomaly_score"]
            for n in ("clean.png", "lsb_25.png", "lsb_50.png", "lsb_100.png")
        ]
        assert scores == sorted(scores)

    def test_resultado_no_expone_ruta_de_cuarentena(self, client):
        body = upload(client, "lsb_100.png").json()
        assert "quarantine_path" not in body
        assert "quarantine" not in str(body)

    def test_limpia_no_se_conserva(self, client):
        before = len(_quarantine_files())
        upload(client, "clean.png")
        assert len(_quarantine_files()) == before

    def test_mismo_archivo_mismo_hash(self, client):
        a = upload(client, "clean.png").json()["sha256"]
        b = upload(client, "clean.png").json()["sha256"]
        assert a == b


# ---------------------------------------------------------------- T10
class TestInvalidFiles:
    def test_extension_no_admitida_415(self, client):
        r = upload(client, sample("clean.png"), filename="foto.jpg", content_type="image/jpeg")
        assert r.status_code == 415

    def test_ejecutable_renombrado_png_415(self, client):
        before = len(_quarantine_files())
        r = upload(client, b"MZ\x90\x00" + b"\x00" * 500, filename="virus.png")
        assert r.status_code == 415
        assert len(_quarantine_files()) == before  # no se persiste nada

    def test_texto_renombrado_png_415(self, client):
        assert upload(client, b"hola mundo", filename="a.png").status_code == 415

    def test_png_con_extension_bmp_415(self, client):
        r = upload(client, sample("clean.png"), filename="a.bmp", content_type="image/bmp")
        assert r.status_code == 415

    def test_content_type_incoherente_415(self, client):
        r = upload(client, "clean.png", content_type="application/x-msdownload")
        assert r.status_code == 415

    def test_imagen_truncada_422(self, client):
        r = upload(client, sample("clean.png")[:3000], filename="t.png")
        assert r.status_code == 422

    def test_archivo_vacio_422(self, client):
        assert upload(client, b"", filename="v.png").status_code == 422

    def test_demasiado_grande_413(self, client, monkeypatch):
        monkeypatch.setattr(settings, "MAX_UPLOAD_BYTES", 10_000)
        r = upload(client, "clean.png")
        assert r.status_code == 413

    def test_bomba_de_descompresion_413(self, client, monkeypatch):
        monkeypatch.setattr(settings, "MAX_IMAGE_PIXELS", 10_000)
        r = upload(client, "clean.png")  # 800x600 = 480000 px
        assert r.status_code == 413

    def test_sin_campo_file_422(self, client):
        r = client.post(
            "/api/steganography/analyze",
            files={"otro": ("a.png", sample("clean.png"), "image/png")},
            headers=bearer("tok-analyst"),
        )
        assert r.status_code == 422

    def test_nombre_malicioso_se_sanea(self, client):
        r = upload(client, "clean.png", filename="../../etc/pass wd<script>.png")
        assert r.status_code == 201
        name = r.json()["filename"]
        assert "/" not in name and "<" not in name and " " not in name

    def test_limite_de_tasa_429(self, client, monkeypatch):
        monkeypatch.setattr(settings, "ANALYZE_RATE_LIMIT_PER_MINUTE", 2)
        assert upload(client, "clean.png").status_code == 201
        assert upload(client, "clean.png").status_code == 201
        assert upload(client, "clean.png").status_code == 429


# ---------------------------------------------------------------- T11
class TestResults:
    def _create(self, client, token="tok-analyst"):
        return upload(client, "clean.png", token=token).json()["analysis_id"]

    def test_propietario_puede_consultar(self, client):
        analysis_id = self._create(client)
        r = client.get(f"/api/steganography/results/{analysis_id}", headers=bearer("tok-analyst"))
        assert r.status_code == 200
        assert r.json()["analysis_id"] == analysis_id

    def test_analisis_ajeno_403(self, client):
        analysis_id = self._create(client, "tok-analyst")
        r = client.get(f"/api/steganography/results/{analysis_id}", headers=bearer("tok-analyst2"))
        assert r.status_code == 403

    def test_admin_puede_consultar_ajenos(self, client):
        analysis_id = self._create(client, "tok-analyst")
        r = client.get(f"/api/steganography/results/{analysis_id}", headers=bearer("tok-admin"))
        assert r.status_code == 200

    def test_sin_token_401(self, client):
        analysis_id = self._create(client)
        assert client.get(f"/api/steganography/results/{analysis_id}").status_code == 401

    def test_rol_user_403(self, client):
        analysis_id = self._create(client)
        r = client.get(f"/api/steganography/results/{analysis_id}", headers=bearer("tok-user"))
        assert r.status_code == 403

    def test_inexistente_404(self, client):
        r = client.get(
            "/api/steganography/results/99999999-9999-4999-8999-999999999999",
            headers=bearer("tok-admin"),
        )
        assert r.status_code == 404

    def test_id_no_uuid_422(self, client):
        r = client.get("/api/steganography/results/abc", headers=bearer("tok-admin"))
        assert r.status_code == 422


# ---------------------------------------------------------------- T12
class TestAuditLogs:
    def test_bitacora_no_contiene_token(self, client, caplog):
        import logging

        with caplog.at_level(logging.INFO):
            upload(client, "clean.png", token="tok-analyst")
            upload(client, "clean.png", token="token-manipulado")
            upload(client, "clean.png", token=None)
        text = caplog.text
        assert "tok-analyst" not in text
        assert "token-manipulado" not in text
        assert "event=analysis_done" in text
        assert "event=access_denied" in text
        assert "sha256=" in text


class TestSecurityHeaders:
    def test_cabeceras(self, client):
        r = client.get("/health")
        assert r.status_code == 200
        assert r.headers["x-content-type-options"] == "nosniff"
        assert r.headers["cache-control"] == "no-store"

    def test_openapi_disponible(self, client):
        spec = client.get("/openapi.json").json()
        assert "/api/steganography/analyze" in spec["paths"]
        assert "/api/steganography/results/{analysis_id}" in spec["paths"]
