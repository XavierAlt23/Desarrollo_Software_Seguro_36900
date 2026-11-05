import os
import tempfile
from pathlib import Path
from uuid import UUID

import httpx
import pytest

# La configuración debe fijarse ANTES de importar la aplicación
_TMP = tempfile.mkdtemp(prefix="stego-tests-")
os.environ["DATABASE_URL"] = f"sqlite:///{Path(_TMP, 'test.db').as_posix()}"
os.environ["STORAGE_DIR"] = str(Path(_TMP, "storage"))
os.environ["SERVICE_API_KEY"] = "test-service-key"
os.environ["AUTH_SERVICE_URL"] = "http://auth.test"
os.environ["ENABLE_DOCS"] = "true"
os.environ.pop("JWT_PUBLIC_KEY", None)

from fastapi.testclient import TestClient  # noqa: E402

from app.api.v1 import steganography  # noqa: E402
from app.main import app  # noqa: E402

SAMPLES = Path(__file__).resolve().parent.parent / "samples"

ANALYST_ID = UUID("11111111-1111-4111-8111-111111111111")
OTHER_ANALYST_ID = UUID("22222222-2222-4222-8222-222222222222")
ADMIN_ID = UUID("33333333-3333-4333-8333-333333333333")
USER_ID = UUID("44444444-4444-4444-8444-444444444444")

# token -> (subject_id, roles)
TOKENS = {
    "tok-analyst": (ANALYST_ID, ["ANALYST"]),
    "tok-analyst2": (OTHER_ANALYST_ID, ["ANALYST"]),
    "tok-admin": (ADMIN_ID, ["ADMIN"]),
    "tok-user": (USER_ID, ["USER"]),
}
ANALYZE_ROLES = {"ADMIN", "ANALYST"}
READ_ROLES = {"ADMIN", "ANALYST"}

calls: list[dict] = []
auth_state = {"down": False, "bad_json": False, "wrong_action": False, "service_key_ok": True}


def _auth_handler(request: httpx.Request) -> httpx.Response:
    import json

    if auth_state["down"]:
        raise httpx.ConnectError("AUTH caído", request=request)

    body = json.loads(request.content)
    calls.append({"headers": dict(request.headers), "body": body})

    if request.headers.get("x-service-key") != "test-service-key":
        return httpx.Response(401, json={"detail": "servicio no autenticado"})

    token = body["subject_token"]
    if token not in TOKENS:
        return httpx.Response(401, json={"detail": "token inválido"})

    if auth_state["bad_json"]:
        return httpx.Response(200, text="no es json")

    subject_id, roles = TOKENS[token]
    action = body["action"]
    allowed_roles = ANALYZE_ROLES if action == "steganography.analyze" else READ_ROLES
    allowed = bool(set(roles) & allowed_roles)
    return httpx.Response(
        200,
        json={
            "subject_id": str(subject_id),
            "action": "otra.accion" if auth_state["wrong_action"] else action,
            "allowed": allowed,
            "reason": "active_role_grants_permission" if allowed else "no_active_role",
            "roles": roles,
        },
    )


@pytest.fixture()
def client():
    with TestClient(app) as test_client:
        app.state.auth_client = httpx.AsyncClient(
            transport=httpx.MockTransport(_auth_handler), base_url="http://auth.test"
        )
        calls.clear()
        steganography._recent_calls.clear()
        auth_state.update(down=False, bad_json=False, wrong_action=False)
        yield test_client


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def sample(name: str) -> bytes:
    return (SAMPLES / name).read_bytes()


def upload(client, name_or_bytes, token="tok-analyst", filename=None, content_type="image/png"):
    data = sample(name_or_bytes) if isinstance(name_or_bytes, str) else name_or_bytes
    filename = filename or (name_or_bytes if isinstance(name_or_bytes, str) else "x.png")
    return client.post(
        "/api/steganography/analyze",
        files={"file": (filename, data, content_type)},
        headers=bearer(token) if token else {},
    )
