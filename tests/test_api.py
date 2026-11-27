import io
import zipfile

import pytest
from fastapi.testclient import TestClient

from sentinelai import api
from sentinelai.config import Settings

CODE = {"filename": "app.py", "code": "eval(data)\n"}


def make_client(tmp_path, **options):
    settings = Settings(
        database_path=str(tmp_path / "test.db"), check_dependencies=False, **options
    )
    return TestClient(api.create_app(settings), base_url="http://localhost")


@pytest.fixture
def client(tmp_path):
    return make_client(tmp_path)


def test_scan_and_follow_up(client):
    response = client.post("/api/scans/code", json=CODE)
    assert response.status_code == 201
    scan = response.json()
    finding = scan["findings"][0]
    assert finding["rule_id"] == "PY001"

    base = f"/api/scans/{scan['id']}"
    assert client.get(base).json() == scan
    assert client.get("/api/scans").json()[0]["id"] == scan["id"]
    explanation = client.post(f"{base}/findings/{finding['id']}/explain")
    assert "How to fix it" in explanation.json()["text"]
    answer = client.post(f"{base}/ask", json={"question": "what first?"})
    assert "Fix these first" in answer.json()["text"]
    report = client.get(f"{base}/report?format=sarif")
    assert report.headers["content-disposition"].endswith('.sarif"')
    assert client.get(f"{base}/report?format=exe").status_code == 422
    assert client.delete(base).status_code == 204
    assert client.get(base).status_code == 404


def test_zip_upload(client):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("src/app.js", "eval(input)")
    files = {"file": ("project.zip", buffer.getvalue(), "application/zip")}
    response = client.post("/api/scans/upload", files=files)
    assert response.status_code == 201
    assert response.json()["findings"][0]["path"] == "src/app.js"


@pytest.mark.parametrize(
    "name, data", [("bad.zip", b"nope"), ("photo.png", b"abc"), ("a.py", b"\x00")]
)
def test_bad_uploads_are_rejected(client, name, data):
    response = client.post("/api/scans/upload", files={"file": (name, data)})
    assert response.status_code == 422


def test_large_request_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(api, "MAX_BODY_BYTES", 100)
    client = make_client(tmp_path)
    big = {"filename": "a.py", "code": "x" * 500}
    assert client.post("/api/scans/code", json=big).status_code == 413

    def chunks():
        for _ in range(10):
            yield b"x" * 50

    assert client.post("/api/scans/code", content=chunks()).status_code == 413


def test_cross_site_writes_are_blocked(client):
    evil = {"Origin": "https://evil.example"}
    assert client.post("/api/scans/code", json=CODE, headers=evil).status_code == 403
    same = {"Origin": "http://localhost"}
    assert client.post("/api/scans/code", json=CODE, headers=same).status_code == 201


def test_unknown_host_is_rejected(client):
    assert client.get("/health", headers={"Host": "evil.example"}).status_code == 400


def test_security_headers(client):
    headers = client.get("/health").headers
    assert "default-src 'self'" in headers["content-security-policy"]
    assert headers["x-content-type-options"] == "nosniff"


def test_api_key_is_enforced(tmp_path):
    client = make_client(tmp_path, api_key="test-key")
    assert client.get("/api/scans").status_code == 401
    assert client.get("/api/scans", headers={"X-API-Key": "wrong"}).status_code == 401
    assert client.get("/api/scans", headers={"X-API-Key": "test-key"}).status_code == 200
    assert client.get("/health").json()["auth_required"] is True
