import json

import pytest
from fastapi.testclient import TestClient

from app.api.routes.auth import get_auth_store
from app.api.routes.investigations import get_investigation_store
from app.config.settings import Settings, get_settings
from app.main import app
from app.services.auth import AuthStore
from app.services.history import InvestigationStore


@pytest.fixture
def client(tmp_path):
    database_path = tmp_path / "investigations.sqlite3"
    app.dependency_overrides[get_investigation_store] = lambda: InvestigationStore(database_path)
    app.dependency_overrides[get_auth_store] = lambda: AuthStore(database_path)
    with TestClient(app) as test_client:
        response = test_client.post(
            "/api/v1/auth/register",
            json={"email": "analyst@example.com", "password": "secure-example-password"},
        )
        assert response.status_code == 201
        token = test_client.post(
            "/api/v1/auth/login",
            json={"email": "analyst@example.com", "password": "secure-example-password"},
        ).json()["access_token"]
        test_client.headers["Authorization"] = f"Bearer {token}"
        yield test_client
    app.dependency_overrides.clear()


def test_upload_runs_analysis_persists_history_and_exports_reports(client: TestClient) -> None:
    log_data = (
        b"2025-04-03T10:00:00Z ERROR database connection timed out\n"
        b"2025-04-03T10:00:02Z ERROR uncaught exception in request handler\n"
    )
    response = client.post(
        "/api/v1/investigations",
        files=[("files", ("server.log", log_data, "text/plain"))],
    )

    assert response.status_code == 201
    analysis = response.json()
    assert analysis["summary"]["total_events"] == 2
    assert {finding["rule_id"] for finding in analysis["findings"]} >= {
        "database-connectivity",
        "application-crash",
    }
    db_finding = next(f for f in analysis["findings"] if f["rule_id"] == "database-connectivity")
    assert db_finding["supporting_evidence"][0]["original_line"].startswith("2025-04-03")
    assert db_finding["root_cause_candidates"][0]["score"] < 1
    assert "hypothesis" in db_finding["conclusion"]
    assert analysis["correlations"]

    investigation_id = analysis["investigation_id"]
    assert client.get(f"/api/v1/investigations/{investigation_id}").json() == analysis
    assert client.get("/api/v1/investigations").json()["count"] == 1
    assert (
        client.get(f"/api/v1/investigations/{investigation_id}/events").json()["events"]
        == analysis["events"]
    )

    finding_id = db_finding["finding_id"]
    simple = client.get(
        f"/api/v1/investigations/{investigation_id}/findings/{finding_id}?mode=simple"
    )
    assert simple.status_code == 200
    assert simple.json()["explanation_mode"] == "simple"
    assert simple.json()["selected_explanation"] == db_finding["explanation"]["simple"]

    json_response = client.get(f"/api/v1/investigations/{investigation_id}/report?format=json")
    assert json_response.status_code == 200
    assert json.loads(json_response.content)["investigation_id"] == investigation_id
    pdf_response = client.get(f"/api/v1/investigations/{investigation_id}/report?format=pdf")
    assert pdf_response.status_code == 200
    assert pdf_response.content.startswith(b"%PDF-1.4")
    xref_offset = int(pdf_response.content.rsplit(b"startxref\n", 1)[1].splitlines()[0])
    assert pdf_response.content[xref_offset:].startswith(b"xref\n")
    xref_lines = pdf_response.content[xref_offset:].splitlines()
    object_count = int(xref_lines[1].split()[1])
    object_offsets = xref_lines[3 : 2 + object_count]
    for object_id, entry in enumerate(object_offsets, start=1):
        offset = int(entry[:10])
        assert pdf_response.content[offset:].startswith(f"{object_id} 0 obj\n".encode())

    assert client.delete(f"/api/v1/investigations/{investigation_id}").status_code == 204
    assert client.get(f"/api/v1/investigations/{investigation_id}").status_code == 404


def test_validate_endpoint_returns_preview_without_saving_history(client: TestClient) -> None:
    response = client.post(
        "/api/v1/investigations/validate",
        files=[("files", ("sample.txt", b"INFO service started\n", "text/plain"))],
    )

    assert response.status_code == 200
    assert response.json()["valid"] is True
    assert response.json()["event_count"] == 1
    assert client.get("/api/v1/investigations").json()["count"] == 0


def test_upload_rejects_unsupported_and_oversized_files(client: TestClient) -> None:
    missing = client.post("/api/v1/investigations")
    assert missing.status_code == 400
    assert missing.json()["detail"]["code"] == "no_files"

    unsupported = client.post(
        "/api/v1/investigations",
        files=[("files", ("payload.exe", b"data", "application/octet-stream"))],
    )
    assert unsupported.status_code == 422
    assert unsupported.json()["detail"]["code"] == "invalid_log_file"

    app.dependency_overrides[get_settings] = lambda: Settings(
        max_upload_size_bytes=4,
        max_request_size_bytes=10,
    )
    oversized = client.post(
        "/api/v1/investigations/validate",
        files=[("files", ("sample.log", b"12345", "text/plain"))],
    )
    assert oversized.status_code == 413
    assert oversized.json()["detail"]["code"] == "file_too_large"
