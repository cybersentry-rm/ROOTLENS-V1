from fastapi.testclient import TestClient

from app.api.routes.auth import get_auth_store
from app.api.routes.investigations import get_investigation_store
from app.main import app
from app.services.auth import AuthStore
from app.services.history import InvestigationStore


def test_registration_login_and_revocation(tmp_path) -> None:
    database_path = tmp_path / "auth.sqlite3"
    app.dependency_overrides[get_auth_store] = lambda: AuthStore(database_path, 60)
    app.dependency_overrides[get_investigation_store] = lambda: InvestigationStore(database_path)
    with TestClient(app) as client:
        credentials = {"email": "analyst@example.com", "password": "correct-horse-battery"}
        assert client.post("/api/v1/auth/register", json=credentials).status_code == 201
        duplicate = client.post("/api/v1/auth/register", json=credentials)
        assert duplicate.status_code == 409

        login = client.post("/api/v1/auth/login", json=credentials)
        assert login.status_code == 200
        token = login.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        assert client.get("/api/v1/auth/me", headers=headers).json()["email"] == credentials["email"]
        assert client.post("/api/v1/auth/logout", headers=headers).status_code == 204
        assert client.get("/api/v1/auth/me", headers=headers).status_code == 401
    app.dependency_overrides.clear()


def test_investigations_require_authentication_and_are_user_scoped(tmp_path) -> None:
    database_path = tmp_path / "investigations.sqlite3"
    app.dependency_overrides[get_auth_store] = lambda: AuthStore(database_path)
    app.dependency_overrides[get_investigation_store] = lambda: InvestigationStore(database_path)
    with TestClient(app) as client:
        response = client.post(
            "/api/v1/investigations",
            files=[("files", ("server.log", b"ERROR database connection timed out\n", "text/plain"))],
        )
        assert response.status_code == 401

        credentials_a = {"email": "a@example.com", "password": "first-secure-password"}
        credentials_b = {"email": "b@example.com", "password": "second-secure-password"}
        for credentials in (credentials_a, credentials_b):
            assert client.post("/api/v1/auth/register", json=credentials).status_code == 201
        token_a = client.post("/api/v1/auth/login", json=credentials_a).json()["access_token"]
        token_b = client.post("/api/v1/auth/login", json=credentials_b).json()["access_token"]
        created = client.post(
            "/api/v1/investigations",
            headers={"Authorization": f"Bearer {token_a}"},
            files=[("files", ("server.log", b"ERROR database connection timed out\n", "text/plain"))],
        )
        assert created.status_code == 201
        investigation_id = created.json()["investigation_id"]
        assert client.get(
            "/api/v1/investigations", headers={"Authorization": f"Bearer {token_b}"}
        ).json()["count"] == 0
        assert client.get(
            f"/api/v1/investigations/{investigation_id}",
            headers={"Authorization": f"Bearer {token_b}"},
        ).status_code == 404
    app.dependency_overrides.clear()


def test_register_rejects_invalid_email_and_short_password(tmp_path) -> None:
    app.dependency_overrides[get_auth_store] = lambda: AuthStore(tmp_path / "auth.sqlite3")
    with TestClient(app) as client:
        invalid_email = client.post(
            "/api/v1/auth/register",
            json={"email": "not-an-email", "password": "long-enough-password"},
        )
        short_password = client.post(
            "/api/v1/auth/register",
            json={"email": "analyst@example.com", "password": "short"},
        )
        assert invalid_email.status_code == 422
        assert short_password.status_code == 422
    app.dependency_overrides.clear()
