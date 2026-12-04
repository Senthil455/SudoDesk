from __future__ import annotations

import uuid

from fastapi.testclient import TestClient

from tests.conftest import ADMIN_EMAIL, ADMIN_PASSWORD, PASSWORD, register_and_login


def test_registration_login_me_and_logout(client: TestClient) -> None:
    email = f"auth-{uuid.uuid4().hex[:10]}@example.com"
    register = client.post(
        "/api/v1/auth/register",
        json={"email": email, "full_name": "  Alice   Operator ", "password": PASSWORD},
    )
    assert register.status_code == 201, register.text
    assert register.json()["user"]["full_name"] == "Alice Operator"

    login = client.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert login.status_code == 200
    payload = login.json()
    assert payload["user"]["email"] == email
    assert payload["csrf_token"]
    csrf = payload["csrf_token"]

    me = client.get("/api/v1/auth/me")
    assert me.status_code == 200
    assert me.json()["csrf_token"] == csrf
    assert "tools:use" in me.json()["permissions"]

    csrf_failure = client.patch("/api/v1/auth/profile", json={"full_name": "Changed Name"})
    assert csrf_failure.status_code == 403
    assert csrf_failure.json()["error"]["code"] == "csrf_failed"

    update = client.patch(
        "/api/v1/auth/profile",
        json={"full_name": "Alice Security"},
        headers={"X-CSRF-Token": csrf},
    )
    assert update.status_code == 200
    assert update.json()["full_name"] == "Alice Security"

    logout = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf})
    assert logout.status_code == 200
    assert client.get("/api/v1/auth/me").status_code == 401


def test_weak_registration_password_rejected(client: TestClient) -> None:
    response = client.post(
        "/api/v1/auth/register",
        json={
            "email": f"weak-{uuid.uuid4().hex[:10]}@example.com",
            "full_name": "Weak Password",
            "password": "password",
        },
    )
    assert response.status_code == 422
    assert "at least 10" in response.text


def test_duplicate_registration_rejected(client: TestClient) -> None:
    email = f"dupe-{uuid.uuid4().hex[:10]}@example.com"
    payload = {"email": email, "full_name": "Duplicate User", "password": PASSWORD}
    assert client.post("/api/v1/auth/register", json=payload).status_code == 201
    second = client.post("/api/v1/auth/register", json=payload)
    assert second.status_code == 409


def test_invalid_login_does_not_reveal_account_existence(client: TestClient) -> None:
    known = register_and_login(client)
    invalid_known = client.post(
        "/api/v1/auth/login", json={"email": known["email"], "password": "Wrong!Password123"}
    )
    invalid_unknown = client.post(
        "/api/v1/auth/login",
        json={"email": f"missing-{uuid.uuid4().hex[:8]}@example.com", "password": "Wrong!Password123"},
    )
    assert invalid_known.status_code == invalid_unknown.status_code == 401
    assert invalid_known.json()["error"]["message"] == invalid_unknown.json()["error"]["message"]


def test_password_reset_flow(client: TestClient) -> None:
    data = register_and_login(client)
    forgot = client.post("/api/v1/auth/forgot-password", json={"email": data["email"]})
    assert forgot.status_code == 200
    token = forgot.json()["reset_token"]
    assert token

    client.cookies.clear()
    reset = client.post(
        "/api/v1/auth/reset-password",
        json={"token": token, "new_password": "New!Passw0rd456"},
    )
    assert reset.status_code == 200, reset.text
    reused = client.post(
        "/api/v1/auth/reset-password",
        json={"token": token, "new_password": "Another!Passw0rd789"},
    )
    assert reused.status_code == 400
    assert client.post(
        "/api/v1/auth/login", json={"email": data["email"], "password": "New!Passw0rd456"}
    ).status_code == 200


def test_sessions_and_password_change(client: TestClient) -> None:
    data = register_and_login(client)
    csrf = data["csrf_token"]
    first_token = client.cookies.get("sudodesk_session")
    sessions = client.get("/api/v1/auth/sessions").json()
    assert len(sessions) == 1 and sessions[0]["current"] is True

    # Simulate a second browser session.
    second = client.post("/api/v1/auth/login", json={"email": data["email"], "password": PASSWORD})
    assert second.status_code == 200
    second_csrf = second.json()["csrf_token"]
    second_session_token = client.cookies.get("sudodesk_session")
    assert second_session_token != first_token
    assert len(client.get("/api/v1/auth/sessions").json()) == 2

    changed = client.post(
        "/api/v1/auth/change-password",
        json={"current_password": PASSWORD, "new_password": "Final!Passw0rd789"},
        headers={"X-CSRF-Token": second_csrf},
    )
    assert changed.status_code == 200
    # Current session remains valid; other session is revoked.
    assert client.get("/api/v1/auth/me").status_code == 200


def test_admin_login_and_rbac(client: TestClient) -> None:
    user = register_and_login(client)
    forbidden = client.get("/api/v1/admin/users")
    assert forbidden.status_code == 403

    client.cookies.clear()
    login = client.post("/api/v1/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD})
    assert login.status_code == 200
    client.headers["X-CSRF-Token"] = login.json()["csrf_token"]
    assert client.get("/api/v1/admin/users").status_code == 200
    assert "admin:users" in client.get("/api/v1/auth/me").json()["permissions"]

    demote_self = client.patch("/api/v1/admin/users/" + login.json()["user"]["id"], json={"role": "user"})
    assert demote_self.status_code == 409
    assert user["email"] != ADMIN_EMAIL


def test_preferences_are_persisted(client: TestClient) -> None:
    data = register_and_login(client)
    response = client.put(
        "/api/v1/auth/preferences",
        json={"preferences": {"theme": "dark", "defaultToolView": "grid"}},
        headers={"X-CSRF-Token": data["csrf_token"]},
    )
    assert response.status_code == 200
    me = client.get("/api/v1/auth/me").json()
    assert me["preferences"]["theme"] == "dark"


def test_reserved_lab_domains_are_usable_for_login(client: TestClient) -> None:
    """The bootstrap example uses admin@sudodesk.local; login must accept it."""
    email = f"lab-{uuid.uuid4().hex[:10]}@sudodesk.local"
    created = client.post(
        "/api/v1/auth/register",
        json={"email": email, "full_name": "Lab Operator", "password": PASSWORD},
    )
    assert created.status_code == 201, created.text
    # Normalisation is applied consistently (case and trailing space).
    login = client.post(
        "/api/v1/auth/login",
        json={"email": f"  {email.upper()} ", "password": PASSWORD},
    )
    assert login.status_code == 200, login.text
    assert login.json()["user"]["email"] == email


def test_invalid_email_is_rejected(client: TestClient) -> None:
    response = client.post(
        "/api/v1/auth/register",
        json={"email": "not-an-email", "full_name": "No Email", "password": PASSWORD},
    )
    assert response.status_code == 422
