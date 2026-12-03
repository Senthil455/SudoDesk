from __future__ import annotations

from fastapi.testclient import TestClient

from tests.conftest import ADMIN_EMAIL, ADMIN_PASSWORD, PASSWORD, register_and_login


def login_admin(client: TestClient) -> dict:
    data = register_and_login(client, admin=True)
    assert data["user"]["role"] == "admin"
    return data


def test_admin_stats_users_tools_system_and_audit(user_client: dict) -> None:
    client: TestClient = user_client["client"]
    admin = login_admin(client)

    stats = client.get("/api/v1/admin/stats")
    assert stats.status_code == 200
    stats_body = stats.json()
    assert stats_body["users_total"] >= 1
    assert stats_body["tools_enabled"] >= 25
    assert stats_body["admins"] >= 1

    users = client.get("/api/v1/admin/users", params={"search": "Test Operator"})
    assert users.status_code == 200
    user_id = users.json()["items"][0]["id"]

    disabled = client.patch(f"/api/v1/admin/users/{user_id}", json={"is_active": False})
    assert disabled.status_code == 200
    assert disabled.json()["changes"]["is_active"]["to"] is False

    client.cookies.clear()
    client.headers.pop("X-CSRF-Token", None)
    blocked = client.post(
        "/api/v1/auth/login", json={"email": user_client["email"], "password": PASSWORD}
    )
    assert blocked.status_code == 403

    login_admin(client)
    reenabled = client.patch(f"/api/v1/admin/users/{user_id}", json={"is_active": True})
    assert reenabled.status_code == 200

    tools = client.get("/api/v1/admin/tools")
    assert tools.status_code == 200
    assert len(tools.json()) >= 30
    ip_tool = next(tool for tool in tools.json() if tool["id"] == "ip-info")
    assert ip_tool["created_at"] and ip_tool["updated_at"]

    toggled = client.patch("/api/v1/admin/tools/ip-info", json={"enabled": False, "notes": "Maintenance"})
    assert toggled.status_code == 200
    assert toggled.json()["enabled"] is False
    assert toggled.json()["status"] == "disabled"

    # Restore before checking the job path.
    assert client.patch("/api/v1/admin/tools/ip-info", json={"enabled": True}).status_code == 200

    client.cookies.clear()
    client.headers.pop("X-CSRF-Token", None)
    login = client.post(
        "/api/v1/auth/login", json={"email": user_client["email"], "password": PASSWORD}
    )
    assert login.status_code == 200
    client.headers["X-CSRF-Token"] = login.json()["csrf_token"]
    job = client.post("/api/v1/jobs", json={"tool_id": "ip-info", "params": {"ip": "10.0.0.3"}})
    assert job.status_code == 201
    assert job.json()["status"] == "completed"

    login_admin(client)
    system = client.get("/api/v1/admin/system")
    assert system.status_code == 200
    system_body = system.json()
    assert system_body["environment"] == "test"
    assert system_body["resources"]["cpu_percent"] >= 0
    assert {service["name"] for service in system_body["services"]} == {
        "database",
        "redis",
        "worker",
        "terminal",
    }

    audit = client.get("/api/v1/admin/audit", params={"page_size": 100})
    assert audit.status_code == 200
    actions = [item["action"] for item in audit.json()["items"]]
    assert "admin.user_updated" in actions
    assert "admin.tool_updated" in actions
    assert any(item["metadata"] for item in audit.json()["items"])

    filtered = client.get("/api/v1/admin/audit", params={"action": "admin.tool_updated"})
    assert filtered.status_code == 200
    assert all(item["action"] == "admin.tool_updated" for item in filtered.json()["items"])

    assert admin["user"]["email"] == ADMIN_EMAIL


def test_config_validation_and_protected_self_demotion(user_client: dict) -> None:
    client: TestClient = user_client["client"]
    login_admin(client)

    configs = client.get("/api/v1/admin/config")
    assert configs.status_code == 200
    keys = {item["key"] for item in configs.json()}
    assert {"allow_registration", "authorized_targets", "terminal_enabled"} <= keys

    invalid_int = client.put("/api/v1/admin/config/max_concurrent_jobs_per_user", json={"value": 0})
    assert invalid_int.status_code == 422

    invalid_target = client.put(
        "/api/v1/admin/config/authorized_targets", json={"value": ["http://bad/path"]}
    )
    assert invalid_target.status_code == 422

    non_editable = client.put("/api/v1/admin/config/smtp_password", json={"value": "secret"})
    assert non_editable.status_code == 422

    updated = client.put("/api/v1/admin/config/max_concurrent_jobs_per_user", json={"value": 4})
    assert updated.status_code == 200
    assert updated.json()["value"] == 4
    assert client.put("/api/v1/admin/config/max_concurrent_jobs_per_user", json={"value": 2}).status_code == 200

    me = client.get("/api/v1/auth/me").json()
    self_demote = client.patch(f"/api/v1/admin/users/{me['user']['id']}", json={"role": "user"})
    assert self_demote.status_code == 409


def test_non_admin_cannot_access_admin_surface(user_client: dict) -> None:
    client: TestClient = user_client["client"]
    for path in (
        "/api/v1/admin/stats",
        "/api/v1/admin/users",
        "/api/v1/admin/tools",
        "/api/v1/admin/system",
        "/api/v1/admin/audit",
        "/api/v1/admin/config",
    ):
        assert client.get(path).status_code == 403
    assert client.put("/api/v1/admin/config/max_upload_mb", json={"value": 10}).status_code == 403
    assert ADMIN_PASSWORD
