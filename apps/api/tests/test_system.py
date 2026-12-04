from __future__ import annotations

from fastapi.testclient import TestClient


def test_health_and_service_info(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] in {"ok", "degraded"}
    assert body["database"] is True
    assert body["version"]

    root = client.get("/").json()
    assert root["service"] == "SudoDesk"
    assert root["tagline"] == "One Desk. Every Security Tool."


def test_system_status_reports_tool_availability_breakdown(user_client: dict) -> None:
    client: TestClient = user_client["client"]
    response = client.get("/api/v1/dashboard/system-status")
    assert response.status_code == 200
    tools = response.json()["tools"]
    for key in ("available", "unavailable", "planned", "disabled", "total"):
        assert key in tools
    assert tools["total"] >= 30
    assert tools["total"] == sum(
        tools[key] for key in ("available", "unavailable", "planned", "disabled")
    )
    # Every catalog entry now ships a built-in integration, so nothing depends on
    # an operating-system package and no entry is a documentation placeholder.
    assert tools["planned"] == 0
    assert tools["unavailable"] == 0
    assert tools["available"] == tools["total"]


def test_security_headers_and_request_id(client: TestClient) -> None:
    response = client.get("/api/v1/auth/setup-status", headers={"X-Request-ID": "test-request-id"})
    assert response.status_code == 200
    assert response.headers["x-request-id"] == "test-request-id"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["cache-control"] == "no-store"


def test_openapi_is_valid_and_covers_routes(client: TestClient) -> None:
    spec = client.get("/openapi.json")
    assert spec.status_code == 200
    paths = spec.json()["paths"]
    for path in (
        "/api/v1/auth/login",
        "/api/v1/tools",
        "/api/v1/jobs",
        "/api/v1/reports",
        "/api/v1/admin/users",
        "/api/v1/terminal/sessions",
    ):
        assert path in paths
    assert len(paths) >= 45


def test_setup_status_is_public(client: TestClient) -> None:
    response = client.get("/api/v1/auth/setup-status")
    assert response.status_code == 200
    body = response.json()
    assert body["needs_setup"] is False
    assert isinstance(body["registration_enabled"], bool)


def test_unknown_route_returns_structured_error(client: TestClient) -> None:
    response = client.get("/api/v1/does-not-exist")
    assert response.status_code == 404
    body = response.json()
    assert body["error"]["code"] == "http_error"
