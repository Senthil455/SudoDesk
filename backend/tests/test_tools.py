from __future__ import annotations

from fastapi.testclient import TestClient

from tests.conftest import PASSWORD, register_and_login


def test_registry_contains_real_categories_and_honest_availability(user_client: dict) -> None:
    client: TestClient = user_client["client"]
    tools = client.get("/api/v1/tools")
    assert tools.status_code == 200
    rows = tools.json()
    assert len(rows) >= 30
    assert len({row["category"] for row in rows}) == 8

    by_id = {row["id"]: row for row in rows}
    assert by_id["ip-info"]["available"] is True
    assert by_id["ip-info"]["status"] == "available"
    assert by_id["ip-info"]["supports_jobs"] is True
    assert by_id["netcat"]["available"] is True
    assert by_id["netcat"]["status"] == "available"
    assert by_id["netcat"]["supports_jobs"] is True
    assert by_id["metasploit"]["available"] is False
    assert by_id["nmap"]["requires_authorization"] is True
    assert by_id["nmap"]["available"] == (by_id["nmap"]["status"] == "available")

    categories = client.get("/api/v1/tools/categories")
    assert categories.status_code == 200
    assert len(categories.json()) == 8
    assert sum(category["tool_count"] for category in categories.json()) == len(rows)


def test_tools_can_be_filtered_by_availability_status(user_client: dict) -> None:
    client: TestClient = user_client["client"]

    planned = client.get("/api/v1/tools", params={"status": "planned"})
    assert planned.status_code == 200
    assert planned.json() == []

    rows = client.get("/api/v1/tools").json()
    metasploit = next(row for row in rows if row["id"] == "metasploit")
    assert metasploit["runtime"] == "binary"
    assert metasploit["status"] in {"available", "unavailable"}

    available = client.get("/api/v1/tools", params={"status": "available"})
    assert available.status_code == 200
    assert all(row["status"] == "available" and row["available"] for row in available.json())

    unavailable = client.get("/api/v1/tools", params={"status": "unavailable"})
    assert unavailable.status_code == 200
    assert all(row["status"] == "unavailable" and not row["available"] for row in unavailable.json())

    invalid = client.get("/api/v1/tools", params={"status": "broken"})
    assert invalid.status_code == 422


def test_tool_detail_status_and_search(user_client: dict) -> None:
    client: TestClient = user_client["client"]
    detail = client.get("/api/v1/tools/ip-info")
    assert detail.status_code == 200
    body = detail.json()
    assert body["name"] == "IP Information"
    assert body["parameters"][0]["name"] == "ip"
    assert body["docs_markdown"]

    status = client.get("/api/v1/tools/ip-info/status")
    assert status.status_code == 200
    assert status.json()["available"] is True

    search = client.get("/api/v1/tools", params={"search": "dns"})
    assert search.status_code == 200
    assert any("DNS" in row["name"] for row in search.json())

    missing = client.get("/api/v1/tools/not-a-tool")
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "not_found"


def test_favorites_are_per_user(user_client: dict) -> None:
    client: TestClient = user_client["client"]
    add = client.post("/api/v1/favorites", json={"tool_id": "ip-info"})
    assert add.status_code == 201
    again = client.post("/api/v1/favorites", json={"tool_id": "ip-info"})
    assert again.status_code == 201

    favorites = client.get("/api/v1/favorites")
    assert favorites.status_code == 200
    assert [tool["id"] for tool in favorites.json()] == ["ip-info"]
    assert client.get("/api/v1/tools/ip-info").json()["favorite"] is True

    other = register_and_login(client)
    assert other["email"] != user_client["email"]
    assert client.get("/api/v1/favorites").json() == []
    assert client.get("/api/v1/tools/ip-info").json()["favorite"] is False

    client.cookies.clear()
    client.post("/api/v1/auth/login", json={"email": user_client["email"], "password": PASSWORD})
    csrf = client.get("/api/v1/auth/me").json()["csrf_token"]
    client.headers["X-CSRF-Token"] = csrf
    removed = client.delete("/api/v1/favorites/ip-info")
    assert removed.status_code == 200
    assert client.get("/api/v1/favorites").json() == []
