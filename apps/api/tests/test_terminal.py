from __future__ import annotations

from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from tests.conftest import PASSWORD, register_and_login


def test_terminal_session_rest_lifecycle_and_websocket(user_client: dict) -> None:
    client: TestClient = user_client["client"]
    created = client.post("/api/v1/terminal/sessions", json={"name": "Lab shell"})
    assert created.status_code == 201, created.text
    session = created.json()
    assert session["mode"] == "local-emulator"
    assert session["status"] == "active"

    listing = client.get("/api/v1/terminal/sessions")
    assert listing.status_code == 200
    assert any(item["id"] == session["id"] for item in listing.json()["items"])

    with client.websocket_connect(session["ws_url"]) as websocket:
        banner = websocket.receive_text()
        assert "development sandbox" in banner
        prompt = websocket.receive_text()
        assert "$ " in prompt

        websocket.send_text("pwd\r")
        frames = [websocket.receive_text() for _ in range(6)]
        combined = "".join(frames)
        assert "/home/sandbox" in combined

        websocket.send_text("help\r")
        help_text = "".join(websocket.receive_text() for _ in range(7))
        assert "sandbox commands" in help_text

    closed = client.delete(f"/api/v1/terminal/sessions/{session['id']}")
    assert closed.status_code == 200
    assert client.delete(f"/api/v1/terminal/sessions/{session['id']}").status_code == 200


def test_terminal_websocket_requires_authentication(user_client: dict) -> None:
    client: TestClient = user_client["client"]
    created = client.post("/api/v1/terminal/sessions", json={"name": "Auth test"})
    session = created.json()
    csrf = client.get("/api/v1/auth/me").json()["csrf_token"]
    assert client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 200
    try:
        with client.websocket_connect(session["ws_url"]):
            raise AssertionError("unauthenticated terminal websocket should be rejected")
    except WebSocketDisconnect as exc:
        assert exc.code in {4401, 4403}


def test_terminal_concurrent_session_limit_and_ownership(client: TestClient) -> None:
    owner = register_and_login(client)
    created = [
        client.post("/api/v1/terminal/sessions", json={"name": f"Shell {index}"}).json()
        for index in range(3)
    ]
    assert all(item["id"] for item in created)
    fourth = client.post("/api/v1/terminal/sessions", json={"name": "Too many"})
    assert fourth.status_code == 409

    other = register_and_login(client)
    assert other["email"] != owner["email"]
    assert client.delete(f"/api/v1/terminal/sessions/{created[0]['id']}").status_code == 404
    assert client.get("/api/v1/terminal/sessions").json()["items"] == []

    client.cookies.clear()
    login = client.post(
        "/api/v1/auth/login", json={"email": owner["email"], "password": PASSWORD}
    )
    assert login.status_code == 200
    client.headers["X-CSRF-Token"] = login.json()["csrf_token"]
    for session in created:
        assert client.delete(f"/api/v1/terminal/sessions/{session['id']}").status_code == 200
