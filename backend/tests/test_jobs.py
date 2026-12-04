from __future__ import annotations

import time
import uuid

from fastapi.testclient import TestClient

from tests.conftest import PASSWORD, register_and_login


def create_ip_job(client: TestClient, ip: str = "10.20.30.40") -> dict:
    response = client.post(
        "/api/v1/jobs",
        json={"tool_id": "ip-info", "params": {"ip": ip}, "authorization_confirmed": False},
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_inline_job_lifecycle_logs_and_summary(user_client: dict) -> None:
    client: TestClient = user_client["client"]
    job = create_ip_job(client)
    assert job["status"] == "completed"
    assert job["progress"] == 100
    assert job["tool_id"] == "ip-info"
    assert job["target"] == "10.20.30.40"
    assert job["summary"]["is_private"] is True
    assert job["started_at"] and job["finished_at"]
    assert job["duration_ms"] is not None

    logs = client.get(f"/api/v1/jobs/{job['id']}/logs")
    assert logs.status_code == 200
    items = logs.json()["items"]
    assert len(items) >= 4
    sequences = [item["sequence"] for item in items]
    assert sequences == sorted(sequences)
    assert len(sequences) == len(set(sequences))
    assert any("Target authorization policy satisfied" in item["message"] for item in items)
    assert "isolated worker" in items[0]["message"]

    filtered = client.get(f"/api/v1/jobs/{job['id']}/logs", params={"after": items[-1]["sequence"]})
    assert filtered.json()["items"] == []

    listing = client.get("/api/v1/jobs")
    assert listing.status_code == 200
    body = listing.json()
    assert body["total"] >= 1
    assert body["items"][0]["id"] == job["id"]
    assert body["items"][0]["tool_name"] == "IP Information"

    detail = client.get(f"/api/v1/jobs/{job['id']}")
    assert detail.status_code == 200
    assert detail.json()["id"] == job["id"]

    cancel = client.post(f"/api/v1/jobs/{job['id']}/cancel")
    assert cancel.status_code == 409


def test_job_validation_and_target_policy(user_client: dict) -> None:
    client: TestClient = user_client["client"]

    invalid_ip = client.post(
        "/api/v1/jobs", json={"tool_id": "ip-info", "params": {"ip": "999.1.2.3"}}
    )
    assert invalid_ip.status_code == 422

    public_web = client.post(
        "/api/v1/jobs",
        json={
            "tool_id": "http-headers",
            "params": {"url": "https://example.com", "follow_redirects": "true"},
            "authorization_confirmed": True,
        },
    )
    assert public_web.status_code == 422
    assert "lab policy" in public_web.text.lower()

    no_authorization = client.post(
        "/api/v1/jobs",
        json={"tool_id": "http-headers", "params": {"url": "http://127.0.0.1:9/"}},
    )
    assert no_authorization.status_code == 422
    assert "authorized" in no_authorization.text.lower()

    incomplete = client.post(
        "/api/v1/jobs", json={"tool_id": "metasploit", "params": {}}
    )
    assert incomplete.status_code == 422
    assert "required" in incomplete.text.lower()
    assert client.get("/api/v1/jobs/does-not-exist").status_code == 404


def test_jobs_are_owner_scoped(user_client: dict) -> None:
    client: TestClient = user_client["client"]
    job = create_ip_job(client, "192.168.5.5")

    register_and_login(client)
    assert client.get(f"/api/v1/jobs/{job['id']}").status_code == 404
    assert client.get(f"/api/v1/jobs/{job['id']}/logs").status_code == 404
    assert client.post(f"/api/v1/jobs/{job['id']}/cancel").status_code == 404
    listing = client.get("/api/v1/jobs").json()
    assert all(item["id"] != job["id"] for item in listing["items"])


def test_uploaded_file_job_and_report_data(user_client: dict) -> None:
    client: TestClient = user_client["client"]
    upload = client.post(
        "/api/v1/files",
        files={"file": ("sample.txt", b"hello SudoDesk\nsecret=hunter2\n", "text/plain")},
    )
    assert upload.status_code == 201, upload.text
    file_row = upload.json()

    response = client.post(
        "/api/v1/jobs",
        json={"tool_id": "file-analyzer", "params": {"file_id": file_row["id"]}},
    )
    assert response.status_code == 201, response.text
    job = response.json()
    assert job["status"] == "completed"
    assert job["target"] == "sample.txt"
    assert job["summary"]["detected_type"] == "Text data"
    assert job["summary"]["hashes"]["sha256"] == file_row["sha256"]
    assert job["summary"]["size_bytes"] == file_row["size_bytes"]
    assert any("Sensitive keywords" in finding["title"] for finding in job["findings"])

    file_hash = client.post(
        "/api/v1/jobs",
        json={"tool_id": "file-hash", "params": {"file_id": file_row["id"]}},
    )
    assert file_hash.status_code == 201
    assert file_hash.json()["summary"]["hashes"]["sha256"] == file_row["sha256"]

    # A named hash input is rejected with validation errors rather than guessed.
    bad_hash = client.post(
        "/api/v1/jobs",
        json={"tool_id": "hash-identify", "params": {"hash": "not-a-real-hash"}},
    )
    assert bad_hash.status_code == 422


def test_failed_job_is_recorded_honestly(user_client: dict) -> None:
    client: TestClient = user_client["client"]
    # Port 9 on loopback is permitted by policy but normally refuses connections.
    response = client.post(
        "/api/v1/jobs",
        json={
            "tool_id": "http-headers",
            "params": {"url": "http://127.0.0.1:9/", "follow_redirects": "false"},
            "authorization_confirmed": True,
        },
    )
    assert response.status_code == 201
    job = response.json()
    assert job["status"] == "failed"
    assert job["error"]
    assert job["finished_at"]
    assert "unexpected" not in (job["error"] or "").lower()
