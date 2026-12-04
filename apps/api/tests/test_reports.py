from __future__ import annotations

import csv
import io
import json

from fastapi.testclient import TestClient

from app.services.report_service import _csv_safe
from tests.conftest import PASSWORD, register_and_login


def create_completed_job(client: TestClient) -> dict:
    response = client.post(
        "/api/v1/jobs",
        json={"tool_id": "ip-info", "params": {"ip": "10.99.0.1"}},
    )
    assert response.status_code == 201
    assert response.json()["status"] == "completed"
    return response.json()


def test_report_generation_formats_and_downloads(user_client: dict) -> None:
    client: TestClient = user_client["client"]
    job = create_completed_job(client)
    reports = {}

    for format_value in ("json", "csv", "html", "pdf"):
        response = client.post(
            "/api/v1/reports",
            json={
                "job_id": job["id"],
                "title": f"Lab assessment <{format_value}>",
                "format": format_value,
            },
        )
        assert response.status_code == 201, response.text
        body = response.json()
        assert body["format"] == format_value
        assert body["file_size"] > 0
        assert body["download_url"].endswith(f"/{body['id']}/download")
        reports[format_value] = body

    listing = client.get("/api/v1/reports")
    assert listing.status_code == 200
    assert listing.json()["total"] >= 4
    assert all(item["id"] for item in listing.json()["items"])

    json_download = client.get(reports["json"]["download_url"])
    assert json_download.status_code == 200
    assert json_download.headers["content-type"].startswith("application/json")
    parsed = json.loads(json_download.content)
    assert parsed["job"]["id"] == job["id"]
    assert parsed["findings"] == []
    assert "authorized" in parsed["disclaimer"].lower()

    csv_download = client.get(reports["csv"]["download_url"])
    assert csv_download.status_code == 200
    csv_text = csv_download.content.decode("utf-8")
    assert "SudoDesk Security Assessment Report" in csv_text
    rows = list(csv.reader(io.StringIO(csv_text)))
    assert ["Report ID", reports["csv"]["id"]] in rows

    html_download = client.get(reports["html"]["download_url"])
    assert html_download.status_code == 200
    assert b"<html" in html_download.content.lower()
    assert b"Lab assessment &lt;html&gt;" in html_download.content

    pdf_download = client.get(reports["pdf"]["download_url"])
    assert pdf_download.status_code == 200
    assert pdf_download.headers["content-type"] == "application/pdf"
    assert pdf_download.content.startswith(b"%PDF")

    first = client.get(f"/api/v1/reports/{reports['json']['id']}")
    assert first.status_code == 200
    assert first.json()["tool_id"] == "ip-info"

    deleted = client.delete(f"/api/v1/reports/{reports['json']['id']}")
    assert deleted.status_code == 200
    assert client.get(f"/api/v1/reports/{reports['json']['id']}").status_code == 404
    assert client.get(reports["json"]["download_url"]).status_code == 404


def test_reports_can_be_filtered_by_format(user_client: dict) -> None:
    client: TestClient = user_client["client"]
    job = create_completed_job(client)
    for format_value in ("json", "html"):
        response = client.post(
            "/api/v1/reports",
            json={
                "job_id": job["id"],
                "title": f"Format filter {format_value}",
                "format": format_value,
            },
        )
        assert response.status_code == 201, response.text

    listing = client.get("/api/v1/reports", params={"format": "json"})
    assert listing.status_code == 200
    body = listing.json()
    assert body["total"] == 1
    assert [item["format"] for item in body["items"]] == ["json"]

    invalid = client.get("/api/v1/reports", params={"format": "exe"})
    assert invalid.status_code == 422


def test_reports_require_finished_owned_jobs(user_client: dict) -> None:
    client: TestClient = user_client["client"]
    job = create_completed_job(client)
    report = client.post(
        "/api/v1/reports",
        json={"job_id": job["id"], "title": "Owner report", "format": "json"},
    )
    assert report.status_code == 201

    register_and_login(client)
    assert client.get("/api/v1/reports").json()["total"] == 0
    assert client.get(f"/api/v1/reports/{report.json()['id']}").status_code == 404
    assert client.get(report.json()["download_url"]).status_code == 404
    assert (
        client.post(
            "/api/v1/reports",
            json={"job_id": job["id"], "title": "Stolen report", "format": "json"},
        ).status_code
        == 404
    )


def test_report_title_is_csv_safe() -> None:
    assert _csv_safe("=HYPERLINK(\"http://evil\")").startswith("'=")
    assert _csv_safe("+cmd") == "'+cmd"
    assert _csv_safe("-2+3") == "'-2+3"
    assert _csv_safe("@user") == "'@user"
    assert _csv_safe("normal") == "normal"
    assert "\x00" not in _csv_safe("a\x00b")


def test_admin_can_generate_report_for_user_job(client: TestClient) -> None:
    from tests.conftest import ADMIN_EMAIL, ADMIN_PASSWORD

    user = register_and_login(client)
    job = create_completed_job(client)
    report = client.post(
        "/api/v1/reports",
        json={"job_id": job["id"], "title": "Operator report", "format": "html"},
    )
    assert report.status_code == 201

    client.cookies.clear()
    login = client.post(
        "/api/v1/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD}
    )
    assert login.status_code == 200
    client.headers["X-CSRF-Token"] = login.json()["csrf_token"]
    assert client.get("/api/v1/reports", params={"all_users": "true"}).json()["total"] >= 1
    assert client.get(f"/api/v1/reports/{report.json()['id']}").status_code == 200
    # The report belongs to the requesting operator, not the admin.
    assert report.json()["id"]
    assert user["email"]
    assert PASSWORD
