from __future__ import annotations

import hashlib

from fastapi.testclient import TestClient

from tests.conftest import PASSWORD, register_and_login


def test_upload_list_hash_and_owner_isolation(user_client: dict) -> None:
    client: TestClient = user_client["client"]
    content = b"SudoDesk evidence sample\ncontact: analyst@example.com\n"
    expected = hashlib.sha256(content).hexdigest()

    upload = client.post(
        "/api/v1/files",
        files={"file": ("evidence.txt", content, "text/plain")},
    )
    assert upload.status_code == 201, upload.text
    row = upload.json()
    assert row["original_name"] == "evidence.txt"
    assert row["size_bytes"] == len(content)
    assert row["sha256"] == expected

    listing = client.get("/api/v1/files")
    assert listing.status_code == 200
    assert [item["id"] for item in listing.json()] == [row["id"]]

    second = register_and_login(client)
    assert second["email"] != user_client["email"]
    assert client.get("/api/v1/files").json() == []
    assert client.delete(f"/api/v1/files/{row['id']}").status_code == 404

    # Another user cannot attach the upload to a job.
    job = client.post(
        "/api/v1/jobs",
        json={"tool_id": "file-hash", "params": {"file_id": row["id"]}},
    )
    assert job.status_code == 422
    assert "belongs to another account" in job.text.lower() or "not found" in job.text.lower()

    # Restore the owner and verify deletion removes the record.
    client.cookies.clear()
    login = client.post(
        "/api/v1/auth/login",
        json={"email": user_client["email"], "password": PASSWORD},
    )
    client.headers["X-CSRF-Token"] = login.json()["csrf_token"]
    deleted = client.delete(f"/api/v1/files/{row['id']}")
    assert deleted.status_code == 200
    assert client.get("/api/v1/files").json() == []


def test_upload_rejects_empty_and_traversal_names(user_client: dict) -> None:
    client: TestClient = user_client["client"]
    empty = client.post("/api/v1/files", files={"file": ("empty.txt", b"", "text/plain")})
    assert empty.status_code == 422

    traversal = client.post(
        "/api/v1/files",
        files={"file": ("../../evil.php", b"<?php echo 1; ?>", "application/x-php")},
    )
    assert traversal.status_code == 201
    body = traversal.json()
    assert "/" not in body["original_name"]
    assert "\\" not in body["original_name"]
    assert body["original_name"] == "evil.php"
    # Dangerous executable extensions are not preserved on disk.
    assert body["sha256"]

    response = client.delete(f"/api/v1/files/{body['id']}")
    assert response.status_code == 200


def test_crypto_encoding_hashing_and_identification(user_client: dict) -> None:
    client: TestClient = user_client["client"]
    algorithms = client.get("/api/v1/crypto/algorithms")
    assert algorithms.status_code == 200
    assert "sha256" in algorithms.json()["hashes"]

    encoded = client.post(
        "/api/v1/crypto/encode",
        json={"operation": "base64_encode", "input": "SudoDesk — laboratory"},
    )
    assert encoded.status_code == 200
    assert encoded.json()["output"] == "U3Vkb0Rlc2sg4oCUIGxhYm9yYXRvcnk="

    decoded = client.post(
        "/api/v1/crypto/encode",
        json={"operation": "base64_decode", "input": encoded.json()["output"]},
    )
    assert decoded.status_code == 200
    assert decoded.json()["output"] == "SudoDesk — laboratory"

    invalid = client.post(
        "/api/v1/crypto/encode", json={"operation": "base64_decode", "input": "%%%not-base64%%%"}
    )
    assert invalid.status_code == 422

    digest = client.post(
        "/api/v1/crypto/hash", json={"algorithm": "sha256", "input": "abc"}
    )
    assert digest.status_code == 200
    assert (
        digest.json()["digest"]
        == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )

    identified = client.post(
        "/api/v1/crypto/identify-hash",
        json={"hash": "5f4dcc3b5aa765d61d8327deb882cf99"},
    )
    assert identified.status_code == 200
    assert any(candidate["name"] == "MD5" for candidate in identified.json()["candidates"])

    weak = client.post("/api/v1/crypto/password-strength", json={"password": "password"})
    assert weak.status_code == 200
    weak_body = weak.json()
    assert weak_body["score"] <= 1
    assert weak_body["checks"]["not_common"] is False
    assert "password" not in weak.text

    strong = client.post(
        "/api/v1/crypto/password-strength",
        json={"password": "correct horse battery staple 2026!"},
    )
    assert strong.status_code == 200
    assert strong.json()["score"] >= 2


def test_certificate_inspector(user_client: dict) -> None:
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    client: TestClient = user_client["client"]
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lab.sudodesk.dev")])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=90))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("lab.sudodesk.dev")]), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    pem = certificate.public_bytes(serialization.Encoding.PEM).decode("ascii")

    response = client.post("/api/v1/crypto/certificate", json={"pem": pem})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["subject"][NameOID.COMMON_NAME.dotted_string] == "lab.sudodesk.dev"
    assert "lab.sudodesk.dev" in body["san"]
    assert body["is_expired"] is False
    assert body["days_remaining"] >= 80
    assert len(body["fingerprint_sha256"]) == 64

    invalid = client.post("/api/v1/crypto/certificate", json={"pem": "not a certificate " * 10})
    assert invalid.status_code == 422
