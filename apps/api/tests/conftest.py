from __future__ import annotations

import atexit
import os
import shutil
import tempfile
import uuid
from pathlib import Path

import pytest

# Configure the application before importing it: settings and the async engine
# are created at import time.
_TEST_ROOT = Path(tempfile.mkdtemp(prefix="sudodesk-tests-"))
atexit.register(lambda: shutil.rmtree(_TEST_ROOT, ignore_errors=True))

os.environ.update(
    {
        "ENVIRONMENT": "test",
        "DEBUG": "false",
        "SECRET_KEY": "test-only-secret-key-not-for-production-0123456789",
        "DATABASE_URL": f"sqlite+aiosqlite:///{(_TEST_ROOT / 'test.db').as_posix()}",
        "AUTO_CREATE_DB": "true",
        "EXECUTION_MODE": "inline",
        "REDIS_URL": "redis://127.0.0.1:1/0",
        "CELERY_BROKER_URL": "redis://127.0.0.1:1/0",
        "CELERY_RESULT_BACKEND": "redis://127.0.0.1:1/1",
        "DATA_DIR": str(_TEST_ROOT / "data"),
        "UPLOAD_DIR": str(_TEST_ROOT / "data" / "uploads"),
        "REPORT_DIR": str(_TEST_ROOT / "data" / "reports"),
        "TERMINAL_WORKSPACE_DIR": str(_TEST_ROOT / "data" / "terminal"),
        "RATE_LIMIT_PER_MINUTE": "100000",
        "ALLOW_REGISTRATION": "true",
        "EXPOSE_RESET_TOKEN_IN_DEV": "true",
        "BOOTSTRAP_ADMIN_EMAIL": "admin@sudodesk.dev",
        "BOOTSTRAP_ADMIN_PASSWORD": "Admin!Passw0rd123",
        "BOOTSTRAP_ADMIN_NAME": "Test Administrator",
        "AUTHORIZED_TARGETS": "localhost,127.0.0.1,::1",
        "TERMINAL_ENABLED": "true",
        "TERMINAL_GATEWAY_URL": "",
        "FRONTEND_URL": "http://testserver",
    }
)

from fastapi.testclient import TestClient  # noqa: E402

from app.core.rate_limit import rate_limiter  # noqa: E402
from app.main import app  # noqa: E402

ADMIN_EMAIL = os.environ["BOOTSTRAP_ADMIN_EMAIL"]
ADMIN_PASSWORD = os.environ["BOOTSTRAP_ADMIN_PASSWORD"]
PASSWORD = "Test!Passw0rd123"


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture(autouse=True)
def reset_rate_limiter():
    # Limits are intentionally low for auth endpoints (10 registrations/hour,
    # 20 logins/minute). Individual tests create several accounts, so start
    # each test with an empty in-memory window. The limiter itself is tested
    # directly in test_security_policy.py.
    rate_limiter._events.clear()
    yield
    rate_limiter._events.clear()


@pytest.fixture()
def anonymous(client: TestClient):
    client.cookies.clear()
    client.headers.pop("X-CSRF-Token", None)
    return client


def register_and_login(
    client: TestClient,
    *,
    email: str | None = None,
    password: str = PASSWORD,
    full_name: str = "Test Operator",
    admin: bool = False,
    login_email: str | None = None,
) -> dict:
    client.cookies.clear()
    client.headers.pop("X-CSRF-Token", None)
    if not admin:
        email = email or f"user-{uuid.uuid4().hex[:12]}@example.com"
        response = client.post(
            "/api/v1/auth/register",
            json={"email": email, "full_name": full_name, "password": password},
        )
        assert response.status_code == 201, response.text
        login_email = email
    response = client.post(
        "/api/v1/auth/login",
        json={"email": login_email or ADMIN_EMAIL, "password": password if not admin else ADMIN_PASSWORD},
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    csrf = payload["csrf_token"]
    client.headers["X-CSRF-Token"] = csrf
    return {"email": login_email or email, "password": password if not admin else ADMIN_PASSWORD, **payload}


@pytest.fixture()
def user_client(client: TestClient) -> dict:
    data = register_and_login(client)
    yield {"client": client, **data}


@pytest.fixture()
def admin_client(client: TestClient) -> dict:
    data = register_and_login(client, admin=True)
    yield {"client": client, **data}


def auth_headers(csrf: str) -> dict[str, str]:
    return {"X-CSRF-Token": csrf}

