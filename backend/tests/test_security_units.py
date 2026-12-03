from __future__ import annotations

import asyncio
import sys
from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from app.core.config import Settings, settings
from app.core.security import (
    hash_password,
    hash_token,
    sign_terminal_token,
    validate_password_strength,
    verify_password,
)
from app.execution.context import ExecutionContext
from app.execution.native.commands import (
    build_binwalk_command,
    build_exiftool_command,
    build_nmap_command,
    build_whatweb_command,
)
from app.tools.registry import get_tool
from app.tools.validation import normalize_params


def test_password_hashing_is_argon2_and_verifies() -> None:
    digest = hash_password("Correct!Horse123")
    assert digest.startswith("$argon2id$")
    assert verify_password("Correct!Horse123", digest) is True
    assert verify_password("wrong", digest) is False
    assert hash_password("Correct!Horse123") != digest  # unique salt


def test_password_policy_requires_real_strength() -> None:
    assert validate_password_strength("password")
    assert validate_password_strength("Short1!")
    assert not validate_password_strength("Correct!Horse123")


def test_token_hashing_is_deterministic_and_signed_tokens_expire() -> None:
    assert hash_token("token") == hash_token("token")
    assert hash_token("token") != "token"

    expires_at = datetime.now(timezone.utc) + timedelta(minutes=5)
    token = sign_terminal_token("terminal", "user", "secret", expires_at)
    session_id, user_id, expiry, signature = token.split(":")
    assert session_id == "terminal"
    assert user_id == "user"
    assert int(expiry) == int(expires_at.timestamp())
    assert len(signature) == 64
    other = sign_terminal_token("terminal", "user", "other-secret", expires_at)
    assert other != token


def test_parameter_validation_rejects_shell_metacharacters() -> None:
    dns = get_tool("dns-lookup")
    assert dns is not None
    params = normalize_params(dns, {"name": "example.org", "record_type": "A"})
    assert params["name"] == "example.org"

    with pytest.raises(Exception):
        normalize_params(dns, {"name": "example.org; rm -rf /"})
    with pytest.raises(Exception):
        normalize_params(dns, {"name": "$(whoami).org"})
    with pytest.raises(Exception):
        normalize_params(dns, {"name": "example.org", "record_type": "AXFR"})
    with pytest.raises(Exception):
        normalize_params(dns, {"name": "x" * 300})


def test_nmap_parameters_are_bounded_and_allowlisted() -> None:
    nmap = get_tool("nmap")
    assert nmap is not None
    params = normalize_params(
        nmap,
        {"target": "192.168.1.0/24", "profile": "service", "port_range": "22,80,443"},
    )
    assert params["profile"] == "service"
    assert params["port_range"] == "22,80,443"
    command = build_nmap_command(
        profile=params["profile"],
        target=params["target"],
        port_range=params["port_range"],
    )
    assert isinstance(command, list)
    assert command[0] == "nmap"
    assert "192.168.1.0/24" in command
    assert all(";" not in part and "|" not in part for part in command)

    with pytest.raises(Exception):
        normalize_params(nmap, {"target": "192.168.1.1", "profile": "--script=evil"})
    with pytest.raises(Exception):
        normalize_params(nmap, {"target": "192.168.1.1", "port_range": "22; rm -rf /"})
    with pytest.raises(Exception):
        normalize_params(nmap, {"target": "192.168.1.1", "port_range": "1-70000"})


def test_binary_commands_are_fixed_argv_arrays(tmp_path) -> None:
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"data")
    exiftool = build_exiftool_command(sample)
    binwalk = build_binwalk_command(sample)
    whatweb = build_whatweb_command("http://lab.local")
    assert exiftool[0] == "exiftool" and str(sample) in exiftool
    assert "-j" in exiftool
    assert binwalk[0] == "binwalk" and "-e" not in binwalk
    assert whatweb[0] == "whatweb" and "--color=never" in whatweb
    for command in (exiftool, binwalk, whatweb):
        assert isinstance(command, list)
        assert all(isinstance(part, str) for part in command)
        assert all(not any(char in part for char in ";|&`") for part in command)


def _context(tmp_path) -> ExecutionContext:
    tool = get_tool("ip-info")
    assert tool is not None
    return ExecutionContext(
        job_id="test-job",
        tool=tool,
        params={"ip": "127.0.0.1"},
        target=None,
        user_id="test-user",
        workdir=tmp_path,
    )


def test_subprocess_environment_excludes_worker_secrets(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("SUDODESK_TEST_SECRET", "must-not-reach-tools")
    ctx = _context(tmp_path)
    output = asyncio.run(ctx.run_command(["env"]))
    assert "SUDODESK_TEST_SECRET" not in output
    assert "SECRET_KEY" not in output
    assert "DATABASE_URL" not in output
    assert f"HOME={tmp_path}" in output
    assert "PATH=" in output


def test_subprocess_output_is_bounded(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(settings, "max_job_output_kb", 1)
    ctx = _context(tmp_path)
    output = asyncio.run(
        ctx.run_command([sys.executable, "-c", "print('A' * 4096)"], timeout=30)
    )
    limit = 1024 + len("\n\n[Output truncated by SudoDesk output limit]")
    assert "Output truncated" in output
    assert len(output.encode("utf-8")) <= limit
    assert len(ctx.output.text.encode("utf-8")) <= limit


def test_production_requires_non_empty_secret_key() -> None:
    with pytest.raises(ValidationError):
        Settings(environment="production", secret_key="", _env_file=None)
    with pytest.raises(ValidationError):
        Settings(environment="production", secret_key="   ", _env_file=None)

    configured = Settings(
        environment="production",
        secret_key="a-production-secret-that-is-long-enough",
        terminal_gateway_secret="",
        _env_file=None,
    )
    assert configured.secret_key == "a-production-secret-that-is-long-enough"
    assert configured.terminal_gateway_secret == configured.secret_key


def test_terminal_gateway_health_endpoint_derives_health_port() -> None:
    derived = Settings(
        environment="test",
        secret_key="test-secret",
        terminal_gateway_url="ws://terminal-gateway:8081",
        _env_file=None,
    )
    assert derived.terminal_gateway_health_endpoint == "http://terminal-gateway:8082/health"

    explicit = Settings(
        environment="test",
        secret_key="test-secret",
        terminal_gateway_url="ws://terminal-gateway:8081",
        terminal_gateway_health_url="http://gateway.internal:9000/ready",
        _env_file=None,
    )
    assert explicit.terminal_gateway_health_endpoint == "http://gateway.internal:9000/ready"


def test_terminal_health_probes_configured_health_endpoint(monkeypatch) -> None:
    import httpx

    from app.services import dashboard_service

    requested: list[tuple[str, dict]] = []

    class FakeResponse:
        status_code = 200

    class FakeClient:
        def __init__(self, **kwargs) -> None:
            requested.append(("client", kwargs))

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url: str) -> FakeResponse:
            requested.append((url, {}))
            return FakeResponse()

    monkeypatch.setattr(httpx, "AsyncClient", FakeClient)
    monkeypatch.setattr(dashboard_service.settings, "terminal_enabled", True)
    monkeypatch.setattr(dashboard_service.settings, "terminal_gateway_url", "ws://terminal-gateway:8081")
    result = asyncio.run(dashboard_service.terminal_health())
    assert result.status == "healthy"
    assert requested[0][1]["trust_env"] is False
    assert requested[1][0] == "http://terminal-gateway:8082/health"
