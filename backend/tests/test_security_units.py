from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.core.security import (
    hash_password,
    hash_token,
    sign_terminal_token,
    validate_password_strength,
    verify_password,
)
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
