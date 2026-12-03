from __future__ import annotations

import pytest

from app.core.errors import ValidationAppError
from app.core.rate_limit import InMemoryRateLimiter
from app.services import target_policy
from app.services.target_policy import assert_target_allowed, evaluate_target, extract_host
from app.tools.registry import get_tool


def lab_tool():
    tool = get_tool("http-headers")
    assert tool is not None
    return tool


def test_extract_host_handles_urls_ips_and_cidrs() -> None:
    assert extract_host("https://lab.internal:8443/path") == "lab.internal"
    assert extract_host("10.0.0.0/24") == "10.0.0.0"
    assert extract_host("::1") == "::1"
    assert extract_host("http://[::1]:8080/") == "::1"
    assert extract_host("host.local") == "host.local"


@pytest.mark.asyncio
async def test_private_targets_are_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    tool = lab_tool()
    allowed = await evaluate_target(tool, "http://127.0.0.1:8000/")
    assert allowed.allowed is True

    allowed = await evaluate_target(tool, "http://192.168.1.20/")
    assert allowed.allowed is True

    async def private_resolution(host: str) -> list[str]:
        return ["10.1.2.3"]

    monkeypatch.setattr(target_policy, "_resolve", private_resolution)
    allowed = await evaluate_target(tool, "http://internal-host/")
    assert allowed.allowed is True
    assert allowed.addresses == ["10.1.2.3"]


@pytest.mark.asyncio
async def test_public_targets_are_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    tool = lab_tool()
    blocked = await evaluate_target(tool, "https://8.8.8.8/")
    assert blocked.allowed is False
    assert "lab policy" in blocked.reason

    async def public_resolution(host: str) -> list[str]:
        return ["93.184.216.34"]

    monkeypatch.setattr(target_policy, "_resolve", public_resolution)
    blocked = await evaluate_target(tool, "https://example.com/")
    assert blocked.allowed is False
    assert blocked.addresses == ["93.184.216.34"]

    with pytest.raises(ValidationAppError):
        await assert_target_allowed(tool, "https://example.com/")


@pytest.mark.asyncio
async def test_mixed_private_public_dns_is_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    async def mixed_resolution(host: str) -> list[str]:
        return ["10.0.0.5", "203.0.113.10"]

    monkeypatch.setattr(target_policy, "_resolve", mixed_resolution)
    decision = await evaluate_target(lab_tool(), "http://split-horizon.test/")
    assert decision.allowed is False
    assert "public address" in decision.reason


@pytest.mark.asyncio
async def test_cidr_policy_checks_the_whole_range() -> None:
    tool = get_tool("nmap")
    assert tool is not None
    private = await evaluate_target(tool, "10.10.0.0/24")
    assert private.allowed is True

    # A /7 starting at 10.0.0.0 includes publicly routed space.
    too_wide = await evaluate_target(tool, "10.0.0.0/7")
    assert too_wide.allowed is False

    public = await evaluate_target(tool, "8.8.8.0/24")
    assert public.allowed is False

    v6_public = await evaluate_target(tool, "2001:4860::/32")
    assert v6_public.allowed is False


@pytest.mark.asyncio
async def test_passive_and_fixed_tools_do_not_require_lab_targets() -> None:
    dns = get_tool("dns-lookup")
    assert dns is not None
    decision = await evaluate_target(dns, "example.com")
    assert decision.allowed is True

    ip_info = get_tool("ip-info")
    assert ip_info is not None
    decision = await evaluate_target(ip_info, "8.8.8.8")
    assert decision.allowed is True


@pytest.mark.asyncio
async def test_rate_limiter_blocks_and_resets() -> None:
    limiter = InMemoryRateLimiter()
    for _ in range(3):
        await limiter.check("test", limit=3, window_seconds=60)
    with pytest.raises(Exception) as exc:
        await limiter.check("test", limit=3, window_seconds=60)
    assert getattr(exc.value, "status_code", None) == 429
    await limiter.reset("test")
    await limiter.check("test", limit=3, window_seconds=60)
