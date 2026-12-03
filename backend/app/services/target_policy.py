from __future__ import annotations

import asyncio
import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

from app.core.config import settings
from app.core.errors import ValidationAppError
from app.tools.registry import ToolDefinition

ALLOWED_LAB_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]
LAB_SUFFIXES = (".localhost", ".local", ".test", ".internal", ".lan")


@dataclass
class TargetDecision:
    allowed: bool
    reason: str
    host: str | None = None
    addresses: list[str] | None = None


def _is_allowed_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return any(ip.version == net.version and ip in net for net in ALLOWED_LAB_NETWORKS)


def _explicitly_authorized(host: str, extra_targets: list[str] | None = None) -> bool:
    host = host.lower().rstrip(".")
    entries = list(settings.authorized_target_list) + [str(e).strip().lower() for e in (extra_targets or [])]
    for entry in entries:
        entry = entry.lower().rstrip(".")
        if entry.startswith("*.") and (host == entry[2:] or host.endswith(entry[1:])):
            return True
        try:
            network = ipaddress.ip_network(entry, strict=False)
            if "/" in entry:
                try:
                    if ipaddress.ip_address(host) in network:
                        return True
                except ValueError:
                    continue
            elif entry == host:
                return True
        except ValueError:
            if entry == host:
                return True
    return False


async def _resolve(host: str) -> list[str]:
    try:
        infos = await asyncio.wait_for(
            asyncio.to_thread(socket.getaddrinfo, host, None, type=socket.SOCK_STREAM),
            timeout=5,
        )
    except (socket.gaierror, OSError, asyncio.TimeoutError):
        return []
    addresses: list[str] = []
    for info in infos:
        addr = info[4][0]
        if addr not in addresses:
            addresses.append(addr)
    return addresses


def extract_host(target: str) -> str | None:
    raw = target.strip()
    if "://" in raw:
        try:
            return urlsplit(raw).hostname
        except ValueError:
            return None
    if "/" in raw and ":" not in raw.split("/")[-1]:
        return raw.split("/", 1)[0]
    return raw


async def evaluate_target(
    tool: ToolDefinition,
    target: str | None,
    extra_targets: list[str] | None = None,
) -> TargetDecision:
    """Enforce the lab target policy immediately before execution."""
    if tool.network_policy in {"none", "fixed"}:
        return TargetDecision(True, "This tool does not connect to user-supplied targets.")
    if not target:
        raise ValidationAppError("This tool requires a target")
    if tool.network_policy == "public-info":
        # Passive public registry/DNS data only; syntax has already been validated.
        return TargetDecision(True, "Allowed: passive public information lookup.", target)

    host = extract_host(target)
    if not host:
        raise ValidationAppError("Unable to determine target host")

    # CIDR targets are only accepted for tools that scan address ranges. Check
    # both ends of the range so a wide prefix cannot smuggle public addresses
    # through the lab policy.
    if "/" in target and "/" not in host:
        try:
            network = ipaddress.ip_network(target, strict=False)
            if _is_allowed_ip(network.network_address) and _is_allowed_ip(network.broadcast_address):
                return TargetDecision(True, "Allowed: private/lab CIDR range.", target)
            return TargetDecision(
                False,
                "CIDR range is outside the lab policy. Add it to AUTHORIZED_TARGETS on the server if you own it.",
                target,
            )
        except ValueError:
            pass

    if _explicitly_authorized(host, extra_targets):
        return TargetDecision(True, "Allowed: target is explicitly authorized.", host)

    try:
        network = ipaddress.ip_network(host, strict=False)
        if "/" in host:
            if network.version == 4 and _is_allowed_ip(network.network_address) and _is_allowed_ip(network.broadcast_address):
                return TargetDecision(True, "Allowed: private/lab CIDR range.", host)
            return TargetDecision(
                False,
                "CIDR range is outside the lab policy. Add it to AUTHORIZED_TARGETS on the server if you own it.",
                host,
            )
    except ValueError:
        pass

    try:
        address = ipaddress.ip_address(host)
        if _is_allowed_ip(address):
            return TargetDecision(True, "Allowed: loopback/private address.", host, [host])
        return TargetDecision(
            False,
            "Public IP targets are blocked by the lab policy. Add the host to AUTHORIZED_TARGETS if you are authorized to test it.",
            host,
            [host],
        )
    except ValueError:
        pass

    addresses = await _resolve(host)
    if not addresses:
        if host.lower().rstrip(".").endswith(LAB_SUFFIXES):
            # Lab-suffixed names may be served by an internal resolver that is
            # unavailable here; the override is an explicit lab convention.
            return TargetDecision(True, "Allowed: lab-local hostname suffix.", host)
        return TargetDecision(False, "Target hostname could not be resolved.", host)
    public = [a for a in addresses if not _is_allowed_ip(ipaddress.ip_address(a))]
    if public:
        return TargetDecision(
            False,
            "Target resolves to a public address and is blocked by the lab policy. Authorize the host explicitly if you own it.",
            host,
            addresses,
        )
    return TargetDecision(True, "Allowed: resolves only to private/lab addresses.", host, addresses)


async def assert_target_allowed(
    tool: ToolDefinition,
    target: str | None,
    extra_targets: list[str] | None = None,
) -> TargetDecision:
    decision = await evaluate_target(tool, target, extra_targets)
    if not decision.allowed:
        raise ValidationAppError(decision.reason)
    return decision
