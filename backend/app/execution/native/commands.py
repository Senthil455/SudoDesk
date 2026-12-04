from __future__ import annotations

import ipaddress
import re
from pathlib import Path

# ---------------------------------------------------------------------------
# Deterministic argv builders. These are the only place external command flags
# are defined; user input is inserted only into validated, bounded positions.
# ---------------------------------------------------------------------------

PORT_RE = re.compile(r"^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$")

# Services that deserve a finding when reachable. Shared by the Nmap parser and
# the bounded TCP connectivity check.
SENSITIVE_PORTS: dict[int, tuple[str, str, str]] = {
    21: ("FTP exposed", "medium", "FTP often transmits credentials in clear text."),
    23: ("Telnet exposed", "high", "Telnet transmits credentials and session data without encryption."),
    445: ("SMB exposed", "medium", "SMB exposure increases attack surface; confirm it is required and segmented."),
    3306: ("MySQL exposed", "medium", "Database services should not generally be reachable from untrusted networks."),
    3389: ("RDP exposed", "medium", "Remote Desktop should be restricted to management networks and hardened."),
    5900: ("VNC exposed", "high", "VNC frequently lacks strong authentication and encryption."),
    6379: ("Redis exposed", "high", "Redis is often unauthenticated and must not be Internet-reachable."),
    9200: ("Elasticsearch exposed", "high", "Elasticsearch should be protected by authentication and network controls."),
    27017: ("MongoDB exposed", "high", "MongoDB should be bound to trusted networks with authentication enabled."),
}


def expand_ports(spec: str, limit: int = 200) -> list[int]:
    """Expand a validated port list/ranges into a bounded, ordered list."""
    if not PORT_RE.fullmatch(spec):
        raise ValueError("Invalid port specification")
    ports: list[int] = []
    seen: set[int] = set()
    for chunk in spec.split(","):
        if "-" in chunk:
            start_text, end_text = chunk.split("-", 1)
            start, end = int(start_text), int(end_text)
            if start < 1 or end > 65535 or start >= end:
                raise ValueError("Port ranges must be ascending and between 1 and 65535")
            values = range(start, end + 1)
        else:
            port = int(chunk)
            if not 1 <= port <= 65535:
                raise ValueError("Ports must be between 1 and 65535")
            values = (port,)
        for port in values:
            if port in seen:
                continue
            seen.add(port)
            ports.append(port)
            if len(ports) > limit:
                raise ValueError(f"At most {limit} ports may be checked in one request")
    return ports


def build_nmap_command(target: str, profile: str, port_range: str | None = None) -> list[str]:
    args = ["nmap", "-n", "-T4"]
    if profile == "discovery":
        args.append("-sn")
    elif profile == "common":
        args += ["-sT", "--top-ports", "100"]
    elif profile == "service":
        args += ["-sT", "-sV", "--version-light", "--top-ports", "100"]
    elif profile == "comprehensive":
        args += ["-sT", "-sV", "--version-light", "--top-ports", "1000"]
    else:
        raise ValueError("Unsupported Nmap profile")
    if port_range:
        if not PORT_RE.fullmatch(port_range):
            raise ValueError("Invalid port range")
        # Replace the profile's default port selection with the explicit list.
        if "--top-ports" in args:
            idx = args.index("--top-ports")
            del args[idx : idx + 2]
        args += ["-p", port_range]
    args += ["-oX", "nmap-scan.xml", target]
    return args


def build_traceroute_command(target: str, max_hops: int) -> list[str]:
    return ["traceroute", "-n", "-m", str(int(max_hops)), target]


def build_whatweb_command(url: str) -> list[str]:
    return ["whatweb", "--color=never", "--no-errors", url]


def build_nikto_command(url: str, tuning: str) -> list[str]:
    if tuning not in {"1", "2", "3"}:
        raise ValueError("Invalid Nikto tuning profile")
    return ["nikto", "-h", url, "-Tuning", tuning, "-nointeractive", "-ask", "no"]


def build_exiftool_command(path: Path) -> list[str]:
    return ["exiftool", "-j", "-G1", "-s", str(path)]


def build_binwalk_command(path: Path) -> list[str]:
    return ["binwalk", str(path)]


def classify_ip(address: str) -> dict:
    ip = ipaddress.ip_address(address)
    return {
        "address": str(ip),
        "version": ip.version,
        "is_private": ip.is_private,
        "is_global": ip.is_global,
        "is_loopback": ip.is_loopback,
        "is_link_local": ip.is_link_local,
        "is_multicast": ip.is_multicast,
        "is_reserved": ip.is_reserved,
        "is_unspecified": ip.is_unspecified,
        "compressed": ip.compressed,
        "exploded": ip.exploded,
        "reverse_pointer": ip.reverse_pointer,
    }
