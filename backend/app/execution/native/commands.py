from __future__ import annotations

import ipaddress
import re
from pathlib import Path

# ---------------------------------------------------------------------------
# Shared validation helpers, port knowledge and the metadata consumed by the
# built-in engines. No tool in this release shells out to an OS binary.
# ---------------------------------------------------------------------------

PORT_RE = re.compile(r"^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$")

# Services that deserve a finding when reachable. Shared by the TCP scanner and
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


# ---------------------------------------------------------------------------
# Binary adapters for the previously planned integrations. Each builder emits a
# fixed argument vector; user input only reaches validated, bounded positions.
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Metadata consumed by the built-in engines (formats, wordlist, allowlists).
# ---------------------------------------------------------------------------

WORDLIST_PATH = Path(__file__).resolve().parents[2] / "resources" / "wordlists" / "common.txt"

# Formats supported by the built-in dictionary engine. Values are the
# hashlib algorithm names (NTLM is computed with an in-process MD4).
JOHN_FORMATS = {
    "auto": None,
    "md5": "md5",
    "sha1": "sha1",
    "sha256": "sha256",
    "sha512": "sha512",
    "ntlm": "ntlm",
}

HASHCAT_MODES = {
    "auto": None,
    "md5": "md5",
    "sha1": "sha1",
    "sha256": "sha256",
    "sha512": "sha512",
    "ntlm": "ntlm",
}
