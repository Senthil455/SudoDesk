from __future__ import annotations

import ipaddress
import re
from pathlib import Path

# ---------------------------------------------------------------------------
# Deterministic argv builders. These are the only place external command flags
# are defined; user input is inserted only into validated, bounded positions.
# ---------------------------------------------------------------------------

PORT_RE = re.compile(r"^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$")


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
