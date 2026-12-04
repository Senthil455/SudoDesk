"""Built-in host and path scanners that replace the nmap/traceroute binaries.

The scanner uses ordinary TCP connect() calls, so it needs no special
privileges, runs on any operating system and works from the API process or a
worker. Results are reported exactly as observed.
"""

from __future__ import annotations

import asyncio
import re
import socket
import ssl
import time
from typing import Any

from app.execution.context import ExecutionContext, ToolCancelled, ToolExecutionError, ToolResult, finding
from app.execution.native.commands import SENSITIVE_PORTS, expand_ports
from app.services.target_policy import evaluate_target

TOP_100 = [
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135,
    139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548,
    554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433,
    1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986,
    4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000,
    6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9200, 9999, 10000,
    32768, 49152, 49153, 49154, 49155, 49156, 49157,
]

TOP_1000 = sorted(
    set(range(1, 1025)) | set(TOP_100) | {1433, 1521, 2049, 2375, 2376, 3000, 3306, 3389, 5432, 5601, 5900, 6379, 6443, 8000, 8080, 8081, 8443, 8888, 9000, 9090, 9200, 9300, 10000, 27017}
)

DISCOVERY_PORTS = [22, 80, 443, 445, 3389, 8080]

SERVICE_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http", 110: "pop3",
    111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap", 161: "snmp", 389: "ldap",
    443: "https", 445: "microsoft-ds", 465: "smtps", 587: "submission", 631: "ipp",
    993: "imaps", 995: "pop3s", 1433: "ms-sql-s", 1521: "oracle", 2049: "nfs", 2375: "docker",
    2376: "docker-tls", 3000: "http-alt", 3306: "mysql", 3389: "ms-wbt-server", 5432: "postgresql",
    5601: "kibana", 5900: "vnc", 6379: "redis", 6443: "kubernetes", 8000: "http-alt",
    8080: "http-proxy", 8081: "http-alt", 8443: "https-alt", 8888: "http-alt", 9000: "http-alt",
    9090: "http-alt", 9200: "elasticsearch", 9300: "elasticsearch", 10000: "webmin",
    27017: "mongodb", 49152: "upnp",
}

HTTP_PORTS = {80, 81, 3000, 5000, 8000, 8008, 8080, 8081, 8888, 9000, 9090, 10000}
TLS_PORTS = {443, 465, 993, 995, 8443, 6443, 2376}

BANNER_RE = {
    "ssh": r"SSH-[\d.]+-(\S+)",
    "ftp": r"^220[- ](.{0,80})",
    "smtp": r"^220[- ](.{0,80})",
    "pop3": r"^\+OK (.{0,80})",
    "imap": r"^\* OK (.{0,80})",
    "telnet": r"^(.{0,60})",
}

BANNER_PROTOCOLS = {"ftp", "ssh", "smtp", "pop3", "imap", "telnet"}


def _profile_ports(profile: str, port_range: str | None) -> list[int]:
    if port_range:
        try:
            return expand_ports(port_range)
        except ValueError as exc:
            raise ToolExecutionError(str(exc)) from exc
    if profile == "discovery":
        return list(DISCOVERY_PORTS)
    if profile == "common":
        return list(TOP_100)
    if profile in {"service", "comprehensive"}:
        return list(TOP_1000)
    raise ToolExecutionError("Unsupported scan profile")


async def _banner(address: str, port: int, timeout: float) -> str | None:
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(address, port), timeout=timeout)
    except (asyncio.TimeoutError, OSError, ValueError):
        return None
    try:
        raw = await asyncio.wait_for(reader.read(512), timeout=1.5)
        banner = raw.decode("utf-8", errors="replace").strip()
        return banner[:200] or None
    except (asyncio.TimeoutError, OSError):
        return None
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass


async def _http_server(address: str, port: int, timeout: float) -> tuple[int | None, str | None]:
    """Read the HTTP status line and Server header with a minimal HEAD request."""
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(address, port), timeout=timeout)
    except (asyncio.TimeoutError, OSError, ValueError):
        return None, None
    try:
        writer.write(
            b"HEAD / HTTP/1.0\r\nHost: " + address.encode("ascii", "ignore") + b"\r\nUser-Agent: SudoDesk/1.0\r\n\r\n"
        )
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(1024), timeout=2.0)
        text = raw.decode("latin-1", errors="replace")
        status_match = text.split(" ", 2)
        status = int(status_match[1]) if len(status_match) > 1 and status_match[1].isdigit() else None
        server = None
        for line in text.splitlines():
            if line.lower().startswith("server:"):
                server = line.split(":", 1)[1].strip()[:120]
                break
        return status, server
    except (asyncio.TimeoutError, OSError, ValueError):
        return None, None
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass


def _banner_version(service: str, banner: str | None, server: str | None) -> str:
    if server:
        return server
    if not banner:
        return ""
    pattern = BANNER_RE.get(service)
    if pattern:
        match = re.search(pattern, banner, re.I)
        if match and match.group(1).strip():
            return match.group(1).strip()[:80]
    return banner.splitlines()[0][:80]


async def nmap_scan(ctx: ExecutionContext) -> ToolResult:
    target = str(ctx.params["target"]).strip()
    profile = str(ctx.params.get("profile", "common"))
    ports = _profile_ports(profile, ctx.params.get("port_range") or None)

    decision = await evaluate_target(ctx.tool, target, ctx.extra_authorized_targets)
    if not decision.allowed:
        raise ToolExecutionError(decision.reason)

    try:
        address = await asyncio.get_running_loop().getaddrinfo(target, None, family=socket.AF_INET)
        address = address[0][4][0]
    except (socket.gaierror, IndexError):
        raise ToolExecutionError("The target host could not be resolved")

    await ctx.log("info", f"TCP connect scan of {len(ports)} port(s) on {target} ({address}), profile '{profile}'")
    semaphore = asyncio.Semaphore(200)
    started = time.monotonic()
    connect_timeout = 1.5

    async def check(port: int) -> dict[str, Any]:
        async with semaphore:
            if await ctx.cancelled():
                raise ToolCancelled()
            state = "filtered"
            latency = None
            begin = time.monotonic()
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(address, port), timeout=connect_timeout
                )
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass
                del reader
                state = "open"
                latency = int((time.monotonic() - begin) * 1000)
            except ConnectionRefusedError:
                state = "closed"
            except asyncio.TimeoutError:
                state = "filtered"
            except OSError:
                state = "filtered"
            return {"port": port, "state": state, "latency_ms": latency, "service": SERVICE_NAMES.get(port, "unknown")}

    results = await asyncio.gather(*(check(port) for port in ports))
    open_ports = [item for item in results if item["state"] == "open"]

    detect = profile in {"service", "comprehensive"}
    host_up = bool(open_ports) or any(item["state"] == "closed" for item in results)

    entries: list[dict[str, Any]] = []
    for item in open_ports:
        port = item["port"]
        service = item["service"]
        product = ""
        banner = None
        if service in BANNER_PROTOCOLS:
            banner = await _banner(address, port, connect_timeout)
            product = _banner_version(service, banner, None)
        elif port in HTTP_PORTS:
            _, server = await _http_server(address, port, connect_timeout)
            product = _banner_version(service, None, server)
        elif port in TLS_PORTS:
            try:
                context = ssl._create_unverified_context()
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(address, port, ssl=context), timeout=connect_timeout
                )
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass
                product = "TLS service"
            except (asyncio.TimeoutError, OSError, ssl.SSLError):
                product = ""
        version = product if detect else ""
        entries.append(
            {
                "port": port,
                "protocol": "tcp",
                "state": "open",
                "service": service,
                "product": product if detect else "",
                "version": version,
                "latency_ms": item["latency_ms"],
                "banner": banner if detect else None,
            }
        )

    findings: list[dict] = []
    for entry in entries:
        meta = SENSITIVE_PORTS.get(entry["port"])
        if meta:
            title, severity, recommendation = meta
            findings.append(
                finding(
                    title,
                    severity,
                    f"Port {entry['port']}/tcp accepted a connection on {address}.",
                    recommendation,
                    evidence=f"{entry['port']}/tcp {entry['service']} {entry['product']}".strip(),
                )
            )
    if not host_up:
        findings.append(
            finding(
                "No response from the target",
                "info",
                f"None of the {len(results)} probed TCP ports answered on {address}.",
                "Confirm the host is powered on and that the scan is permitted from this network.",
            )
        )

    elapsed = round(time.monotonic() - started, 2)
    lines = [
        f"TCP port assessment for {target} ({address})",
        f"Profile: {profile}; ports probed: {len(results)}; open: {len(entries)}",
        f"Host state: {'up' if host_up else 'no response'}; elapsed: {elapsed}s",
        "",
    ]
    for entry in entries:
        detail = " ".join(filter(None, [entry["service"], entry["product"]]))
        lines.append(f"  {entry['port']}/tcp  open  {detail}".rstrip())
    if not entries:
        lines.append("  (no open ports found)")
    lines += [
        "",
        "A TCP connect scan is used, so no raw sockets or root privileges are required.",
        "Filtered means the connection timed out or was reset without a reply.",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    summary = {
        "target": target,
        "address": address,
        "profile": profile,
        "hosts_total": 1,
        "hosts_up": 1 if host_up else 0,
        "open_ports": len(entries),
        "elapsed_seconds": elapsed,
        "hosts": [
            {
                "address": address,
                "status": "up" if host_up else "down",
                "hostnames": [target] if target != address else [],
                "ports": entries,
            }
        ],
    }
    return ToolResult(summary=summary, findings=findings, metadata={"scan_profile": profile, "engine": "built-in TCP connect"})


# ------------------------------------------------------------------ traceroute


def _icmp_error_queue(address: str, max_hops: int, timeout: float) -> tuple[list[dict[str, Any]], str | None]:
    """Unprivileged UDP traceroute using the Linux IP_RECVERR error queue."""
    if not hasattr(socket, "MSG_ERRQUEUE") or not hasattr(socket, "IP_RECVERR"):
        return [], "hop discovery is not supported on this platform"
    hops: list[dict[str, Any]] = []
    try:
        destination = socket.gethostbyname(address)
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        probe.setsockopt(socket.IPPROTO_IP, socket.IP_RECVERR, 1)
        probe.settimeout(timeout)
    except OSError as exc:
        return [], f"could not open a probe socket ({exc.__class__.__name__})"
    try:
        for ttl in range(1, max_hops + 1):
            probe.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
            started = time.monotonic()
            try:
                probe.sendto(b"SudoDesk", (destination, 33434 + ttl))
            except OSError:
                continue
            hop: dict[str, Any] = {"hop": ttl, "address": None, "rtt_ms": None}
            try:
                data, ancdata, _flags, _addr = probe.recvmsg(512, 512, socket.MSG_ERRQUEUE)
                del data
                for level, kind, payload in ancdata:
                    if level == socket.IPPROTO_IP and kind == socket.IP_RECVERR and len(payload) >= 20:
                        hop["address"] = socket.inet_ntoa(payload[20:24])
                        break
                hop["rtt_ms"] = int((time.monotonic() - started) * 1000)
            except (socket.timeout, OSError):
                pass
            if hop["address"]:
                hops.append(hop)
                if hop["address"] == destination:
                    break
            else:
                hops.append(hop)
        return hops, None
    finally:
        probe.close()


async def _tcp_reachability(address: str) -> tuple[bool, int | None]:
    for port in (443, 80):
        begin = time.monotonic()
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(address, port), timeout=2.0)
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
            del reader
            return True, int((time.monotonic() - begin) * 1000)
        except ConnectionRefusedError:
            return True, int((time.monotonic() - begin) * 1000)
        except (asyncio.TimeoutError, OSError, ValueError):
            continue
    return False, None


async def traceroute(ctx: ExecutionContext) -> ToolResult:
    target = str(ctx.params["target"]).strip()
    max_hops = max(1, min(int(ctx.params.get("max_hops", 16)), 30))
    decision = await evaluate_target(ctx.tool, target, ctx.extra_authorized_targets)
    if not decision.allowed:
        raise ToolExecutionError(decision.reason)
    try:
        address = await asyncio.get_running_loop().getaddrinfo(target, None, family=socket.AF_INET)
        address = address[0][4][0]
    except (socket.gaierror, IndexError):
        raise ToolExecutionError("The target host could not be resolved")

    await ctx.log("info", f"Tracing a path to {target} ({address}) with at most {max_hops} hops")
    hops, limitation = await asyncio.to_thread(_icmp_error_queue, address, max_hops, 1.0)
    reachable, latency = await _tcp_reachability(address)

    lines = [f"Path trace to {target} ({address})", ""]
    if hops:
        for hop in hops:
            hop_address = hop["address"] or "*"
            rtt = f"{hop['rtt_ms']} ms" if hop["rtt_ms"] is not None else "*"
            lines.append(f"  {hop['hop']:>2}  {hop_address:<16} {rtt}")
    else:
        lines.append("  (no intermediate hops were reported by this host)")
    lines += [
        "",
        f"Target reachable over TCP: {reachable}" + (f" ({latency} ms)" if latency is not None else ""),
    ]
    if limitation:
        lines += [
            "",
            f"Note: {limitation}. Hop discovery needs ICMP error-queue support (Linux) or",
            "raw-socket privileges; the reachability check above is still real.",
        ]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={
            "target": target,
            "address": address,
            "max_hops": max_hops,
            "hops": hops,
            "reachable": reachable,
            "latency_ms": latency,
            "limitation": limitation,
        },
        metadata={"engine": "built-in UDP/TTL probe" if not limitation else "built-in reachability probe"},
    )
