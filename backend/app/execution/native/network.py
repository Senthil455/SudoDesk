from __future__ import annotations

import asyncio
import ipaddress
import socket
from pathlib import Path

import dns.asyncresolver
import dns.exception
import dns.resolver
import dns.reversename

from app.execution.context import ExecutionContext, ToolCancelled, ToolExecutionError, ToolResult, finding


async def dns_lookup(ctx: ExecutionContext) -> ToolResult:
    name = str(ctx.params["name"]).strip()
    record_type = str(ctx.params.get("record_type", "A")).upper()
    resolver = dns.asyncresolver.Resolver(configure=True)
    resolver.lifetime = 10.0
    resolver.timeout = 5.0
    lookup = name
    if record_type == "PTR":
        lookup = dns.reversename.from_address(name).to_text()
    await ctx.log("info", f"Resolving {record_type} records for {name}")
    try:
        answer = await resolver.resolve(lookup, record_type, lifetime=10)
    except dns.resolver.NXDOMAIN:
        return ToolResult(
            summary={"query": name, "record_type": record_type, "records": [], "count": 0},
            findings=[],
            metadata={"status": "nxdomain"},
        )
    except dns.resolver.NoAnswer:
        return ToolResult(
            summary={"query": name, "record_type": record_type, "records": [], "count": 0},
            metadata={"status": "no_answer"},
        )
    except (dns.exception.Timeout, dns.resolver.NoNameservers) as exc:
        raise ToolExecutionError(f"DNS resolver error: {exc.__class__.__name__}") from exc

    records = []
    ttl = answer.rrset.ttl if answer.rrset is not None else 0
    qname = answer.qname.to_text() if answer.qname is not None else name
    lines = [f"; {record_type} records for {name}", f"; TTL\tType\tValue"]
    for record in answer:
        value = record.to_text()
        records.append({"name": qname, "ttl": ttl, "type": record_type, "value": value})
        lines.append(f"{ttl}\t{record_type}\t{value}")
    if not records:
        lines.append("(no records returned)")
    ctx.output.add("\n".join(lines) + "\n")

    findings: list[dict] = []
    if record_type == "TXT":
        flattened = " ".join(r["value"] for r in records).lower()
        if "v=spf1" not in flattened:
            findings.append(
                finding(
                    "No SPF policy found",
                    "low",
                    "TXT records were returned but none contained an SPF policy.",
                    "Publish an SPF record describing authorized mail senders for this domain.",
                )
            )
    return ToolResult(
        summary={"query": name, "record_type": record_type, "records": records, "count": len(records)},
        findings=findings,
    )


def _recv_whois(server: str, query: str) -> str:
    with socket.create_connection((server, 43), timeout=10) as sock:
        sock.settimeout(10)
        sock.sendall((query + "\r\n").encode("utf-8", errors="ignore"))
        chunks: list[bytes] = []
        size = 0
        while size < 128 * 1024:
            data = sock.recv(8192)
            if not data:
                break
            chunks.append(data)
            size += len(data)
        return b"".join(chunks).decode("utf-8", errors="replace")


def _iana_server(tld: str) -> str | None:
    try:
        text = _recv_whois("whois.iana.org", tld)
    except OSError:
        return None
    for line in text.splitlines():
        if line.lower().startswith(("whois:", "refer:")):
            candidate = line.split(":", 1)[1].strip()
            if candidate and all(c.isalnum() or c in ".-" for c in candidate):
                return candidate
    return None


async def whois_lookup(ctx: ExecutionContext) -> ToolResult:
    query = str(ctx.params["query"]).strip()
    try:
        ip = ipaddress.ip_address(query)
        server = "whois.arin.net"
        wire_query = f"n + {ip}" if ip.version == 4 else str(ip)
    except ValueError:
        tld = query.rstrip(".").rsplit(".", 1)[-1]
        if not tld.isalnum():
            raise ToolExecutionError("Invalid domain for WHOIS lookup")
        await ctx.log("info", "Discovering the authoritative WHOIS server via IANA")
        server = await asyncio.to_thread(_iana_server, tld) or "whois.iana.org"
        wire_query = query
    await ctx.log("info", f"Querying public WHOIS data via {server}")
    try:
        raw = await asyncio.wait_for(asyncio.to_thread(_recv_whois, server, wire_query), timeout=20)
    except (OSError, asyncio.TimeoutError) as exc:
        raise ToolExecutionError("WHOIS lookup failed; the remote service may be unavailable") from exc
    if not raw.strip():
        return ToolResult(
            summary={"query": query, "server": server, "characters": 0, "fields": {}},
            metadata={"empty": True},
        )
    ctx.output.add(raw)
    interesting = {
        "domain": ["Domain Name", "domain"],
        "registrar": ["Registrar:", "registrar:"],
        "created": ["Creation Date", "created:"],
        "updated": ["Updated Date", "last-modified:"],
        "expires": ["Registry Expiry Date", "expires:", "expiry:"],
        "status": ["Domain Status", "status:"],
        "org": ["OrgName", "Organisation", "org-name:"],
        "netrange": ["NetRange", "inetnum:"],
    }
    fields: dict[str, str] = {}
    for line in raw.splitlines():
        for key, prefixes in interesting.items():
            if key not in fields and any(line.strip().startswith(p) for p in prefixes):
                fields[key] = line.strip()[:300]
    summary = {"query": query, "server": server, "characters": len(raw), "fields": fields}
    return ToolResult(summary=summary)


async def ip_information(ctx: ExecutionContext) -> ToolResult:
    from app.execution.native.commands import classify_ip

    raw = str(ctx.params["ip"]).strip()
    info = classify_ip(raw)
    lines = [
        f"Address:            {info['address']}",
        f"Version:            IPv{info['version']}",
        f"Global:             {info['is_global']}",
        f"Private:            {info['is_private']}",
        f"Loopback:           {info['is_loopback']}",
        f"Link-local:         {info['is_link_local']}",
        f"Multicast:          {info['is_multicast']}",
        f"Reserved:           {info['is_reserved']}",
        f"Reverse pointer:    {info['reverse_pointer']}",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(summary=info)


async def tcp_probe(ctx: ExecutionContext) -> ToolResult:
    """Bounded TCP connectivity check (netcat-style, without a raw shell).

    Connects to an explicit, validated port list with a short timeout and
    optionally reads a small service banner. No flags, tunnels, listeners or
    arbitrary netcat behaviour are exposed.
    """
    from app.execution.native.commands import SENSITIVE_PORTS, expand_ports
    from app.services.target_policy import evaluate_target

    target = str(ctx.params["target"]).strip()
    try:
        ports = expand_ports(str(ctx.params["ports"]))
    except ValueError as exc:
        raise ToolExecutionError(str(exc)) from exc
    try:
        timeout = float(ctx.params.get("timeout_seconds", 3))
    except (TypeError, ValueError):
        timeout = 3.0
    timeout = max(0.5, min(timeout, 10.0))
    grab_banner = str(ctx.params.get("banner", "false")) == "true"

    # Re-check the target policy at the socket layer (defense in depth).
    decision = await evaluate_target(ctx.tool, target, ctx.extra_authorized_targets)
    if not decision.allowed:
        raise ToolExecutionError(decision.reason)

    await ctx.log(
        "info",
        f"Checking {len(ports)} TCP port(s) on {target} with a {timeout:g}s connect timeout",
    )
    semaphore = asyncio.Semaphore(25)

    async def check(port: int) -> dict:
        async with semaphore:
            if await ctx.cancelled():
                raise ToolCancelled()
            started = asyncio.get_running_loop().time()
            state = "error"
            banner = None
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(target, port), timeout=timeout
                )
                state = "open"
                try:
                    if grab_banner:
                        raw = await asyncio.wait_for(reader.read(256), timeout=1.0)
                        if raw:
                            banner = raw.decode("utf-8", errors="replace").strip()[:200]
                except (asyncio.TimeoutError, OSError):
                    pass
                finally:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except OSError:
                        pass
            except ConnectionRefusedError:
                state = "closed"
            except asyncio.TimeoutError:
                state = "timeout"
            except (OSError, ValueError):
                state = "error"
            elapsed_ms = int((asyncio.get_running_loop().time() - started) * 1000)
            return {"port": port, "state": state, "latency_ms": elapsed_ms, "banner": banner}

    checks = await asyncio.gather(*(check(port) for port in ports))
    open_ports = [item for item in checks if item["state"] == "open"]

    lines = [
        f"TCP connectivity check for {target}",
        f"Ports checked: {len(checks)}; open: {len(open_ports)}",
        "",
    ]
    for item in checks:
        suffix = f"  {item['banner']}" if item["banner"] else ""
        lines.append(f"{item['port']}/tcp  {item['state']:<8} {item['latency_ms']} ms{suffix}")
    if grab_banner:
        lines += ["", "Banner capture is limited to 256 bytes per open port."]
    ctx.output.add("\n".join(lines) + "\n")

    findings: list[dict] = []
    for item in open_ports:
        meta = SENSITIVE_PORTS.get(item["port"])
        if meta:
            title, severity, recommendation = meta
            findings.append(
                finding(
                    title,
                    severity,
                    f"TCP port {item['port']} accepted a connection on {target}.",
                    recommendation,
                    evidence=item["banner"],
                )
            )
    summary = {
        "target": target,
        "ports_checked": len(checks),
        "open_ports": [item["port"] for item in open_ports],
        "timeout_seconds": timeout,
        "results": checks,
    }
    return ToolResult(summary=summary, findings=findings, metadata={"banner_grab": grab_banner})


async def nmap_scan(ctx: ExecutionContext) -> ToolResult:
    import xml.etree.ElementTree as ET

    from app.execution.native.commands import build_nmap_command

    profile = str(ctx.params.get("profile", "common"))
    port_range = ctx.params.get("port_range") or None
    target = str(ctx.params["target"])
    args = build_nmap_command(target, profile, port_range)
    await ctx.log("info", f"Nmap profile: {profile}; target policy re-validated")
    await ctx.run_command(args, timeout=ctx.timeout_seconds, max_lines_logged=60)
    xml_path = Path(ctx.workdir) / "nmap-scan.xml"
    if not xml_path.exists():
        raise ToolExecutionError("Nmap completed without producing a parseable report")
    raw_xml = xml_path.read_text(encoding="utf-8", errors="replace")
    if len(raw_xml) > 5 * 1024 * 1024:
        raise ToolExecutionError("Nmap report exceeded the safe parsing limit")
    try:
        root = ET.fromstring(raw_xml)
    except ET.ParseError as exc:
        raise ToolExecutionError("Nmap report could not be parsed") from exc

    hosts = []
    findings: list[dict] = []
    sensitive_ports = {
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
    for host in root.findall("host"):
        address_el = host.find("address")
        status_el = host.find("status")
        hostnames = [h.get("name", "") for h in host.findall("hostnames/hostname")]
        host_entry = {
            "address": address_el.get("addr") if address_el is not None else "unknown",
            "status": status_el.get("state") if status_el is not None else "unknown",
            "hostnames": hostnames,
            "ports": [],
        }
        for port in host.findall("ports/port"):
            state_el = port.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue
            service_el = port.find("service")
            port_number = int(port.get("port", "0"))
            entry = {
                "port": port_number,
                "protocol": port.get("protocol", "tcp"),
                "state": "open",
                "service": service_el.get("name", "unknown") if service_el is not None else "unknown",
                "product": service_el.get("product", "") if service_el is not None else "",
                "version": service_el.get("version", "") if service_el is not None else "",
            }
            host_entry["ports"].append(entry)
            if port_number in sensitive_ports:
                title, severity, recommendation = sensitive_ports[port_number]
                findings.append(
                    finding(
                        title,
                        severity,
                        f"Port {port_number}/{entry['protocol']} is open on {host_entry['address']}.",
                        recommendation,
                        evidence=f"{port_number}/{entry['protocol']} {entry['service']} {entry['product']} {entry['version']}".strip(),
                    )
                )
        hosts.append(host_entry)

    up_hosts = sum(1 for h in hosts if h["status"] == "up")
    open_ports = sum(len(h["ports"]) for h in hosts)
    lines = [
        f"Nmap {profile} assessment completed for {target}",
        f"Hosts reported: {len(hosts)} ({up_hosts} up)",
        f"Open ports: {open_ports}",
        "",
    ]
    for host in hosts:
        lines.append(f"Host {host['address']} [{host['status']}] {' '.join(host['hostnames'])}".rstrip())
        for port in host["ports"]:
            version = " ".join(filter(None, [port["service"], port["product"], port["version"]]))
            lines.append(f"  {port['port']}/{port['protocol']}  open  {version}")
    ctx.output.add("\n".join(lines) + "\n")
    summary = {
        "target": target,
        "profile": profile,
        "hosts_total": len(hosts),
        "hosts_up": up_hosts,
        "open_ports": open_ports,
        "hosts": hosts,
    }
    return ToolResult(summary=summary, findings=findings, metadata={"scan_profile": profile})


async def traceroute(ctx: ExecutionContext) -> ToolResult:
    from app.execution.native.commands import build_traceroute_command

    target = str(ctx.params["target"])
    max_hops = int(ctx.params.get("max_hops", 16))
    args = build_traceroute_command(target, max_hops)
    await ctx.run_command(args, timeout=min(ctx.timeout_seconds, 180))
    return ToolResult(summary={"target": target, "max_hops": max_hops})


async def whatweb_scan(ctx: ExecutionContext) -> ToolResult:
    from app.execution.native.commands import build_whatweb_command

    url = str(ctx.params["url"])
    await ctx.run_command(build_whatweb_command(url), timeout=min(ctx.timeout_seconds, 180))
    return ToolResult(summary={"url": url, "engine": "WhatWeb"})


async def nikto_scan(ctx: ExecutionContext) -> ToolResult:
    from app.execution.native.commands import build_nikto_command

    url = str(ctx.params["url"])
    tuning = str(ctx.params.get("tuning", "1"))
    await ctx.log("info", "Running bounded Nikto tuning profile against the authorized URL")
    await ctx.run_command(build_nikto_command(url, tuning), timeout=min(ctx.timeout_seconds, 600), max_lines_logged=80)
    return ToolResult(summary={"url": url, "tuning": tuning, "engine": "Nikto"})
