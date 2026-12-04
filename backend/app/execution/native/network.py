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
