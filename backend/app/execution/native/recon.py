from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
from typing import Any

import dns.asyncresolver
import dns.exception
import dns.query
import dns.resolver

from app.execution.context import ExecutionContext, ToolExecutionError, ToolResult, finding

# Offline reference data for the port lookup tool. The risk column mirrors the
# guidance used by the TCP probe and Nmap findings so the platform is
# consistent across tools.
PORT_REFERENCE: dict[int, tuple[str, str, str]] = {
    20: ("FTP data", "info", "Legacy FTP data channel; prefer SFTP or FTPS."),
    21: ("FTP control", "medium", "FTP usually transmits credentials in clear text."),
    22: ("SSH", "info", "Restrict to management networks and require key-based authentication."),
    23: ("Telnet", "high", "Telnet transmits credentials and session data without encryption."),
    25: ("SMTP", "medium", "Mail submission should require TLS and authentication."),
    53: ("DNS", "medium", "Open resolvers can be abused for amplification attacks."),
    67: ("DHCP server", "medium", "Rogue DHCP servers can redirect client traffic."),
    69: ("TFTP", "high", "TFTP has no authentication and is often abused for file transfer."),
    80: ("HTTP", "low", "Plain HTTP exposes traffic; prefer HTTPS with HSTS."),
    110: ("POP3", "medium", "Legacy mailbox protocol; require TLS."),
    111: ("rpcbind", "medium", "RPC portmapper exposes internal RPC services."),
    123: ("NTP", "medium", "NTP amplification and time-shift attacks are possible if exposed."),
    135: ("MS RPC", "high", "Windows RPC should never be reachable from untrusted networks."),
    137: ("NetBIOS name", "medium", "Legacy NetBIOS name service leaks host information."),
    139: ("NetBIOS session", "high", "Legacy SMB over NetBIOS exposes file sharing."),
    143: ("IMAP", "medium", "Legacy mailbox protocol; require TLS."),
    161: ("SNMP", "high", "SNMPv1/v2c community strings are often default or public."),
    162: ("SNMP trap", "medium", "SNMP traps may leak infrastructure telemetry."),
    389: ("LDAP", "medium", "Plain LDAP exposes directory queries; require LDAPS or StartTLS."),
    443: ("HTTPS", "info", "Verify certificate validity and modern TLS configuration."),
    445: ("SMB", "high", "SMB exposure increases attack surface and enables lateral movement."),
    465: ("SMTPS", "info", "Verify certificate validity and authentication requirements."),
    514: ("Syslog", "medium", "Unauthenticated syslog can be spoofed or flooded."),
    587: ("SMTP submission", "info", "Require TLS and authentication for submission."),
    631: ("IPP printing", "medium", "Printer services can leak documents and configuration."),
    636: ("LDAPS", "info", "Verify certificate validity and access controls."),
    873: ("rsync", "medium", "rsync modules are frequently misconfigured without authentication."),
    993: ("IMAPS", "info", "Verify certificate validity and access controls."),
    995: ("POP3S", "info", "Verify certificate validity and access controls."),
    1025: ("NFS/rpc", "medium", "Legacy RPC services are rarely required."),
    1080: ("SOCKS proxy", "high", "An exposed proxy can be abused to relay traffic."),
    1433: ("MS SQL", "high", "Database services should not be Internet-reachable."),
    1521: ("Oracle DB", "high", "Database services should not be Internet-reachable."),
    1723: ("PPTP", "high", "PPTP is cryptographically broken."),
    1883: ("MQTT", "medium", "IoT message brokers are often unauthenticated."),
    2049: ("NFS", "high", "Exposed NFS shares can leak or allow modification of files."),
    2181: ("ZooKeeper", "high", "ZooKeeper is unauthenticated by default."),
    2222: ("Alternate SSH", "info", "Confirm the service identity before authenticating."),
    2375: ("Docker API", "critical", "Unauthenticated Docker API access is equivalent to host root."),
    2376: ("Docker API (TLS)", "high", "Verify mutual TLS and access control."),
    3000: ("Dev web app", "medium", "Development servers often lack hardening controls."),
    3128: ("Squid proxy", "high", "An open proxy can be abused for anonymous traffic."),
    3260: ("iSCSI", "high", "iSCSI exposes block storage without strong default authentication."),
    3306: ("MySQL", "high", "Database services should not be Internet-reachable."),
    3389: ("RDP", "high", "RDP is a common ransomware entry point; require NLA and MFA."),
    4369: ("Erlang EPMD", "high", "EPMD exposes Erlang distribution details."),
    5000: ("Upnp/dev web", "medium", "Development services often lack authentication."),
    5432: ("PostgreSQL", "high", "Database services should not be Internet-reachable."),
    5601: ("Kibana", "high", "Kibana often exposes indexed data without authentication."),
    5672: ("RabbitMQ", "high", "Message brokers frequently use default credentials."),
    5900: ("VNC", "critical", "VNC often lacks strong authentication and encryption."),
    5984: ("CouchDB", "high", "CouchDB admin interfaces have been widely compromised."),
    6000: ("X11", "critical", "X11 permits keystroke capture and remote window control."),
    6379: ("Redis", "critical", "Redis is often unauthenticated and Internet-reachable."),
    6443: ("Kubernetes API", "critical", "The Kubernetes API grants cluster control."),
    7001: ("WebLogic", "high", "Application servers often have known deserialization flaws."),
    8000: ("Alt HTTP", "low", "Confirm the service identity and authentication."),
    8009: ("AJP", "high", "AJP has a history of critical deserialization vulnerabilities."),
    8080: ("HTTP proxy/alt", "low", "Alternate HTTP endpoints are often less hardened."),
    8081: ("HTTP alt", "low", "Confirm the service identity and authentication."),
    8443: ("HTTPS alt", "info", "Verify certificate validity and TLS configuration."),
    8888: ("HTTP alt", "low", "Notebooks and proxies often expose data without authentication."),
    9000: ("App server", "medium", "Confirm the service identity and authentication."),
    9042: ("Cassandra", "high", "Cassandra is unauthenticated in many deployments."),
    9092: ("Kafka", "high", "Kafka brokers are often unauthenticated."),
    9200: ("Elasticsearch", "critical", "Elasticsearch indexes are frequently exposed without authentication."),
    9300: ("Elasticsearch transport", "high", "The transport port must not be Internet-reachable."),
    9418: ("Git protocol", "medium", "The unauthenticated git protocol allows anonymous cloning."),
    11211: ("Memcached", "critical", "Memcached is unauthenticated and abused for amplification."),
    27017: ("MongoDB", "critical", "MongoDB is often exposed without authentication."),
    50000: ("SAP/DB2", "high", "Enterprise middleware should be segmented."),
}


def _finding(
    title: str, severity: str, description: str, recommendation: str, evidence: str | None = None
) -> dict[str, Any]:
    return finding(title, severity, description, recommendation, evidence)


async def subnet_calculator(ctx: ExecutionContext) -> ToolResult:
    raw = str(ctx.params["cidr"]).strip()
    try:
        network = ipaddress.ip_network(raw, strict=False)
    except ValueError as exc:
        raise ToolExecutionError("Enter a valid IPv4 or IPv6 network such as 192.168.1.0/24") from exc
    hosts = list(network.hosts()) if network.num_addresses > 2 else []
    if network.version == 4:
        first_usable: str | None = str(hosts[0]) if hosts else None
        last_usable: str | None = str(hosts[-1]) if hosts else None
        broadcast: str | None = str(network.broadcast_address)
    else:
        first_usable = last_usable = None
        broadcast = None
    summary = {
        "cidr": str(network),
        "version": network.version,
        "network_address": str(network.network_address),
        "broadcast_address": broadcast,
        "netmask": str(network.netmask),
        "prefix_length": network.prefixlen,
        "total_addresses": network.num_addresses,
        "usable_hosts": max(0, network.num_addresses - 2) if network.version == 4 and network.num_addresses > 2 else len(hosts),
        "first_usable": first_usable,
        "last_usable": last_usable,
        "is_private": network.is_private,
        "is_global": network.is_global,
        "is_loopback": network.is_loopback,
    }
    lines = [
        f"Subnet calculation for {raw}",
        f"Network:        {network}",
        f"Network address:{str(network.network_address):>18}",
        f"Netmask:        {str(network.netmask):>18}",
        f"Prefix length:  /{network.prefixlen}",
        f"Total addresses:{network.num_addresses:>18}",
        f"First usable:   {(first_usable or 'n/a'):>18}",
        f"Last usable:    {(last_usable or 'n/a'):>18}",
        f"Broadcast:      {(broadcast or 'n/a'):>18}",
        "",
        f"Private: {network.is_private}  Global: {network.is_global}  Loopback: {network.is_loopback}",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    findings: list[dict] = []
    if network.version == 4 and network.prefixlen >= 24 and network.num_addresses > 4:
        findings.append(
            _finding(
                "Small subnet with limited host capacity",
                "info",
                f"The /{network.prefixlen} prefix provides only {network.num_addresses - 2} usable IPv4 hosts.",
                "Confirm the allocation matches growth plans before deployment.",
            )
        )
    return ToolResult(summary=summary, findings=findings)


async def port_reference(ctx: ExecutionContext) -> ToolResult:
    from app.execution.native.commands import expand_ports

    try:
        ports = expand_ports(str(ctx.params["ports"]))
    except ValueError as exc:
        raise ToolExecutionError(str(exc)) from exc
    entries = []
    findings: list[dict] = []
    for port in ports:
        service, risk, note = PORT_REFERENCE.get(port, ("Unassigned/unknown", "info", "No bundled reference entry; confirm the service banner."))
        entries.append({"port": port, "service": service, "risk": risk, "note": note})
        if risk in {"critical", "high"}:
            findings.append(
                _finding(
                    f"High-risk service port {port} ({service})",
                    "high" if risk == "critical" else "medium",
                    note,
                    f"Block inbound access to port {port} at the network boundary unless explicitly required and authenticated.",
                    evidence=f"{port}/tcp",
                )
            )
    lines = [f"Port reference for {len(entries)} port(s)", ""]
    for entry in entries:
        lines.append(f"{entry['port']:>5}/tcp  {entry['service']:<22} {entry['risk']:<8} {entry['note']}")
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={"count": len(entries), "ports": entries},
        findings=findings,
        metadata={"source": "bundled offline reference"},
    )


async def _resolve_records(name: str, record_type: str, resolver: Any) -> list[str]:
    try:
        answer = await resolver.resolve(name, record_type, lifetime=6, raise_on_no_answer=False)
    except (
        dns.resolver.NXDOMAIN,
        dns.resolver.NoAnswer,
        dns.resolver.NoNameservers,
        dns.exception.Timeout,
        dns.exception.DNSException,
    ):
        return []
    if answer.rrset is None:
        return []
    return [record.to_text() for record in answer]


def _strip_txt(value: str) -> str:
    return value.strip().strip('"').replace('" "', "")


def parse_spf(record: str) -> dict[str, Any]:
    text = _strip_txt(record)
    mechanisms = text.split()[1:]
    lookups = 0
    for mechanism in mechanisms:
        lowered = mechanism.lower().lstrip("+-~?")
        if lowered.startswith(("include:", "redirect=", "exists:")):
            lookups += 1
        elif lowered in {"a", "mx", "ptr"}:
            lookups += 1
    return {
        "record": text,
        "mechanisms": mechanisms,
        "all_qualifier": next((m[0] for m in mechanisms if m.lower().endswith("all")), None),
        "lookup_count": lookups,
    }


def parse_dmarc(record: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for part in _strip_txt(record).split(";"):
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        result[key.strip().lower()] = value.strip()
    return result


async def dns_security_audit(ctx: ExecutionContext) -> ToolResult:
    domain = str(ctx.params["domain"]).strip().rstrip(".").lower()
    resolver = dns.asyncresolver.Resolver(configure=True)
    resolver.lifetime = 8.0
    resolver.timeout = 4.0
    selectors = ["default", "google", "selector1", "selector2", "k1", "mail"]
    await ctx.log("info", f"Collecting DNS security records for {domain}")

    txt, mx, ns, caa, ds, dnskey = await asyncio.gather(
        _resolve_records(domain, "TXT", resolver),
        _resolve_records(domain, "MX", resolver),
        _resolve_records(domain, "NS", resolver),
        _resolve_records(domain, "CAA", resolver),
        _resolve_records(domain, "DS", resolver),
        _resolve_records(domain, "DNSKEY", resolver),
    )
    dmarc_txt = await _resolve_records(f"_dmarc.{domain}", "TXT", resolver)
    dkim: dict[str, list[str]] = {}
    for selector in selectors:
        records = await _resolve_records(f"{selector}._domainkey.{domain}", "TXT", resolver)
        if records:
            dkim[selector] = [_strip_txt(r)[:200] for r in records]

    spf_records = [_strip_txt(value) for value in txt if _strip_txt(value).lower().startswith("v=spf1")]
    dmarc_record = next((_strip_txt(v) for v in dmarc_txt if _strip_txt(v).lower().startswith("v=dmarc1")), "")
    spf = parse_spf(spf_records[0]) if spf_records else None
    dmarc = parse_dmarc(dmarc_record) if dmarc_record else None

    findings: list[dict] = []
    if not spf_records:
        findings.append(
            _finding(
                "No SPF record published",
                "medium",
                f"No v=spf1 TXT record was found for {domain}, so receivers cannot verify authorized senders.",
                "Publish a single SPF record that ends with -all and lists only required senders.",
            )
        )
    elif len(spf_records) > 1:
        findings.append(
            _finding(
                "Multiple SPF records published",
                "medium",
                f"{len(spf_records)} SPF records were returned; RFC 7208 permits exactly one.",
                "Merge the records into a single SPF policy.",
            )
        )
    elif spf and spf["lookup_count"] > 10:
        findings.append(
            _finding(
                "SPF exceeds the DNS lookup limit",
                "medium",
                f"The SPF policy performs {spf['lookup_count']} DNS lookups; the RFC 7208 limit is 10.",
                "Flatten or simplify include mechanisms to stay within the lookup limit.",
            )
        )
    if spf and spf["all_qualifier"] in {None, "+"}:
        findings.append(
            _finding(
                "SPF does not restrict unauthorized senders",
                "high" if spf["all_qualifier"] == "+" else "medium",
                "The SPF policy does not end with a hard or soft fail mechanism.",
                "End the SPF record with -all after confirming every legitimate sender is listed.",
            )
        )
    if not dmarc:
        findings.append(
            _finding(
                "No DMARC policy published",
                "medium",
                f"No v=DMARC1 record was found at _dmarc.{domain}.",
                "Publish a DMARC record starting with p=none to collect reports, then move to quarantine or reject.",
            )
        )
    elif dmarc.get("p", "none").lower() == "none":
        findings.append(
            _finding(
                "DMARC policy is monitor-only",
                "low",
                "The DMARC policy uses p=none, which reports but does not block spoofed mail.",
                "Review aggregate reports and progress the policy to quarantine or reject.",
            )
        )
    if not caa:
        findings.append(
            _finding(
                "No CAA record restricts certificate issuance",
                "low",
                f"No CAA record was found for {domain}.",
                "Publish CAA records naming only the certificate authorities you use.",
            )
        )
    if not ds:
        findings.append(
            _finding(
                "DNSSEC is not enabled",
                "low",
                "No DS record was returned for the domain, so DNS responses are not cryptographically signed.",
                "Enable DNSSEC at the registrar and publish the DS record.",
            )
        )

    lines = [f"DNS mail and domain security audit for {domain}", ""]
    lines.append("SPF: " + (spf["record"] if spf else "(missing)"))
    lines.append("DMARC: " + (dmarc_record if dmarc_record else "(missing)"))
    lines.append("DKIM selectors found: " + (", ".join(dkim) if dkim else "(none of the common selectors)"))
    lines.append("")
    lines.append(f"MX records ({len(mx)}): " + (", ".join(mx) or "(none)"))
    lines.append(f"NS records ({len(ns)}): " + (", ".join(ns) or "(none)"))
    lines.append(f"CAA records ({len(caa)}): " + (", ".join(caa) or "(none)"))
    lines.append(f"DS records ({len(ds)}): " + (", ".join(ds) or "(none)"))
    lines.append(f"DNSKEY records ({len(dnskey)}): " + (", ".join(dnskey) or "(none)"))
    lines.append("")
    lines.append("SPF and DMARC results are heuristic; DKIM selectors are discovered by common-name probing only.")
    ctx.output.add("\n".join(lines) + "\n")

    return ToolResult(
        summary={
            "domain": domain,
            "spf": spf,
            "spf_count": len(spf_records),
            "dmarc": dmarc,
            "dmarc_record": dmarc_record,
            "dkim_selectors": sorted(dkim),
            "mx": mx,
            "ns": ns,
            "caa": caa,
            "dnssec_enabled": bool(ds),
            "dns_scores": {
                "spf": bool(spf_records),
                "dmarc": bool(dmarc),
                "dkim": bool(dkim),
                "caa": bool(caa),
                "dnssec": bool(ds),
            },
        },
        findings=findings,
        metadata={"source": "recursive DNS"},
    )


def _attempt_zone_transfer(domain: str, nameserver: str) -> list[str]:
    records: list[str] = []
    for rdata in dns.query.xfr(nameserver, domain, lifetime=20.0, timeout=5.0, relativize=False):
        records.append(rdata.to_text())
        if len(records) >= 1000:
            break
    return records


async def dns_zone_transfer(ctx: ExecutionContext) -> ToolResult:
    domain = str(ctx.params["domain"]).strip().rstrip(".").lower()
    nameserver = str(ctx.params["nameserver"]).strip().rstrip(".").lower()
    await ctx.log("info", f"Requesting an AXFR for {domain} from {nameserver}")
    try:
        records = await asyncio.wait_for(  # type: ignore[arg-type]
            asyncio.to_thread(_attempt_zone_transfer, domain, nameserver), timeout=30
        )
    except asyncio.TimeoutError as exc:
        raise ToolExecutionError("The zone transfer attempt timed out") from exc
    except Exception as exc:  # dnspython raises several transport-specific errors
        name = exc.__class__.__name__
        if name in {"TransferError", "FormError", "ShortHeader", "BadResponse"}:
            return ToolResult(
                summary={
                    "domain": domain,
                    "nameserver": nameserver,
                    "transferred": False,
                    "records": 0,
                    "reason": "The nameserver refused or failed the AXFR request.",
                },
                metadata={"exception": name},
            )
        raise ToolExecutionError(f"Zone transfer failed: {name}") from exc

    lines = [f"AXFR attempt for {domain} via {nameserver}", ""]
    lines += records[:500] or ["(no records transferred)"]
    if len(records) > 500:
        lines.append(f"... {len(records) - 500} additional record(s) omitted")
    ctx.output.add("\n".join(lines) + "\n")
    findings: list[dict] = []
    if records:
        findings.append(
            _finding(
                "DNS zone transfer permitted",
                "high",
                f"The nameserver {nameserver} returned {len(records)} zone record(s) for {domain}.",
                "Restrict AXFR/IXFR to explicitly trusted secondary nameservers using ACLs or TSIG.",
                evidence=f"{domain} via {nameserver}",
            )
        )
    return ToolResult(
        summary={
            "domain": domain,
            "nameserver": nameserver,
            "transferred": bool(records),
            "records": len(records),
            "sample": records[:200],
        },
        findings=findings,
    )


WEAK_CIPHER_MARKERS = ("null", "rc4", "3des", "des_", "export", "md5", "anon", "psk")


def classify_cipher(name: str) -> str | None:
    lowered = name.lower()
    for marker in WEAK_CIPHER_MARKERS:
        if marker in lowered:
            return f"Weak cipher suite negotiated: {name}"
    return None


def _probe_tls_version(host: str, port: int, version: ssl.TLSVersion) -> dict[str, Any]:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = version
    context.maximum_version = version
    try:
        with socket.create_connection((host, port), timeout=8) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                cipher = tls.cipher()
                return {
                    "version": tls.version(),
                    "cipher": cipher[0] if cipher else None,
                    "supported": True,
                }
    except (ssl.SSLError, OSError, ValueError, TimeoutError):
        return {"version": version.name, "cipher": None, "supported": False}


async def tls_cipher_audit(ctx: ExecutionContext) -> ToolResult:
    host = str(ctx.params["host"]).strip()
    port = int(ctx.params.get("port", 443))
    if not 1 <= port <= 65535:
        raise ToolExecutionError("Port must be between 1 and 65535")
    versions = [
        ("TLS 1.0", ssl.TLSVersion.TLSv1),
        ("TLS 1.1", ssl.TLSVersion.TLSv1_1),
        ("TLS 1.2", ssl.TLSVersion.TLSv1_2),
        ("TLS 1.3", ssl.TLSVersion.TLSv1_3),
    ]
    await ctx.log("info", f"Testing TLS protocol versions against {host}:{port}")
    results = []
    for label, version in versions:
        result = await asyncio.to_thread(_probe_tls_version, host, port, version)
        result["label"] = label
        results.append(result)
    supported = [r for r in results if r["supported"]]
    if not supported:
        raise ToolExecutionError("No TLS handshake succeeded; verify the host, port and network path")

    findings: list[dict] = []
    for item in supported:
        if item["label"] in {"TLS 1.0", "TLS 1.1"}:
            findings.append(
                _finding(
                    f"{item['label']} is supported",
                    "high",
                    f"The endpoint negotiated {item['label']} using {item['cipher']}.",
                    "Disable TLS 1.0 and 1.1 and require TLS 1.2 or newer.",
                )
            )
        weak = classify_cipher(item["cipher"] or "")
        if weak:
            findings.append(
                _finding(
                    "Weak TLS cipher suite",
                    "medium",
                    weak,
                    "Remove NULL, RC4, 3DES, EXPORT and MD5-based suites from the TLS configuration.",
                )
            )
    if not any(r["supported"] and r["label"] == "TLS 1.3" for r in supported):
        findings.append(
            _finding(
                "TLS 1.3 is not supported",
                "low",
                "The endpoint did not negotiate TLS 1.3.",
                "Enable TLS 1.3 alongside TLS 1.2 where client compatibility allows.",
            )
        )

    lines = [f"TLS protocol and cipher audit for {host}:{port}", ""]
    lines.append(f"{'Protocol':<10} {'Supported':<10} Cipher suite")
    for item in results:
        lines.append(f"{item['label']:<10} {str(item['supported']):<10} {item['cipher'] or '—'}")
    lines += ["", "Only the protocol versions above are probed; cipher preference and order are not enumerated."]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={
            "host": host,
            "port": port,
            "results": results,
            "supported_versions": [r["label"] for r in supported],
            "cipher_suites": {r["label"]: r["cipher"] for r in supported},
        },
        findings=findings,
        metadata={"method": "TLS handshake per protocol version"},
    )
