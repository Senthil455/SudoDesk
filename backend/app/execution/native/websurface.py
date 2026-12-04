from __future__ import annotations

import asyncio
import base64
import binascii
import json
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from app.execution.context import ExecutionContext, ToolExecutionError, ToolResult, finding
from app.services.target_policy import evaluate_target

USER_AGENT = "SudoDesk/1.0 (authorized security assessment)"
MAX_BODY_BYTES = 1024 * 1024


async def _request(
    ctx: ExecutionContext,
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    max_bytes: int = 0,
) -> tuple[int, httpx.Headers, bytes]:
    decision = await evaluate_target(ctx.tool, url, ctx.extra_authorized_targets)
    if not decision.allowed:
        raise ToolExecutionError(f"Request blocked by target policy: {decision.reason}")
    try:
        async with client.stream(method, url, headers=headers) as response:
            body = b""
            if max_bytes:
                chunks: list[bytes] = []
                size = 0
                async for chunk in response.aiter_bytes():
                    remaining = max_bytes - size
                    if remaining <= 0:
                        break
                    piece = chunk[:remaining]
                    chunks.append(piece)
                    size += len(piece)
                    if size >= max_bytes:
                        break
                body = b"".join(chunks)
            return response.status_code, response.headers, body
    except httpx.HTTPError as exc:
        raise ToolExecutionError(f"HTTP request failed: {exc.__class__.__name__}") from exc


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(
        timeout=httpx.Timeout(12.0),
        follow_redirects=False,
        verify=False,
        trust_env=False,
        headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
    )


# --------------------------------------------------------------------------- JWT


def _b64url_decode(segment: str) -> bytes:
    if len(segment) > 20000:
        raise ValueError("JWT segment is too large")
    padded = segment + "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _timestamp(value: Any) -> str | None:
    if not isinstance(value, (int, float)):
        return None
    try:
        return datetime.fromtimestamp(float(value), tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def inspect_jwt(token: str) -> dict[str, Any]:
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ToolExecutionError("A JWT must contain three dot-separated segments")
    try:
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
    except (ValueError, binascii.Error, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ToolExecutionError("The JWT header or payload is not valid base64url JSON") from exc
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise ToolExecutionError("The JWT header and payload must be JSON objects")
    return {
        "header": header,
        "payload": payload,
        "signature_length": len(parts[2]),
        "algorithm": str(header.get("alg", "")),
        "type": str(header.get("typ", "")),
    }


async def jwt_inspect(ctx: ExecutionContext) -> ToolResult:
    token = str(ctx.params["token"]).strip()
    decoded = inspect_jwt(token)
    header, payload, algorithm = decoded["header"], decoded["payload"], decoded["algorithm"]
    now = datetime.now(timezone.utc)
    claims: dict[str, Any] = {}
    for key in ("iss", "aud", "sub", "exp", "nbf", "iat", "jti", "scope", "azp", "email", "role"):
        if key in payload:
            value = payload[key]
            claims[key] = (
                {"value": value, "utc": _timestamp(value)}
                if key in {"exp", "nbf", "iat"}
                else value
            )

    findings: list[dict] = []
    if algorithm.lower() in {"none", ""}:
        findings.append(
            finding(
                "JWT uses the 'none' algorithm",
                "critical",
                "The token header declares no signing algorithm, so any verifier that accepts it is bypassable.",
                "Reject 'none' explicitly and require a vetted asymmetric or HMAC algorithm.",
            )
        )
    elif algorithm.startswith("HS"):
        findings.append(
            finding(
                "JWT uses a symmetric HMAC algorithm",
                "info",
                f"The token is signed with {algorithm}. HMAC secrets must be high-entropy and rotated.",
                "Confirm the secret is strong, stored in a secret manager and never shared with clients.",
            )
        )
    if decoded["signature_length"] == 0:
        findings.append(
            finding(
                "JWT has an empty signature segment",
                "critical",
                "The signature segment is empty, which is typical of unsigned tokens.",
                "Require and verify a signature on every token.",
            )
        )
    exp = payload.get("exp")
    if exp is None:
        findings.append(
            finding(
                "JWT has no expiration time",
                "medium",
                "The payload does not contain an 'exp' claim, so the token may be valid indefinitely.",
                "Issue short-lived tokens and enforce an expiration claim.",
            )
        )
    elif isinstance(exp, (int, float)):
        if datetime.fromtimestamp(float(exp), tz=timezone.utc) < now:
            findings.append(
                finding(
                    "JWT is expired",
                    "medium",
                    f"The token expired at {_timestamp(exp)}.",
                    "Confirm the application rejects expired tokens; this token itself should not be accepted.",
                )
            )
        elif float(exp) - now.timestamp() > 365 * 24 * 3600:
            findings.append(
                finding(
                    "JWT lifetime exceeds one year",
                    "low",
                    "The expiration claim is more than a year in the future.",
                    "Use short access-token lifetimes with refresh tokens.",
                )
            )
    if "jku" in header or "x5u" in header:
        findings.append(
            finding(
                "JWT references a remote key set",
                "medium",
                "The header contains a jku or x5u URL, so the verifier may fetch attacker-controlled keys if allowlisted badly.",
                "Pin trusted key URLs server-side and never fetch arbitrary URLs from token headers.",
            )
        )
    kid = str(header.get("kid", ""))
    if kid and any(marker in kid for marker in ("../", "/", "\\", "\x00")):
        findings.append(
            finding(
                "JWT key identifier contains path characters",
                "medium",
                "The kid header contains path separators, a common injection vector in key lookup code.",
                "Resolve keys from a fixed, server-side map rather than building file paths from kid.",
            )
        )
    if "iss" not in payload or "aud" not in payload:
        findings.append(
            finding(
                "JWT is missing issuer or audience claims",
                "low",
                "The payload does not assert both 'iss' and 'aud'.",
                "Validate issuer and audience to prevent token reuse across services.",
            )
        )

    pretty_header = json.dumps(header, indent=2, ensure_ascii=False)[:4000]
    pretty_payload = json.dumps(payload, indent=2, ensure_ascii=False)[:8000]
    lines = [
        "JWT structure inspection",
        f"Algorithm: {algorithm or '(missing)'}",
        f"Type: {decoded['type'] or '(missing)'}",
        f"Signature bytes (base64url length): {decoded['signature_length']}",
        "",
        "Header:",
        pretty_header,
        "",
        "Payload:",
        pretty_payload,
        "",
        "The signature was NOT verified. This tool only decodes the token and checks structural claims.",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={
            "algorithm": algorithm,
            "type": decoded["type"],
            "claims": claims,
            "header": header,
            "payload_size": len(pretty_payload),
            "signature_present": decoded["signature_length"] > 0,
            "verified": False,
        },
        findings=findings,
    )


# -------------------------------------------------------------------- URL triage

SUSPICIOUS_TLDS = {
    "zip", "mov", "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "work",
    "link", "country", "stream", "download", "racing", "review", "loan", "men",
    "date", "party", "gdn", "bid", "win", "cam", "rest", "buzz", "monster",
    "sbs", "cyou", "icu", "foo", "bar", "shop", "online", "site", "website",
}
URL_SHORTENERS = {
    "bit.ly", "t.co", "goo.gl", "tinyurl.com", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "rb.gy", "shorturl.at", "t.ly", "bl.ink", "lnkd.in",
}
EXECUTABLE_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".hta", ".vbs", ".js",
    ".jse", ".wsf", ".ps1", ".msi", ".lnk", ".iso", ".img", ".jar", ".apk",
}


def _decode_idna(host: str) -> str | None:
    if "xn--" not in host:
        return None
    try:
        return host.encode("ascii").decode("idna")
    except (UnicodeError, UnicodeDecodeError):
        return None


async def url_analyzer(ctx: ExecutionContext) -> ToolResult:
    raw = str(ctx.params["url"]).strip()
    candidate = raw if "://" in raw else f"http://{raw}"
    try:
        parsed = urlsplit(candidate)
    except ValueError as exc:
        raise ToolExecutionError("The URL could not be parsed") from exc
    host = (parsed.hostname or "").lower()
    if not host:
        raise ToolExecutionError("The URL must include a hostname")
    host_labels = [label for label in host.split(".") if label]
    tld = host_labels[-1] if host_labels else ""
    unicode_host = _decode_idna(host)
    path = parsed.path or ""
    query = parsed.query or ""
    suspicious: list[tuple[str, str, str]] = []

    if parsed.scheme not in {"http", "https"}:
        suspicious.append(
            ("Non-web URL scheme", "high", f"The URL uses the '{parsed.scheme}' scheme rather than http/https.")
        )
    if parsed.username or parsed.password:
        suspicious.append(
            ("Embedded credentials", "high", "The URL contains user information before the host, a common obfuscation trick.")
        )
    if unicode_host:
        suspicious.append(
            ("Punycode hostname", "high", f"The host is '{host}' which decodes to '{unicode_host}' and may impersonate another brand.")
        )
    try:
        import ipaddress

        ipaddress.ip_address(host)
        suspicious.append(
            ("IP-address host", "medium", "The URL points at a raw IP address instead of a named host.")
        )
    except ValueError:
        pass
    if tld in SUSPICIOUS_TLDS:
        suspicious.append(
            ("High-risk top-level domain", "medium", f"The '{tld}' TLD is frequently used for abuse campaigns.")
        )
    if host in URL_SHORTENERS:
        suspicious.append(
            ("URL shortener", "medium", f"{host} hides the final destination and must be expanded before users click.")
        )
    if parsed.port and parsed.port not in {80, 443}:
        suspicious.append(
            ("Non-standard port", "low", f"The URL specifies port {parsed.port}.")
        )
    if len(raw) > 120:
        suspicious.append(
            ("Unusually long URL", "low", f"The URL is {len(raw)} characters long, which can hide the real domain.")
        )
    if len(host_labels) >= 5:
        suspicious.append(
            ("Deep subdomain chain", "low", f"The host has {len(host_labels)} labels; brands are often buried in long subdomains.")
        )
    if any(label.count("-") >= 3 for label in host_labels):
        suspicious.append(
            ("Hyphen-heavy hostname", "low", "A hostname label contains three or more hyphens, a common typosquatting pattern.")
        )
    if "@" in raw.split("://", 1)[-1].split("/", 1)[0]:
        suspicious.append(
            ("At-sign in authority", "high", "An @ in the authority section can make the visible host differ from the real one.")
        )
    lowered_path = path.lower()
    if any(lowered_path.endswith(ext) for ext in EXECUTABLE_EXTENSIONS):
        suspicious.append(
            ("Executable file download", "high", f"The path ends with an executable extension: {path.rsplit('.', 1)[-1]}.")
        )
    if ".." in path:
        suspicious.append(("Path traversal sequence", "medium", "The path contains '..' segments."))
    if lowered_path.count("%") >= 6:
        suspicious.append(
            ("Heavily percent-encoded path", "medium", "The path contains many percent-encoded characters that may hide its meaning.")
        )
    query_pairs = []
    for pair in query.split("&")[:30]:
        if not pair:
            continue
        key, _, value = pair.partition("=")
        query_pairs.append({"key": key[:80], "value": value[:200]})
    if any("http" in item["value"].lower() for item in query_pairs):
        suspicious.append(
            ("URL embedded in a query parameter", "medium", "A parameter contains another URL, a common open-redirect or tracking pattern.")
        )

    lines = [f"Offline URL analysis for {raw}", ""]
    lines.append(f"Scheme:   {parsed.scheme}")
    lines.append(f"Host:     {host}" + (f" (unicode: {unicode_host})" if unicode_host else ""))
    lines.append(f"Port:     {parsed.port or 'default'}")
    lines.append(f"Path:     {path or '/'}")
    lines.append(f"Query:    {query[:500] or '(none)'}")
    lines.append(f"Fragment: {parsed.fragment[:200] or '(none)'}")
    lines.append("")
    if suspicious:
        lines.append("Indicators:")
        for title, severity, description in suspicious:
            lines.append(f"  [{severity.upper()}] {title}: {description}")
    else:
        lines.append("No heuristic indicators matched. This does not prove the URL is safe.")
    ctx.output.add("\n".join(lines) + "\n")

    findings = [
        finding(title, severity, description, "Treat the link as untrusted until the destination is verified.", evidence=raw[:500])
        for title, severity, description in suspicious
    ]
    return ToolResult(
        summary={
            "url": raw[:2048],
            "scheme": parsed.scheme,
            "host": host,
            "punycode": bool(unicode_host),
            "unicode_host": unicode_host,
            "port": parsed.port,
            "path": path[:500],
            "query_parameters": query_pairs,
            "tld": tld,
            "indicators": [title for title, _, _ in suspicious],
        },
        findings=findings,
    )


# ------------------------------------------------------------------- HTTP checks


async def http_methods(ctx: ExecutionContext) -> ToolResult:
    url = str(ctx.params["url"])
    probe_header = "X-SudoDesk-Probe"
    probe_value = "sudodesk-trace-reflected"
    results: list[dict[str, Any]] = []
    findings: list[dict] = []
    async with _client() as client:
        status, headers, _ = await _request(ctx, client, "OPTIONS", url)
        allow = headers.get("allow", "")
        results.append(
            {
                "method": "OPTIONS",
                "status": status,
                "allow": allow,
                "access_control_allow_methods": headers.get("access-control-allow-methods", ""),
            }
        )
        if not allow:
            findings.append(
                finding(
                    "OPTIONS response omits the Allow header",
                    "info",
                    "The server answered OPTIONS without advertising supported methods.",
                    "Advertise only the methods the endpoint actually implements.",
                )
            )
        else:
            risky = [m.strip().upper() for m in allow.split(",") if m.strip().upper() in {"PUT", "DELETE", "PATCH", "TRACE", "CONNECT"}]
            if risky:
                findings.append(
                    finding(
                        "Sensitive HTTP methods advertised",
                        "low",
                        f"The Allow header lists: {', '.join(sorted(risky))}.",
                        "Confirm these methods require authentication and authorization, and disable unused verbs at the edge.",
                    )
                )

        trace_status, trace_headers, trace_body = await _request(
            ctx, client, "TRACE", url, headers={probe_header: probe_value}, max_bytes=8192
        )
        reflected = probe_value.encode() in trace_body
        results.append({"method": "TRACE", "status": trace_status, "reflected": reflected})
        if trace_status == 200 and reflected:
            findings.append(
                finding(
                    "HTTP TRACE is enabled and reflects headers",
                    "medium",
                    "The server echoed a custom request header in the TRACE response.",
                    "Disable TRACE at the web server or reverse proxy.",
                )
            )

    lines = [f"HTTP method audit for {url}", ""]
    for item in results:
        extra = f" Allow: {item.get('allow')}" if item.get("allow") is not None else ""
        mirrored = " (header reflected)" if item.get("reflected") else ""
        lines.append(f"{item['method']:<8} -> {item['status']}{extra}{mirrored}")
    lines += ["", "Only OPTIONS and TRACE are exercised; state-changing methods are never sent."]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={"url": url, "results": results, "trace_reflected": any(r.get("reflected") for r in results)},
        findings=findings,
    )


async def cors_audit(ctx: ExecutionContext) -> ToolResult:
    url = str(ctx.params["url"])
    probe_origin = "https://sudodesk-cors-probe.invalid"
    null_origin = "null"
    results: list[dict[str, Any]] = []
    findings: list[dict] = []
    async with _client() as client:
        for origin in (probe_origin, null_origin):
            status, headers, _ = await _request(
                ctx, client, "GET", url, headers={"Origin": origin, "Accept": "*/*"}
            )
            results.append(
                {
                    "origin": origin,
                    "status": status,
                    "allow_origin": headers.get("access-control-allow-origin", ""),
                    "allow_credentials": headers.get("access-control-allow-credentials", ""),
                    "vary": headers.get("vary", ""),
                }
            )

    for item in results:
        allow_origin = item["allow_origin"]
        credentials = item["allow_credentials"].strip().lower() == "true"
        if allow_origin == item["origin"]:
            if credentials:
                findings.append(
                    finding(
                        "CORS reflects an arbitrary origin with credentials",
                        "critical",
                        f"The server reflected Origin {item['origin']} and allowed credentials.",
                        "Use an explicit allowlist of trusted origins and never reflect arbitrary Origin values with credentials.",
                        evidence=f"ACAO: {allow_origin}",
                    )
                )
            else:
                findings.append(
                    finding(
                        "CORS reflects an arbitrary origin",
                        "medium",
                        f"The server reflected Origin {item['origin']}.",
                        "Validate Origin against a fixed allowlist.",
                        evidence=f"ACAO: {allow_origin}",
                    )
                )
        elif allow_origin == "*" and credentials:
            findings.append(
                finding(
                    "CORS wildcard combined with credentials",
                    "high",
                    "The response uses Access-Control-Allow-Origin: * together with credentials.",
                    "Use an explicit origin allowlist; browsers reject wildcard plus credentials for good reason.",
                )
            )
        elif allow_origin == "*":
            findings.append(
                finding(
                    "CORS permits any origin",
                    "low",
                    "The response uses Access-Control-Allow-Origin: *.",
                    "Restrict CORS to origins that need it, especially on authenticated APIs.",
                )
            )
        if allow_origin and allow_origin != "*" and "origin" not in item["vary"].lower():
            findings.append(
                finding(
                    "CORS response is missing Vary: Origin",
                    "low",
                    "The response varies by Origin but does not declare it in the Vary header.",
                    "Add Vary: Origin so shared caches do not serve one origin's CORS headers to another.",
                )
            )

    lines = [f"CORS audit for {url}", ""]
    for item in results:
        lines.append(
            f"Origin {item['origin']}: status {item['status']}, ACAO {item['allow_origin'] or '(none)'}, "
            f"ACAC {item['allow_credentials'] or '(none)'}"
        )
    lines.append("")
    lines.append("Only two fixed, non-resolvable probe origins are sent; no state-changing request is made.")
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(summary={"url": url, "probes": results}, findings=findings)


PATH_PROFILES: dict[str, list[str]] = {
    "common": [
        "/.env", "/.git/HEAD", "/.git/config", "/.svn/entries", "/.DS_Store",
        "/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/backup.zip",
        "/backup.tar.gz", "/db.sql", "/config.php.bak", "/web.config", "/phpinfo.php",
        "/server-status", "/actuator/health", "/actuator/env", "/swagger.json",
        "/openapi.json", "/api/docs",
    ],
    "admin": [
        "/admin", "/admin/", "/login", "/wp-admin/", "/wp-login.php",
        "/administrator/", "/phpmyadmin/", "/manager/html", "/console", "/cpanel",
        "/adminer.php", "/debug", "/metrics", "/health", "/graphql", "/api", "/api/v1",
    ],
    "backup": [
        "/backup/", "/backups/", "/db/", "/dump.sql", "/database.sql", "/site.tar.gz",
        "/www.zip", "/app.zip", "/backup.sql", "/data.json", "/config.json",
        "/config.yml", "/.env.bak", "/.env.local", "/docker-compose.yml", "/Dockerfile",
        "/package.json", "/composer.json",
    ],
}

SENSITIVE_PATH_MARKERS = (
    ".env", ".git", ".svn", ".ds_store", "backup", "dump", ".sql", ".bak",
    "phpinfo", "server-status", "actuator", "docker-compose", "dockerfile",
    ".htpasswd", "id_rsa", ".pem",
)


def _path_severity(path: str, status: int) -> tuple[str, str] | None:
    lowered = path.lower()
    if status not in {200, 206}:
        return None
    if any(marker in lowered for marker in SENSITIVE_PATH_MARKERS):
        return ("high", "The path returned content and is commonly associated with exposed secrets or backups.")
    if "admin" in lowered or "phpmyadmin" in lowered or "manager" in lowered or "console" in lowered:
        return ("medium", "An administrative interface is reachable and should be restricted.")
    if lowered.startswith(("/actuator", "/metrics", "/health", "/debug")):
        return ("low", "Operational endpoints can reveal internal state.")
    return None


async def path_discovery(ctx: ExecutionContext) -> ToolResult:
    url = str(ctx.params["url"])
    profile = str(ctx.params.get("profile", "common"))
    paths = PATH_PROFILES.get(profile)
    if paths is None:
        raise ToolExecutionError("Unsupported discovery profile")
    parsed = urlsplit(url)
    base = urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))
    await ctx.log("info", f"Probing {len(paths)} fixed path(s) with the '{profile}' profile")
    semaphore = asyncio.Semaphore(5)
    results: list[dict[str, Any]] = []
    findings: list[dict] = []
    async with _client() as client:

        async def probe(path: str) -> dict[str, Any]:
            async with semaphore:
                target = urljoin(base + "/", path.lstrip("/"))
                try:
                    status, headers, _ = await _request(ctx, client, "GET", target)
                except ToolExecutionError:
                    return {"path": path, "status": None, "error": True}
                return {
                    "path": path,
                    "status": status,
                    "content_type": headers.get("content-type", "")[:120],
                    "content_length": headers.get("content-length", ""),
                }

        results = await asyncio.gather(*(probe(path) for path in paths))

    for item in results:
        if item.get("error"):
            continue
        severity = _path_severity(item["path"], item["status"] or 0)
        if severity:
            level, description = severity
            findings.append(
                finding(
                    f"Reachable path: {item['path']}",
                    level,
                    f"{description} HTTP status {item['status']} was returned.",
                    "Remove exposed artifacts from the web root or restrict access at the reverse proxy.",
                    evidence=f"{base}{item['path']} -> {item['status']}",
                )
            )

    reachable = [item for item in results if item.get("status") and item["status"] < 400]
    lines = [f"Content discovery for {base} (profile: {profile})", ""]
    for item in results:
        status = item.get("status") if not item.get("error") else "error"
        lines.append(f"{str(status):<6} {item['path']}")
    lines += [
        "",
        f"Reachable paths: {len(reachable)} of {len(paths)} probed.",
        "Only GET requests are sent; response bodies are not downloaded. Redirects are not followed.",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={
            "base_url": base,
            "profile": profile,
            "probed": len(paths),
            "reachable": len(reachable),
            "results": results,
        },
        findings=findings[:80],
    )


def parse_security_txt(text: str) -> dict[str, Any]:
    fields: dict[str, list[str]] = {}
    comments: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            if line.startswith("#"):
                comments.append(line[:200])
            continue
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        fields.setdefault(key.strip().lower(), []).append(value.strip()[:500])
    return {"fields": fields, "comments": comments[:20]}


async def security_txt(ctx: ExecutionContext) -> ToolResult:
    url = str(ctx.params["url"])
    parsed = urlsplit(url)
    base = urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))
    probes = [
        ("security_txt_well_known", "/.well-known/security.txt"),
        ("security_txt_root", "/security.txt"),
        ("robots", "/robots.txt"),
        ("change_password", "/.well-known/change-password"),
    ]
    results: dict[str, Any] = {}
    findings: list[dict] = []
    async with _client() as client:
        for key, path in probes:
            target = base + path
            try:
                status, headers, body = await _request(ctx, client, "GET", target, max_bytes=262144)
            except ToolExecutionError:
                results[key] = {"url": target, "status": None}
                continue
            text = body.decode("utf-8", errors="replace")
            entry: dict[str, Any] = {
                "url": target,
                "status": status,
                "content_type": headers.get("content-type", "")[:120],
            }
            if key.startswith("security_txt") and status == 200:
                parsed_txt = parse_security_txt(text)
                entry.update(parsed_txt)
                expires = (parsed_txt["fields"].get("expires") or [None])[0]
                if expires:
                    try:
                        expiry = datetime.fromisoformat(expires.replace("Z", "+00:00"))
                        if expiry.tzinfo is None:
                            expiry = expiry.replace(tzinfo=timezone.utc)
                        entry["expired"] = expiry < datetime.now(timezone.utc)
                        entry["expires_at"] = expiry.isoformat()
                    except ValueError:
                        entry["expired"] = None
                entry["has_contact"] = bool(parsed_txt["fields"].get("contact"))
            elif key == "robots" and status == 200:
                disallow = [
                    line.split(":", 1)[1].strip()[:200]
                    for line in text.splitlines()
                    if line.strip().lower().startswith("disallow:") and line.split(":", 1)[1].strip()
                ]
                entry["disallow"] = disallow[:100]
            elif key == "change_password":
                entry["present"] = status in {200, 301, 302, 303, 307, 308}
            results[key] = entry

    security_entries = [results.get("security_txt_well_known"), results.get("security_txt_root")]
    live = [entry for entry in security_entries if entry and entry.get("status") == 200]
    if not live:
        findings.append(
            finding(
                "No security.txt published",
                "low",
                "Neither /.well-known/security.txt nor /security.txt returned content.",
                "Publish an RFC 9116 security.txt with a monitored Contact and an Expires date.",
            )
        )
    else:
        primary = live[0]
        if not primary.get("has_contact"):
            findings.append(
                finding(
                    "security.txt has no Contact field",
                    "medium",
                    "The published security.txt does not include a Contact entry.",
                    "Add at least one monitored contact method as required by RFC 9116.",
                )
            )
        if primary.get("expired"):
            findings.append(
                finding(
                    "security.txt has expired",
                    "medium",
                    f"The Expires date ({primary.get('expires_at')}) is in the past.",
                    "Refresh the Expires field and review the contact details.",
                )
            )
    robots = results.get("robots")
    if robots and robots.get("status") == 200:
        paths = robots.get("disallow") or []
        sensitive = [p for p in paths if any(marker in p.lower() for marker in ("admin", "backup", "config", ".git", ".env", "db"))]
        if sensitive:
            findings.append(
                finding(
                    "robots.txt discloses sensitive paths",
                    "low",
                    "robots.txt lists paths that suggest administrative or backup locations: " + ", ".join(sensitive[:8]),
                    "Do not rely on robots.txt for access control; remove sensitive paths from it and enforce authorization.",
                )
            )

    lines = [f"security.txt and policy file review for {base}", ""]
    for key, entry in results.items():
        lines.append(f"{key}: status {entry.get('status')} ({entry.get('url')})")
        if entry.get("fields"):
            for field, values in entry["fields"].items():
                lines.append(f"  {field}: {', '.join(values)[:300]}")
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={"base_url": base, "files": results},
        findings=findings,
        metadata={"standard": "RFC 9116"},
    )


class _FormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict[str, Any]] = []
        self._current: dict[str, Any] | None = None
        self._inputs = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = {key.lower(): (value or "") for key, value in attrs}
        if tag == "form":
            if self._current is not None:
                self.forms.append(self._current)
            self._current = {
                "action": attributes.get("action", ""),
                "method": (attributes.get("method") or "get").lower(),
                "inputs": [],
                "has_password": False,
            }
            return
        if self._current is None or tag not in {"input", "button", "textarea", "select"}:
            return
        if len(self._current["inputs"]) >= 200 or self._inputs >= 2000:
            return
        input_type = (attributes.get("type") or ("text" if tag in {"textarea", "select"} else "submit")).lower()
        name = attributes.get("name", "")[:200]
        self._current["inputs"].append(
            {"type": input_type, "name": name, "autocomplete": attributes.get("autocomplete", "")[:40]}
        )
        self._inputs += 1
        if input_type == "password":
            self._current["has_password"] = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._current is not None:
            self.forms.append(self._current)
            self._current = None

    def close(self) -> None:
        super().close()
        if self._current is not None:
            self.forms.append(self._current)
            self._current = None


CSRF_FIELD_MARKERS = ("csrf", "authenticity_token", "__requestverificationtoken", "nonce", "_token")


def analyze_forms(html: str, page_url: str) -> list[dict[str, Any]]:
    parser = _FormParser()
    try:
        parser.feed(html)
        parser.close()
    except Exception:  # malformed markup must not abort the audit
        pass
    parsed_page = urlsplit(page_url)
    results = []
    for form in parser.forms[:200]:
        input_names = [item["name"].lower() for item in form["inputs"]]
        has_csrf = any(marker in name for name in input_names for marker in CSRF_FIELD_MARKERS)
        action_url = urljoin(page_url, form["action"] or page_url)
        parsed_action = urlsplit(action_url)
        results.append(
            {
                "action": action_url[:1000],
                "method": form["method"],
                "has_password": form["has_password"],
                "has_csrf_token": has_csrf,
                "external_action": parsed_action.hostname != parsed_page.hostname,
                "insecure_action": parsed_page.scheme == "https" and parsed_action.scheme == "http",
                "has_file_input": any(item["type"] == "file" for item in form["inputs"]),
                "password_autocomplete": next(
                    (item["autocomplete"] for item in form["inputs"] if item["type"] == "password"),
                    "",
                ),
                "input_count": len(form["inputs"]),
            }
        )
    return results


async def html_form_audit(ctx: ExecutionContext) -> ToolResult:
    url = str(ctx.params["url"])
    async with _client() as client:
        status, headers, body = await _request(ctx, client, "GET", url, max_bytes=MAX_BODY_BYTES)
    if status >= 400:
        raise ToolExecutionError(f"The page returned HTTP {status}")
    charset = headers.encoding or "utf-8"
    try:
        html = body.decode(charset, errors="replace")
    except LookupError:
        html = body.decode("utf-8", errors="replace")
    forms = analyze_forms(html, url)

    findings: list[dict] = []
    for index, form in enumerate(forms, start=1):
        label = form["action"] or url
        if form["method"] == "get" and form["has_password"]:
            findings.append(
                finding(
                    f"Form {index} submits a password with GET",
                    "high",
                    f"The form posts to {label} using GET, placing credentials in URLs and logs.",
                    "Submit credentials only with POST over HTTPS.",
                )
            )
        if form["insecure_action"]:
            findings.append(
                finding(
                    f"Form {index} downgrades to plain HTTP",
                    "high",
                    f"An HTTPS page submits to the insecure action {label}.",
                    "Submit forms only to HTTPS endpoints on the same origin.",
                )
            )
        if form["external_action"]:
            findings.append(
                finding(
                    f"Form {index} submits to an external origin",
                    "medium",
                    f"The form action points outside the audited site: {label}.",
                    "Confirm third-party form handling is intentional and covered by a data-processing agreement.",
                )
            )
        if form["has_password"] and not form["has_csrf_token"]:
            findings.append(
                finding(
                    f"Password form {index} has no visible CSRF token",
                    "medium",
                    "No anti-CSRF hidden field was observed in a form handling credentials.",
                    "Ensure the endpoint enforces CSRF protection (token or SameSite cookies) server-side.",
                )
            )
        if form["has_password"] and form["password_autocomplete"] not in {"off", "new-password", "current-password"}:
            findings.append(
                finding(
                    f"Password form {index} has no autocomplete policy",
                    "low",
                    "The password input does not declare an autocomplete value.",
                    "Set autocomplete=\"current-password\" or \"new-password\" appropriately.",
                )
            )

    lines = [f"HTML form audit for {url} (HTTP {status})", ""]
    lines.append(f"Forms found: {len(forms)}")
    for index, form in enumerate(forms, start=1):
        lines.append(
            f"  {index}. {form['method'].upper()} {form['action']} — inputs: {form['input_count']}, "
            f"password: {form['has_password']}, CSRF field: {form['has_csrf_token']}, external: {form['external_action']}"
        )
    if not forms:
        lines.append("No <form> elements were found in the first megabyte of the page.")
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={"url": url, "status_code": status, "form_count": len(forms), "forms": forms},
        findings=findings[:80],
    )
