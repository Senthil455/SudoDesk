from __future__ import annotations

import socket
import ssl
import time
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

import httpx

from app.execution.context import ExecutionContext, ToolExecutionError, ToolResult, finding
from app.services.target_policy import evaluate_target

SECURITY_HEADERS = {
    "content-security-policy": "Content-Security-Policy",
    "x-content-type-options": "X-Content-Type-Options",
    "x-frame-options": "X-Frame-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
    "strict-transport-security": "Strict-Transport-Security",
}


async def http_headers(ctx: ExecutionContext) -> ToolResult:
    url = str(ctx.params["url"])
    follow = str(ctx.params.get("follow_redirects", "true")) == "true"
    redirect_chain: list[dict] = []
    current = url
    headers: list[tuple[str, str]] = []
    status_code = 0
    http_version = ""
    started = time.monotonic()
    server = ""

    async with httpx.AsyncClient(
        timeout=httpx.Timeout(15.0),
        verify=True,
        follow_redirects=False,
        trust_env=False,
        headers={
            "User-Agent": "SudoDesk/1.0 (authorized security assessment)",
            "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.5",
        },
    ) as client:
        for hop in range(4):
            decision = await evaluate_target(ctx.tool, current, ctx.extra_authorized_targets)
            if not decision.allowed:
                raise ToolExecutionError(f"Redirect target blocked: {decision.reason}")
            try:
                async with client.stream("GET", current) as response:
                    status_code = response.status_code
                    headers = list(response.headers.multi_items())
                    http_version = response.http_version
                    server = response.headers.get("server", "")
                    location = response.headers.get("location")
                    redirect_chain.append(
                        {"url": current, "status": response.status_code, "location": location}
                    )
                    if follow and response.is_redirect and location and hop < 3:
                        current = urljoin(current, location)
                        continue
                    break
            except httpx.HTTPError as exc:
                raise ToolExecutionError(f"HTTP request failed: {exc.__class__.__name__}") from exc

    elapsed_ms = int((time.monotonic() - started) * 1000)
    lower_headers: dict[str, str] = {}
    cookie_headers: list[str] = []
    for key, value in headers:
        key_l = key.lower()
        if key_l == "set-cookie":
            cookie_headers.append(value)
        else:
            lower_headers[key_l] = value
    parsed = urlsplit(current)
    is_https = parsed.scheme == "https"

    findings: list[dict] = []
    expected: list[str] = [h for h in SECURITY_HEADERS if h != "strict-transport-security" or is_https]
    missing = [h for h in expected if h not in lower_headers]
    present = [h for h in expected if h in lower_headers]

    severities = {
        "content-security-policy": ("medium", "A Content-Security-Policy limits injection impact."),
        "x-content-type-options": ("low", "Set X-Content-Type-Options to nosniff to prevent MIME sniffing."),
        "x-frame-options": ("medium", "Clickjacking protection is missing."),
        "referrer-policy": ("low", "A restrictive Referrer-Policy limits URL leakage to third parties."),
        "permissions-policy": ("low", "Permissions-Policy restricts powerful browser features."),
        "strict-transport-security": ("medium", "HSTS is missing on an HTTPS endpoint."),
    }
    for header in missing:
        severity, recommendation = severities[header]
        findings.append(
            finding(
                f"Missing {SECURITY_HEADERS[header]}",
                severity,
                f"The response did not include the {SECURITY_HEADERS[header]} header.",
                recommendation,
                evidence=f"{current} -> {status_code}",
            )
        )
    if "x-content-type-options" in lower_headers and lower_headers["x-content-type-options"].lower() != "nosniff":
        findings.append(
            finding(
                "X-Content-Type-Options is not 'nosniff'",
                "low",
                "The header is present but does not use the recommended value.",
                "Set X-Content-Type-Options: nosniff.",
            )
        )
    frame_protected = "x-frame-options" in lower_headers or (
        "frame-ancestors" in lower_headers.get("content-security-policy", "").lower()
    )
    if not frame_protected:
        findings = [f for f in findings if f["title"] != "Missing X-Frame-Options"]
        findings.append(
            finding(
                "Clickjacking protection missing",
                "medium",
                "Neither X-Frame-Options nor CSP frame-ancestors was observed.",
                "Add X-Frame-Options: DENY (or SAMEORIGIN) or a CSP frame-ancestors directive.",
            )
        )
    if "server" in lower_headers:
        server_value = lower_headers["server"]
        if any(ch.isdigit() for ch in server_value):
            findings.append(
                finding(
                    "Server software version disclosed",
                    "low",
                    f"The Server header exposes version information: {server_value[:120]}",
                    "Remove or normalize version banners at the reverse proxy.",
                )
            )
    if "x-powered-by" in lower_headers:
        findings.append(
            finding(
                "Technology disclosure via X-Powered-By",
                "low",
                "The X-Powered-By header reveals backend technology.",
                "Disable the X-Powered-By header.",
            )
        )
    for cookie in cookie_headers:
        name = cookie.split("=", 1)[0].strip()[:80]
        cookie_l = cookie.lower()
        if "secure" not in cookie_l:
            findings.append(
                finding(
                    f"Cookie '{name}' missing Secure flag",
                    "medium",
                    "A cookie was set without the Secure attribute.",
                    "Set the Secure attribute on session-bearing cookies.",
                )
            )
        if "httponly" not in cookie_l:
            findings.append(
                finding(
                    f"Cookie '{name}' missing HttpOnly flag",
                    "medium",
                    "A cookie was set without HttpOnly, making it readable to JavaScript.",
                    "Set HttpOnly on cookies that do not need client-side access.",
                )
            )
        if "samesite" not in cookie_l:
            findings.append(
                finding(
                    f"Cookie '{name}' missing SameSite attribute",
                    "low",
                    "The cookie has no explicit SameSite policy.",
                    "Set SameSite=Lax or Strict where compatible.",
                )
            )

    score = 100 - (len(missing) * 12)
    if not frame_protected:
        score -= 8
    if any(f["title"].startswith("Cookie") for f in findings):
        score -= min(10, 4 * sum(1 for f in findings if f["title"].startswith("Cookie")))
    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"

    lines = [
        f"HTTP security header assessment for {url}",
        f"Final URL: {current}",
        f"Status: {status_code} {http_version}",
        f"Server: {server or '(not disclosed)'}",
        f"Elapsed: {elapsed_ms} ms",
        f"Header grade: {grade} ({score}/100) — heuristic, not a full audit",
        "",
        "Redirect chain:",
    ]
    lines += [f"  {item['status']} {item['url']}" for item in redirect_chain] or ["  (none)"]
    lines += ["", "Response headers:"]
    lines += [f"  {key}: {value}" for key, value in headers]
    lines += ["", f"Present security headers: {', '.join(present) or 'none'}"]
    lines += [f"Missing security headers: {', '.join(missing) or 'none'}"]
    ctx.output.add("\n".join(lines) + "\n")

    summary = {
        "url": url,
        "final_url": current,
        "status_code": status_code,
        "http_version": http_version,
        "server": server,
        "elapsed_ms": elapsed_ms,
        "grade": grade,
        "score": score,
        "present_security_headers": present,
        "missing_security_headers": missing,
        "redirect_chain": redirect_chain,
        "header_count": len(headers),
    }
    return ToolResult(summary=summary, findings=findings, metadata={"headers": dict(headers[:80])})


def _tls_probe(host: str, port: int) -> dict:
    verification_error: str | None = None
    for verify in (True, False):
        context = ssl.create_default_context() if verify else ssl._create_unverified_context()
        try:
            with socket.create_connection((host, port), timeout=12) as raw:
                with context.wrap_socket(raw, server_hostname=host) as tls:
                    cert_der = tls.getpeercert(binary_form=True)
                    if not cert_der:
                        raise ToolExecutionError("The endpoint did not present a certificate")
                    return {
                        "version": tls.version(),
                        "cipher": tls.cipher()[0] if tls.cipher() else "unknown",
                        "certificate_der": cert_der,
                        "verification_error": verification_error,
                    }
        except ssl.SSLCertVerificationError as exc:
            verification_error = exc.verify_message or str(exc)
            continue
        except (OSError, TimeoutError) as exc:
            raise ToolExecutionError(f"TLS connection failed: {exc.__class__.__name__}") from exc
    raise ToolExecutionError(f"TLS certificate verification failed: {verification_error or 'unknown error'}")


async def tls_inspect(ctx: ExecutionContext) -> ToolResult:
    import asyncio

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa

    host = str(ctx.params["host"])
    port = int(ctx.params.get("port", 443))
    await ctx.log("info", f"Negotiating TLS with {host}:{port}")
    result = await asyncio.to_thread(_tls_probe, host, port)
    try:
        cert = x509.load_der_x509_certificate(result["certificate_der"])
    except ValueError as exc:
        raise ToolExecutionError("The presented certificate could not be parsed") from exc

    now = datetime.now(timezone.utc)
    not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
    not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
    days_remaining = (not_after - now).days

    def _name_attrs(name) -> dict[str, str]:
        out: dict[str, str] = {}
        for attr in name:
            out[attr.rfc4514_attribute_name or attr.oid._name] = attr.value
        return out

    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(
            x509.DNSName
        )
    except x509.ExtensionNotFound:
        san = []
    try:
        basic = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        is_ca = bool(basic.ca)
    except x509.ExtensionNotFound:
        is_ca = False

    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        key_type, key_size = "RSA", key.key_size
    elif isinstance(key, ec.EllipticCurvePublicKey):
        key_type, key_size = f"EC ({key.curve.name})", key.key_size
    elif isinstance(key, dsa.DSAPublicKey):
        key_type, key_size = "DSA", key.key_size
    else:
        key_type, key_size = type(key).__name__, None

    findings: list[dict] = []
    if result["verification_error"]:
        findings.append(
            finding(
                "TLS certificate verification failed",
                "high",
                f"Standard certificate validation failed: {result['verification_error']}",
                "Install a certificate from a trusted CA that matches the hostname and is currently valid.",
            )
        )
    if not_after <= now:
        findings.append(
            finding(
                "TLS certificate has expired",
                "critical",
                f"The certificate expired on {not_after.date().isoformat()}.",
                "Renew and deploy a valid certificate immediately.",
            )
        )
    elif days_remaining <= 30:
        findings.append(
            finding(
                "TLS certificate expires soon",
                f"{'high' if days_remaining <= 7 else 'medium'}",
                f"The certificate expires in {days_remaining} day(s).",
                "Renew the certificate and verify automated rotation.",
            )
        )
    if cert.issuer == cert.subject:
        findings.append(
            finding(
                "Self-signed certificate",
                "medium",
                "The certificate subject and issuer are identical.",
                "Use a certificate issued by a trusted CA for production endpoints.",
            )
        )
    if result["version"] in {"TLSv1", "TLSv1.1", "SSLv3", "SSLv2"}:
        findings.append(
            finding(
                "Legacy TLS protocol negotiated",
                "high",
                f"The endpoint negotiated {result['version']}.",
                "Disable TLS 1.0/1.1 and require TLS 1.2 or newer.",
            )
        )
    if key_size and key_type.startswith(("RSA", "DSA")) and key_size < 2048:
        findings.append(
            finding(
                "Weak certificate key size",
                "medium",
                f"The public key is {key_type} {key_size}-bit, below current recommendations.",
                "Use RSA keys of at least 2048 bits (3072 preferred) or modern elliptic curves.",
            )
        )

    lines = [
        f"TLS inspection for {host}:{port}",
        f"Protocol: {result['version']}",
        f"Cipher suite: {result['cipher']}",
        f"Verification: {'passed' if not result['verification_error'] else 'FAILED — ' + result['verification_error']}",
        "",
        f"Subject: {cert.subject.rfc4514_string()}",
        f"Issuer: {cert.issuer.rfc4514_string()}",
        f"Serial: {cert.serial_number}",
        f"Valid from: {not_before.isoformat()}",
        f"Valid until: {not_after.isoformat()} ({days_remaining} days remaining)",
        f"Public key: {key_type} {key_size or ''}",
        f"Signature algorithm: {cert.signature_algorithm_oid.dotted_string}",
        f"Subject Alternative Names: {', '.join(san) or '(none)'}",
        f"C.A.: {is_ca}",
        "",
        f"SHA-256 fingerprint: {cert.fingerprint(hashes.SHA256()).hex()}",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    summary = {
        "host": host,
        "port": port,
        "protocol": result["version"],
        "cipher": result["cipher"],
        "verification_error": result["verification_error"],
        "subject": _name_attrs(cert.subject),
        "issuer": _name_attrs(cert.issuer),
        "serial_number": str(cert.serial_number),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_remaining": days_remaining,
        "san": san,
        "key_type": key_type,
        "key_size": key_size,
        "is_ca": is_ca,
        "fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(),
    }
    return ToolResult(summary=summary, findings=findings)
