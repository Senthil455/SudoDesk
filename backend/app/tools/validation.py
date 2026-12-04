from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

from app.core.errors import ValidationAppError
from app.execution.native.intel import identify_hash
from app.tools.registry import ParamSpec, ToolDefinition

_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*\.?$")
_PORTS_RE = re.compile(r"^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$")
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_MAX_PARAMS = 12


def _fail(message: str) -> None:
    raise ValidationAppError(message)


def _clean_text(value: Any, spec: ParamSpec, allow_newlines: bool = False) -> str:
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        _fail(f"{spec.label}: expected text")
    text = str(value).strip()
    if len(text) > spec.max_length:
        _fail(f"{spec.label}: must be at most {spec.max_length} characters")
    if _CONTROL_CHARS.search(text):
        _fail(f"{spec.label}: contains disallowed control characters")
    if not allow_newlines and ("\n" in text or "\r" in text or "\t" in text):
        _fail(f"{spec.label}: must be a single line")
    return text


def _validate_host(value: str, spec: ParamSpec, allow_cidr: bool) -> str:
    raw = _clean_text(value, spec)
    if len(raw) < 1:
        _fail(f"{spec.label} is required")
    if "/" in raw:
        if not allow_cidr:
            _fail(f"{spec.label}: CIDR ranges are not supported for this tool")
        try:
            ipaddress.ip_network(raw, strict=False)
        except ValueError:
            _fail(f"{spec.label}: invalid CIDR range")
        return raw
    try:
        ipaddress.ip_address(raw)
        return raw
    except ValueError:
        pass
    candidate = raw.rstrip(".").lower()
    try:
        candidate.encode("idna")
    except UnicodeError:
        _fail(f"{spec.label}: invalid hostname")
    if not _HOSTNAME_RE.match(candidate):
        _fail(f"{spec.label}: enter a valid IP address, CIDR range or hostname")
    return raw


def validate_url(value: str, spec: ParamSpec) -> str:
    raw = _clean_text(value, spec)
    if len(raw) > 2048:
        _fail(f"{spec.label}: URL is too long")
    try:
        parsed = urlsplit(raw)
    except ValueError:
        _fail(f"{spec.label}: invalid URL")
    if parsed.scheme not in {"http", "https"}:
        _fail(f"{spec.label}: only http:// and https:// URLs are supported")
    if not parsed.hostname:
        _fail(f"{spec.label}: URL must include a host")
    if parsed.username or parsed.password:
        _fail(f"{spec.label}: embedded credentials are not allowed")
    try:
        port = parsed.port
    except ValueError:
        _fail(f"{spec.label}: invalid port")
    if port is not None and not 1 <= port <= 65535:
        _fail(f"{spec.label}: invalid port")
    _validate_host(parsed.hostname, spec, allow_cidr=False)
    return raw


def validate_port_range(value: str) -> str:
    if not _PORTS_RE.match(value):
        _fail("Ports: use comma-separated ports or ranges, e.g. 22,80,443 or 8000-8100")
    total = 0
    seen: set[int] = set()
    for chunk in value.split(","):
        if "-" in chunk:
            start_s, end_s = chunk.split("-", 1)
            start, end = int(start_s), int(end_s)
            if start < 1 or end > 65535 or start >= end:
                _fail("Ports: ranges must be between 1 and 65535 and ascending")
            total += end - start + 1
            if total > 200:
                _fail("Ports: at most 200 ports may be scanned in a custom range")
        else:
            port = int(chunk)
            if not 1 <= port <= 65535:
                _fail("Ports: ports must be between 1 and 65535")
            total += 1
    return value


def normalize_params(tool: ToolDefinition, raw: Any) -> dict[str, Any]:
    """Validate and normalize arbitrary user input against a tool definition."""
    if not isinstance(raw, dict):
        _fail("Parameters must be an object")
    if len(raw) > _MAX_PARAMS:
        _fail("Too many parameters")
    specs = {p.name: p for p in tool.params}
    unknown = set(raw) - set(specs)
    if unknown:
        _fail(f"Unknown parameter(s): {', '.join(sorted(unknown)[:5])}")

    cleaned: dict[str, Any] = {}
    for spec in tool.params:
        value = raw.get(spec.name, spec.default)
        if value is None or (isinstance(value, str) and not value.strip()):
            if spec.required:
                _fail(f"{spec.label} is required")
            if spec.default is not None:
                cleaned[spec.name] = spec.default
            continue

        if spec.type in {"text", "textarea", "hash", "pem"}:
            text = _clean_text(value, spec, allow_newlines=spec.type in {"textarea", "pem"})
            if spec.type == "hash":
                if len(text) < 8:
                    _fail(f"{spec.label}: hash is too short")
                if any(ch.isspace() for ch in text):
                    _fail(f"{spec.label}: hash must not contain whitespace")
                if not re.fullmatch(r"[$A-Za-z0-9+/=:._\-{}\[\]!*]+", text):
                    _fail(f"{spec.label}: hash contains unsupported characters")
            if spec.type == "pem":
                if "-----BEGIN CERTIFICATE-----" not in text or "-----END CERTIFICATE-----" not in text:
                    _fail("Certificate: provide a PEM-encoded X.509 certificate")
                if len(text) > 50_000:
                    _fail("Certificate: PEM is too large")
            cleaned[spec.name] = text
        elif spec.type == "select":
            choice = _clean_text(value, spec)
            allowed = {o.value for o in spec.options}
            if choice not in allowed:
                _fail(f"{spec.label}: invalid selection")
            cleaned[spec.name] = choice
        elif spec.type == "number":
            if isinstance(value, bool):
                _fail(f"{spec.label}: must be a number")
            try:
                number = int(value)
            except (TypeError, ValueError):
                _fail(f"{spec.label}: must be a number")
            if spec.min is not None and number < spec.min:
                _fail(f"{spec.label}: minimum is {spec.min}")
            if spec.max is not None and number > spec.max:
                _fail(f"{spec.label}: maximum is {spec.max}")
            cleaned[spec.name] = number
        elif spec.type == "port":
            try:
                number = int(value)
            except (TypeError, ValueError):
                _fail(f"{spec.label}: invalid port")
            if not 1 <= number <= 65535:
                _fail(f"{spec.label}: port must be between 1 and 65535")
            cleaned[spec.name] = number
        elif spec.type == "ip":
            ip_text = _clean_text(value, spec)
            try:
                ipaddress.ip_address(ip_text)
            except ValueError:
                _fail(f"{spec.label}: enter a valid IPv4 or IPv6 address")
            cleaned[spec.name] = ip_text
        elif spec.type == "host":
            cleaned[spec.name] = _validate_host(str(value), spec, allow_cidr=tool.id == "nmap")
        elif spec.type == "url":
            cleaned[spec.name] = validate_url(str(value), spec)
        elif spec.type == "ports":
            cleaned[spec.name] = validate_port_range(_clean_text(value, spec))
        elif spec.type == "file":
            file_id = _clean_text(value, spec)
            if not re.fullmatch(r"[0-9a-fA-F-]{36}", file_id):
                _fail(f"{spec.label}: invalid file reference")
            cleaned[spec.name] = file_id
        else:
            _fail(f"{spec.label}: unsupported field type")

    # Tool-specific refinements.
    if tool.id == "nmap":
        profile = cleaned.get("profile", "common")
        if profile not in {p.id for p in tool.profiles}:
            _fail("Scan profile is invalid")
        if profile == "discovery" and cleaned.get("port_range"):
            _fail("Custom ports cannot be combined with the Basic Discovery profile")
    if tool.id == "dns-lookup":
        if cleaned.get("record_type") == "PTR":
            try:
                ipaddress.ip_address(cleaned.get("name", ""))
            except ValueError:
                _fail("PTR lookups require an IPv4 or IPv6 address")
    if tool.id == "hash-identify":
        if not identify_hash(str(cleaned.get("hash", ""))):
            _fail("Hash: the value does not match a known password-hash format")
    if tool.id == "cve-lookup":
        cve = cleaned.get("cve_id", "")
        if not _CVE_RE.match(cve):
            _fail("CVE ID must look like CVE-2021-44228")
        cleaned["cve_id"] = cve.upper()
    if tool.id == "csr-inspect":
        pem = str(cleaned.get("pem", ""))
        if (
            "-----BEGIN CERTIFICATE REQUEST-----" not in pem
            and "-----BEGIN NEW CERTIFICATE REQUEST-----" not in pem
        ):
            _fail("CSR: provide a PEM-encoded certificate signing request")
    if tool.id == "epss-lookup":
        cve = str(cleaned.get("cve_id", ""))
        if not _CVE_RE.match(cve):
            _fail("CVE ID must look like CVE-2021-44228")
        cleaned["cve_id"] = cve.upper()
    if tool.requires_file and not cleaned.get("file_id"):
        _fail("An uploaded file is required")
    return cleaned


def job_target(tool: ToolDefinition, params: dict[str, Any]) -> str | None:
    if not tool.target_param:
        return None
    value = params.get(tool.target_param)
    if value is None:
        return None
    if tool.id in {"nmap", "traceroute"}:
        return str(value)
    return str(value)[:500]
