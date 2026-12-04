from __future__ import annotations

import html
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from app.core.config import settings
from app.execution.context import ExecutionContext, ToolExecutionError, ToolResult, finding
from app.execution.native.commands import (
    AUTOPSY_OPERATIONS,
    HASHCAT_MODES,
    JOHN_FORMATS,
    OPENSSL_OPERATIONS,
    VOLATILITY_PLUGINS,
    build_hashcat_command,
    build_john_command,
    build_msf_search_command,
    build_openssl_command,
    build_sleuthkit_command,
    build_volatility_command,
    build_zap_command,
)

SUSPICIOUS_PROCESS_NAMES = (
    "mimikatz",
    "psexec",
    "procdump",
    "meterpreter",
    "wce.exe",
    "ncat",
    "nc.exe",
    "pwdump",
    "lazagne",
    "cobaltstrike",
    "beacon.exe",
)
DANGEROUS_DISK_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".com", ".pif", ".hta", ".vbs",
    ".js", ".ps1", ".msi", ".lnk", ".iso", ".jar", ".apk", ".sh", ".elf",
}
AUTOPSY_LINE_RE = re.compile(
    r"^(?P<kind>[a-z]/[a-z])\s*(?P<deleted>\*)?\s+(?P<meta>\S+):\s*(?P<path>.+)$"
)


def _upload(ctx: ExecutionContext) -> Path:
    if not ctx.file_path or not ctx.file_path.exists():
        raise ToolExecutionError("The uploaded file is no longer available")
    return ctx.file_path


def _mask_secret(value: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        return "***"
    return cleaned[:1] + "*" * min(12, max(3, len(cleaned) - 1))


def _short_hash(value: str) -> str:
    cleaned = value.strip()
    return cleaned[:12] + "…" if len(cleaned) > 12 else cleaned


# ---------------------------------------------------------------------- OpenSSL

def _openssl_date(value: str) -> datetime | None:
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
        try:
            return datetime.strptime(value.strip(), fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def parse_openssl_output(operation: str, output: str) -> dict[str, Any]:
    fields: dict[str, Any] = {"operation": operation}
    for line in output.splitlines():
        stripped = line.strip()
        if stripped.startswith("Subject:"):
            fields["subject"] = stripped.split(":", 1)[1].strip()[:1000]
        elif stripped.startswith("Issuer:"):
            fields["issuer"] = stripped.split(":", 1)[1].strip()[:1000]
        elif stripped.startswith("Not Before:"):
            value = stripped.split(":", 1)[1].strip()
            fields["not_before"] = value
            parsed = _openssl_date(value)
            fields["not_before_utc"] = parsed.isoformat() if parsed else None
        elif stripped.startswith("Not After"):
            value = stripped.split(":", 1)[1].strip()
            fields["not_after"] = value
            parsed = _openssl_date(value)
            fields["not_after_utc"] = parsed.isoformat() if parsed else None
        elif stripped.startswith("Public-Key:") or stripped.startswith("Public Key:"):
            match = re.search(r"\((\d+)\s*bit\)", stripped)
            if match:
                fields["key_bits"] = int(match.group(1))
        elif stripped.startswith("Signature Algorithm:"):
            fields["signature_algorithm"] = stripped.split(":", 1)[1].strip()[:100]
    fields["dns_names"] = sorted(set(re.findall(r"DNS:([A-Za-z0-9._*-]{1,253})", output)))[:100]
    if "verify OK" in output:
        fields["signature_verified"] = True
    elif "verify failure" in output.lower() or "verify error" in output.lower():
        fields["signature_verified"] = False
    return fields


async def openssl_inspect(ctx: ExecutionContext) -> ToolResult:
    path = _upload(ctx)
    operation = str(ctx.params.get("operation", "certificate"))
    try:
        args = build_openssl_command(path, operation)
    except ValueError as exc:
        raise ToolExecutionError(str(exc)) from exc
    await ctx.log("info", f"Running fixed OpenSSL '{operation}' inspection on the uploaded file")
    output = await ctx.run_command(args, timeout=60, max_lines_logged=20)
    fields = parse_openssl_output(operation, output)
    findings: list[dict] = []
    if fields.get("signature_verified") is False:
        findings.append(
            finding(
                "CSR signature verification failed",
                "high",
                "OpenSSL reported that the certificate signing request self-signature did not verify.",
                "Reject the request and obtain a fresh key and CSR from the owner.",
            )
        )
    not_after = fields.get("not_after_utc")
    if not_after:
        try:
            expiry = datetime.fromisoformat(not_after)
        except ValueError:
            expiry = None
        if expiry and expiry < datetime.now(timezone.utc):
            findings.append(
                finding(
                    "Certificate has expired",
                    "high",
                    f"OpenSSL reports an expiry of {fields.get('not_after')}.",
                    "Replace the certificate and verify automated renewal.",
                )
            )
    bits = fields.get("key_bits")
    if isinstance(bits, int) and bits < 2048:
        findings.append(
            finding(
                "Weak public key",
                "medium",
                f"The inspected key is {bits}-bit, below current recommendations.",
                "Reissue with RSA 2048+ or a modern elliptic curve.",
            )
        )
    algorithm = str(fields.get("signature_algorithm", "")).lower()
    if "sha1" in algorithm or "md5" in algorithm:
        findings.append(
            finding(
                "Weak signature hash",
                "medium",
                f"The signature algorithm {fields.get('signature_algorithm')} uses a legacy hash.",
                "Reissue the object with SHA-256 or stronger.",
            )
        )

    lines = [
        f"OpenSSL {operation} inspection",
        f"Subject: {fields.get('subject') or '(not present)'}",
        f"Issuer: {fields.get('issuer') or '(not present)'}",
        f"Validity: {fields.get('not_before') or 'n/a'} -> {fields.get('not_after') or 'n/a'}",
        f"Public key bits: {bits or 'n/a'}",
        f"Signature algorithm: {fields.get('signature_algorithm') or 'n/a'}",
        f"DNS names: {', '.join(fields['dns_names']) or '(none)'}",
        f"Signature verified: {fields.get('signature_verified', 'n/a')}",
        "",
        "Only public certificates, CSRs, CRLs and public keys are accepted. Encryption,",
        "signing, key generation and private-key operations are not exposed.",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(summary=fields, findings=findings)


# ------------------------------------------------------------------- Volatility

def parse_volatility_output(output: str, plugin: str) -> dict[str, Any]:
    lines = [line for line in output.splitlines() if line.strip()]
    header = lines[0] if lines else ""
    data_lines = lines[1:] if len(lines) > 1 else []
    rows = len(data_lines)
    lowered = output.lower()
    suspicious = sorted({name for name in SUSPICIOUS_PROCESS_NAMES if name in lowered})
    return {
        "plugin": plugin,
        "header": header[:500],
        "rows": rows,
        "suspicious_indicators": suspicious,
        "sample": [line[:500] for line in data_lines[:40]],
    }


async def volatility_scan(ctx: ExecutionContext) -> ToolResult:
    path = _upload(ctx)
    plugin = str(ctx.params.get("plugin", "banners"))
    try:
        args = build_volatility_command(path, plugin)
    except ValueError as exc:
        raise ToolExecutionError(str(exc)) from exc
    if not path.exists() or path.stat().st_size == 0:
        raise ToolExecutionError("The memory image is empty")
    await ctx.log("info", f"Running the pinned Volatility 3 plugin '{plugin}'")
    output = await ctx.run_command(args, timeout=min(ctx.timeout_seconds, 600), max_lines_logged=30)
    if "unable to find plugin" in output.lower() or "plugin not found" in output.lower():
        raise ToolExecutionError(f"Volatility could not load the plugin '{plugin}'")
    parsed = parse_volatility_output(output, plugin)
    findings: list[dict] = []
    if parsed["suspicious_indicators"]:
        findings.append(
            finding(
                "Known offensive tooling names in memory output",
                "high",
                "Volatility output contains names associated with credential theft or remote execution: "
                + ", ".join(parsed["suspicious_indicators"]),
                "Correlate the processes with their binary paths and parent processes, and isolate the host if confirmed.",
                evidence=", ".join(parsed["suspicious_indicators"]),
            )
        )
    lines = [
        f"Volatility 3 memory analysis ({plugin})",
        f"Rows returned: {parsed['rows']}",
        f"Header: {parsed['header'] or '(none)'}",
        "",
        "Output sample:",
    ]
    lines += [f"  {line}" for line in parsed["sample"]] or ["  (no rows)"]
    lines += [
        "",
        "The image is opened read-only by Volatility. Plugin output must be correlated with",
        "other evidence before drawing conclusions about compromise.",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={**parsed, "size_bytes": path.stat().st_size},
        findings=findings,
        metadata={"plugins": sorted(VOLATILITY_PLUGINS)},
    )


# ------------------------------------------------------------------------ John

def parse_pot_file(pot: Path) -> list[dict[str, str]]:
    recovered: list[dict[str, str]] = []
    if not pot.exists():
        return recovered
    try:
        text = pot.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return recovered
    for line in text.splitlines()[:5000]:
        if ":" not in line:
            continue
        digest, plaintext = line.split(":", 1)
        recovered.append(
            {
                "hash": _short_hash(digest),
                "plaintext_preview": _mask_secret(plaintext),
            }
        )
        if len(recovered) >= 500:
            break
    return recovered


async def john_audit(ctx: ExecutionContext) -> ToolResult:
    path = _upload(ctx)
    fmt = str(ctx.params.get("format", "auto"))
    if fmt not in JOHN_FORMATS:
        raise ToolExecutionError("Unsupported John format")
    pot = Path(ctx.workdir) / "john.pot"
    try:
        args = build_john_command(path, fmt, pot)
    except ValueError as exc:
        raise ToolExecutionError(str(exc)) from exc
    await ctx.log(
        "info",
        "Running a bounded John audit with the bundled minimal wordlist; recovered values are masked",
    )
    output = await ctx.run_command(args, timeout=min(ctx.timeout_seconds, 180), max_lines_logged=10)
    lowered = output.lower()
    if "no password hashes loaded" in lowered or "no password hashes left to crack" in lowered:
        raise ToolExecutionError("John could not load any password hashes from the uploaded file")
    recovered = parse_pot_file(pot)
    findings: list[dict] = []
    if recovered:
        findings.append(
            finding(
                "Weak passwords recovered from the hash file",
                "high",
                f"John recovered {len(recovered)} credential(s) using the bundled common list.",
                "Force a reset for the affected accounts, require unique strong credentials and enable MFA.",
            )
        )
    lines = [
        f"John the Ripper audit ({fmt})",
        f"Recovered credentials: {len(recovered)}",
        "",
        "Recovered values are masked in this report; plaintext is not stored.",
    ]
    lines += [f"  {item['hash']}: {item['plaintext_preview']}" for item in recovered[:100]]
    lines += [
        "",
        "Only a bundled minimal wordlist and the uploaded hash file are used. Incremental,",
        "mask and rule-based attacks are not exposed. Run only against authorized datasets.",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={
            "format": fmt,
            "recovered_count": len(recovered),
            "recovered": recovered,
            "wordlist": "bundled common list",
        },
        findings=findings,
        metadata={"values_masked": True},
    )


# --------------------------------------------------------------------- Hashcat

def parse_hashcat_outfile(path: Path) -> list[dict[str, str]]:
    recovered: list[dict[str, str]] = []
    if not path.exists():
        return recovered
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return recovered
    for line in text.splitlines()[:5000]:
        if ":" not in line:
            continue
        digest, plaintext = line.split(":", 1)
        recovered.append(
            {
                "hash": _short_hash(digest),
                "plaintext_preview": _mask_secret(plaintext),
            }
        )
        if len(recovered) >= 500:
            break
    return recovered


async def hashcat_audit(ctx: ExecutionContext) -> ToolResult:
    path = _upload(ctx)
    mode = str(ctx.params.get("mode", "md5"))
    if mode not in HASHCAT_MODES:
        raise ToolExecutionError("Unsupported Hashcat mode")
    outfile = Path(ctx.workdir) / "hashcat.out"
    try:
        args = build_hashcat_command(path, mode, outfile)
    except ValueError as exc:
        raise ToolExecutionError(str(exc)) from exc
    await ctx.log(
        "info",
        "Running a bounded Hashcat dictionary audit with the bundled minimal wordlist; GPU is not required",
    )
    output = await ctx.run_command(args, timeout=min(ctx.timeout_seconds, 300), max_lines_logged=20)
    lowered = output.lower()
    if "no hashes loaded" in lowered or "token length exception" in lowered or "no hash-mode matches" in lowered:
        raise ToolExecutionError("Hashcat could not load the hash file for the selected mode")
    recovered = parse_hashcat_outfile(outfile)
    findings: list[dict] = []
    if recovered:
        findings.append(
            finding(
                "Hashcat recovered weak credentials",
                "high",
                f"Hashcat recovered {len(recovered)} credential(s) from the uploaded hash file.",
                "Reset the affected accounts and enforce strong, unique passwords with MFA.",
            )
        )
    lines = [
        f"Hashcat dictionary audit ({mode})",
        f"Recovered credentials: {len(recovered)}",
        "",
        "Recovered values are masked in this report; plaintext is not stored.",
    ]
    lines += [f"  {item['hash']}: {item['plaintext_preview']}" for item in recovered[:100]]
    lines += [
        "",
        "Only the bundled minimal wordlist and the uploaded file are used. No potfile is",
        "written outside the temporary job directory. Run only against authorized datasets.",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={
            "mode": mode,
            "recovered_count": len(recovered),
            "recovered": recovered,
            "wordlist": "bundled common list",
        },
        findings=findings,
        metadata={"values_masked": True, "potfile": "disabled"},
    )


# ----------------------------------------------------------------- Metasploit

def parse_msf_search(output: str) -> dict[str, Any]:
    modules: list[str] = []
    module_re = re.compile(r"\b((?:exploit|auxiliary|post|payload|encoder|nop)/[A-Za-z0-9_./-]+)")
    for line in output.splitlines():
        match = module_re.search(line)
        if match:
            module = match.group(1)[:200]
            if module not in modules:
                modules.append(module)
    return {
        "modules": modules[:200],
        "module_count": len(modules),
        "no_results": "no results" in output.lower(),
    }


async def metasploit_search(ctx: ExecutionContext) -> ToolResult:
    query = str(ctx.params["query"])
    try:
        args = build_msf_search_command(query)
    except ValueError as exc:
        raise ToolExecutionError(str(exc)) from exc
    await ctx.log("info", "Running a metadata-only Metasploit module search")
    output = await ctx.run_command(args, timeout=min(ctx.timeout_seconds, 180), max_lines_logged=40)
    parsed = parse_msf_search(output)
    lines = [
        f"Metasploit module search for '{query.strip()}'",
        f"Modules found: {parsed['module_count']}",
        "",
    ]
    lines += [f"  {module}" for module in parsed["modules"]] or ["  (no matching modules)"]
    lines += [
        "",
        "This integration is search-only. It never loads a module, configures a payload,",
        "starts a handler or opens a session.",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={"query": query.strip(), **parsed},
        metadata={"mode": "module metadata search only"},
    )


# ------------------------------------------------------------------------- ZAP

ZAP_RISK = {"3": "high", "2": "medium", "1": "low", "0": "info"}


def _strip_html(value: str) -> str:
    text = re.sub(r"<[^>]+>", " ", value or "")
    return re.sub(r"\s+", " ", html.unescape(text)).strip()


def parse_zap_report(payload: dict) -> list[dict[str, Any]]:
    alerts: list[dict[str, Any]] = []
    sites = payload.get("site") or []
    if not isinstance(sites, list):
        return alerts
    for site in sites[:20]:
        if not isinstance(site, dict):
            continue
        for alert in (site.get("alerts") or [])[:200]:
            if not isinstance(alert, dict):
                continue
            risk = str(alert.get("riskcode", "0"))
            instances = alert.get("instances") or []
            evidence = None
            if instances and isinstance(instances[0], dict):
                evidence = instances[0].get("uri") or instances[0].get("evidence")
            alerts.append(
                {
                    "name": _strip_html(str(alert.get("alert") or alert.get("name") or "ZAP alert"))[:300],
                    "severity": ZAP_RISK.get(risk, "info"),
                    "description": _strip_html(str(alert.get("desc") or ""))[:4000],
                    "recommendation": _strip_html(str(alert.get("solution") or ""))[:4000],
                    "confidence": str(alert.get("confidence", ""))[:50],
                    "evidence": str(evidence)[:500] if evidence else None,
                    "plugin_id": str(alert.get("pluginid", ""))[:20],
                }
            )
    return alerts


async def zap_baseline_scan(ctx: ExecutionContext) -> ToolResult:
    url = str(ctx.params["url"])
    report_path = Path(ctx.workdir) / "zap-report.json"
    args = build_zap_command(url, report_path, timeout_seconds=ctx.timeout_seconds)
    await ctx.log("info", "Running the OWASP ZAP baseline script against the authorized URL")
    await ctx.run_command(args, timeout=min(ctx.timeout_seconds, 900), max_lines_logged=40)
    if not report_path.exists():
        raise ToolExecutionError("ZAP completed without producing the JSON report")
    if report_path.stat().st_size > 10 * 1024 * 1024:
        raise ToolExecutionError("ZAP report exceeded the safe parsing limit")
    try:
        payload = json.loads(report_path.read_text(encoding="utf-8", errors="replace"))
    except (ValueError, OSError) as exc:
        raise ToolExecutionError("ZAP report could not be parsed") from exc
    alerts = parse_zap_report(payload)
    findings = [
        finding(
            alert["name"],
            alert["severity"],
            alert["description"] or "ZAP reported an alert for the authorized target.",
            alert["recommendation"] or "Review the ZAP evidence and remediate the underlying issue.",
            evidence=alert["evidence"],
        )
        for alert in alerts
        if alert["severity"] in {"critical", "high", "medium", "low"}
    ]
    by_severity = {level: sum(1 for alert in alerts if alert["severity"] == level) for level in ("high", "medium", "low", "info")}
    lines = [
        f"OWASP ZAP baseline results for {url}",
        f"Alerts: {len(alerts)}",
        f"By severity: {by_severity}",
        "",
        "Alerts:",
    ]
    for alert in alerts[:100]:
        lines.append(f"  [{alert['severity'].upper()}] {alert['name']} (plugin {alert['plugin_id']}, confidence {alert['confidence']})")
    lines += [
        "",
        "The baseline pass is passive-first and bounded by the configured timeout. It is not a",
        "full authenticated assessment and does not prove absence of vulnerabilities.",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={
            "url": url,
            "alert_count": len(alerts),
            "by_severity": by_severity,
            "alerts": alerts[:200],
        },
        findings=findings[:200],
        metadata={"engine": "OWASP ZAP baseline"},
    )


# --------------------------------------------------------------------- Autopsy

def parse_fls_output(output: str) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    for line in output.splitlines()[:5000]:
        match = AUTOPSY_LINE_RE.match(line.strip())
        if not match:
            continue
        entry = {
            "kind": match.group("kind"),
            "deleted": bool(match.group("deleted")),
            "inode": match.group("meta")[:60],
            "path": match.group("path")[:1000],
        }
        entries.append(entry)
        if len(entries) >= 1000:
            break
    return {"entries": entries, "entry_count": len(entries)}


async def autopsy_analyze(ctx: ExecutionContext) -> ToolResult:
    path = _upload(ctx)
    operation = str(ctx.params.get("operation", "file-list"))
    if operation not in AUTOPSY_OPERATIONS:
        raise ToolExecutionError("Unsupported disk analysis operation")
    try:
        args = build_sleuthkit_command(path, operation)
    except ValueError as exc:
        raise ToolExecutionError(str(exc)) from exc
    await ctx.log("info", f"Running the Sleuth Kit '{operation}' listing used by Autopsy")
    output = await ctx.run_command(args, timeout=min(ctx.timeout_seconds, 600), max_lines_logged=20)
    lowered = output.lower()
    if "cannot determine file system type" in lowered or "not a valid" in lowered:
        raise ToolExecutionError("Sleuth Kit could not identify a filesystem in the uploaded image")
    parsed = parse_fls_output(output)
    deleted = [entry for entry in parsed["entries"] if entry["deleted"]]
    suspicious = [
        entry
        for entry in parsed["entries"]
        if Path(entry["path"].replace("\\", "/")).suffix.lower() in DANGEROUS_DISK_EXTENSIONS
    ]
    findings: list[dict] = []
    deleted_executables = [
        entry for entry in deleted
        if Path(entry["path"].replace("\\", "/")).suffix.lower() in DANGEROUS_DISK_EXTENSIONS
    ]
    if deleted_executables:
        findings.append(
            finding(
                "Deleted executable files in the disk image",
                "high",
                f"{len(deleted_executables)} deleted executable/script entry/entries were listed: "
                + ", ".join(entry["path"][:120] for entry in deleted_executables[:5]),
                "Carve and hash the deleted content in a forensic workstation before drawing conclusions.",
                evidence=deleted_executables[0]["path"][:300],
            )
        )
    if suspicious:
        findings.append(
            finding(
                "Executable content present in the image",
                "info",
                f"{len(suspicious)} executable/script file(s) were listed.",
                "Review provenance and hashes for the listed executables.",
            )
        )
    if deleted:
        findings.append(
            finding(
                "Deleted entries recoverable",
                "low",
                f"{len(deleted)} deleted filesystem entry/entries were listed.",
                "Preserve the image and capture deleted content with a validated forensic workflow.",
            )
        )
    lines = [
        f"Autopsy/Sleuth Kit disk listing ({operation})",
        f"Entries listed: {parsed['entry_count']}",
        f"Deleted entries: {len(deleted)}",
        "",
    ]
    for entry in parsed["entries"][:200]:
        marker = " (deleted)" if entry["deleted"] else ""
        lines.append(f"  {entry['path']}{marker}")
    if not parsed["entries"]:
        lines.append("  (no filesystem entries were parsed)")
    lines += [
        "",
        "This adapter uses the Sleuth Kit fls listing engine; it does not open or manage an",
        "Autopsy case database. Attach disk images only from authorized acquisitions.",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={
            "operation": operation,
            "entry_count": parsed["entry_count"],
            "deleted_count": len(deleted),
            "entries": parsed["entries"][:300],
        },
        findings=findings,
    )


# -------------------------------------------------------------------- CyberChef

def validate_recipe(recipe: Any) -> int:
    """Return the number of operations, rejecting unsupported structures."""
    if isinstance(recipe, str):
        return 1
    if isinstance(recipe, dict):
        if not isinstance(recipe.get("op"), str) or not recipe["op"].strip():
            raise ValueError("Each recipe operation needs a non-empty 'op'")
        return 1
    if isinstance(recipe, list):
        if not recipe:
            raise ValueError("The recipe must contain at least one operation")
        if len(recipe) > 20:
            raise ValueError("At most 20 recipe operations may be chained")
        for item in recipe:
            if isinstance(item, str) and item.strip():
                continue
            if isinstance(item, dict) and isinstance(item.get("op"), str) and item["op"].strip():
                continue
            raise ValueError("Unsupported recipe operation")
        return len(recipe)
    raise ValueError("The recipe must be a string, object or array of operations")


async def cyberchef_bake(ctx: ExecutionContext) -> ToolResult:
    base = settings.cyberchef_url.strip().rstrip("/")
    if not base:
        raise ToolExecutionError("CyberChef is not configured. Set CYBERCHEF_URL to a CyberChef-compatible /bake service.")
    parsed = urlsplit(base)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ToolExecutionError("CYBERCHEF_URL must be an http(s) URL without embedded credentials")
    try:
        recipe = json.loads(str(ctx.params["recipe"]))
    except (ValueError, TypeError) as exc:
        raise ToolExecutionError("The recipe must be valid JSON") from exc
    try:
        operations = validate_recipe(recipe)
    except ValueError as exc:
        raise ToolExecutionError(str(exc)) from exc
    output_type = str(ctx.params.get("output_type", "default"))
    payload: dict[str, Any] = {"input": str(ctx.params["input"]), "recipe": recipe}
    if output_type in {"string", "number"}:
        payload["outputType"] = output_type
    await ctx.log("info", f"Sending a {operations}-operation recipe to the configured CyberChef service")
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(60.0), trust_env=False) as client:
            response = await client.post(f"{base}/bake", json=payload)
    except httpx.HTTPError as exc:
        raise ToolExecutionError(f"CyberChef request failed: {exc.__class__.__name__}") from exc
    if response.status_code == 400:
        raise ToolExecutionError("CyberChef rejected the recipe or input")
    if response.status_code != 200:
        raise ToolExecutionError(f"CyberChef returned HTTP {response.status_code}")
    try:
        data = response.json()
    except ValueError as exc:
        raise ToolExecutionError("CyberChef returned an invalid response") from exc
    if not isinstance(data, dict) or "value" not in data:
        raise ToolExecutionError("CyberChef returned an unexpected response shape")
    value = data["value"]
    rendered = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    lines = [
        "CyberChef recipe result",
        f"Operations: {operations}",
        f"Output type: {data.get('type', 'unknown')}",
        "",
        rendered[:20000],
    ]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={
            "operations": operations,
            "output_type": str(data.get("type", "unknown"))[:50],
            "output": rendered[:20000],
            "output_length": len(rendered),
        },
        metadata={"service": "CyberChef /bake", "endpoint_host": parsed.hostname},
    )
