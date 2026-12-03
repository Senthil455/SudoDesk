from __future__ import annotations

import re

import httpx

from app.execution.context import ExecutionContext, ToolExecutionError, ToolResult, finding


def identify_hash(value: str) -> list[dict]:
    h = value.strip()
    candidates: list[dict] = []

    def add(name: str, confidence: str, description: str) -> None:
        if not any(c["name"] == name for c in candidates):
            candidates.append({"name": name, "confidence": confidence, "description": description})

    if re.match(r"^\$2[abyx]\$\d{2}\$", h):
        add("bcrypt", "high", "Blowfish-based adaptive password hash ($2a/$2b/$2y/$2x).")
    if h.startswith("$argon2"):
        add("Argon2", "high", "Memory-hard password hashing function (Argon2id/i/d).")
    if h.startswith("$6$"):
        add("SHA-512 crypt", "high", "Unix SHA-512 crypt format for /etc/shadow entries.")
    if h.startswith("$5$"):
        add("SHA-256 crypt", "high", "Unix SHA-256 crypt format.")
    if h.startswith("$1$"):
        add("MD5 crypt", "high", "Legacy Unix MD5 crypt format; weak.")
    if h.startswith("$y$"):
        add("yescrypt", "high", "yescrypt modular crypt format (modern Linux defaults).")
    if h.startswith("$7$"):
        add("scrypt", "high", "scrypt-based crypt format.")
    if re.match(r"^\$pbkdf2-sha(1|256|512)\$", h):
        add("PBKDF2 crypt", "high", "PBKDF2 modular crypt format.")
    if re.match(r"^\{SSHA\}", h):
        add("LDAP {SSHA}", "high", "Salted SHA-1 LDAP digest.")
    if re.match(r"^\{SHA\}", h):
        add("LDAP {SHA}", "high", "Base64 SHA-1 LDAP digest.")
    if re.match(r"^\*[0-9A-F]{40}$", h, re.IGNORECASE):
        add("MySQL native password", "high", "MySQL 4.1+ password hash format.")
    if re.match(r"^0x[0-9A-F]{32}$", h, re.IGNORECASE):
        add("SQL Server hash", "medium", "SQL Server password hash with 0x prefix.")
    if re.match(r"^[0-9A-F]{32}$", h, re.IGNORECASE):
        add("MD5", "medium", "32 hexadecimal characters; also matches NTLM/MD4 by length.")
        add("NTLM", "medium", "32 hexadecimal characters; common Windows credential hash format.")
        add("MD4", "low", "32 hexadecimal characters; format cannot be confirmed from length alone.")
    if re.match(r"^[0-9A-F]{40}$", h, re.IGNORECASE):
        add("SHA-1", "medium", "40 hexadecimal characters; weak for collision resistance.")
        add("MySQL 4.1 (legacy)", "low", "40 hexadecimal characters.")
    if re.match(r"^[0-9A-F]{56}$", h, re.IGNORECASE):
        add("SHA-224", "medium", "56 hexadecimal characters.")
    if re.match(r"^[0-9A-F]{64}$", h, re.IGNORECASE):
        add("SHA-256", "medium", "64 hexadecimal characters; also matches SHA3-256 and BLAKE2s-256 by length.")
        add("SHA3-256", "low", "64 hexadecimal characters.")
    if re.match(r"^[0-9A-F]{96}$", h, re.IGNORECASE):
        add("SHA-384", "medium", "96 hexadecimal characters.")
    if re.match(r"^[0-9A-F]{128}$", h, re.IGNORECASE):
        add("SHA-512", "medium", "128 hexadecimal characters; also matches SHA3-512 and BLAKE2b-512.")
        add("SHA3-512", "low", "128 hexadecimal characters.")
    if re.match(r"^[A-Za-z0-9+/]{22}==$", h):
        add("Base64 (encoded data, not necessarily a hash)", "low", "22 characters ending in == resembles a 16-byte Base64 value.")
    return candidates


async def hash_identify(ctx: ExecutionContext) -> ToolResult:
    value = str(ctx.params["hash"]).strip()
    candidates = identify_hash(value)
    lines = [f"Hash identification for a {len(value)}-character value", ""]
    if candidates:
        for item in candidates:
            lines.append(f"- {item['name']} ({item['confidence']} confidence)")
            lines.append(f"  {item['description']}")
    else:
        lines.append("No common hash format matched. The value may be proprietary, corrupted or not a hash.")
    lines += [
        "",
        "Length and alphabet heuristics cannot prove a format. Confirm with context before",
        "using offline auditing tools. Never submit live passwords here.",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    findings = []
    if candidates:
        findings.append(
            finding(
                "Hash format candidates identified",
                "info",
                "Candidate formats: " + ", ".join(c["name"] for c in candidates),
                "Confirm the hash format from its source before starting an authorized offline audit.",
            )
        )
    return ToolResult(
        summary={
            "length": len(value),
            "candidates": candidates,
            "identified": bool(candidates),
        },
        findings=findings,
    )


async def cve_lookup(ctx: ExecutionContext) -> ToolResult:
    cve_id = str(ctx.params["cve_id"]).upper()
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    await ctx.log("info", f"Querying the NIST NVD API for {cve_id}")
    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(25.0), follow_redirects=True, trust_env=False
        ) as client:
            response = await client.get(url, params={"cveId": cve_id})
    except httpx.HTTPError as exc:
        raise ToolExecutionError(f"NVD API request failed: {exc.__class__.__name__}") from exc
    if response.status_code == 404:
        ctx.output.add(f"No NVD record found for {cve_id}.\n")
        return ToolResult(summary={"cve_id": cve_id, "found": False})
    if response.status_code == 429:
        raise ToolExecutionError("NVD API rate limit reached. Try again later.")
    if response.status_code != 200:
        raise ToolExecutionError(f"NVD API returned HTTP {response.status_code}")
    try:
        data = response.json()
    except ValueError as exc:
        raise ToolExecutionError("NVD API returned an invalid response") from exc

    vulnerabilities = data.get("vulnerabilities") or []
    if not vulnerabilities:
        ctx.output.add(f"No NVD record found for {cve_id}.\n")
        return ToolResult(summary={"cve_id": cve_id, "found": False})
    item = vulnerabilities[0].get("cve", {})
    descriptions = item.get("descriptions") or []
    description = next((d.get("value", "") for d in descriptions if d.get("lang") == "en"), "")
    severity = "info"
    score = None
    vector = None
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        metrics = item.get("metrics", {}).get(key) or []
        if metrics:
            data_block = metrics[0].get("cvssData", {})
            severity = str(data_block.get("baseSeverity") or metrics[0].get("baseSeverity") or "info").lower()
            score = data_block.get("baseScore")
            vector = data_block.get("vectorString")
            break
    weaknesses = []
    for weak in item.get("weaknesses", []):
        for desc in weak.get("description", []):
            if desc.get("lang") == "en":
                weaknesses.append(desc.get("value", ""))
    references = []
    for ref in item.get("references", [])[:12]:
        url_value = ref.get("url")
        if url_value:
            references.append(url_value)
    published = item.get("published")
    modified = item.get("lastModified")
    cwe = sorted(set(weaknesses))

    lines = [
        f"{cve_id}",
        f"Severity: {severity.upper()}" + (f" (CVSS {score})" if score is not None else ""),
        f"Vector: {vector or 'n/a'}",
        f"Published: {published or 'n/a'}",
        f"Last modified: {modified or 'n/a'}",
        f"Weakness: {', '.join(cwe) or 'n/a'}",
        "",
        description or "(no English description)",
        "",
        "References:",
    ]
    lines += [f"  - {ref}" for ref in references] or ["  (none)"]
    ctx.output.add("\n".join(lines) + "\n")

    findings = []
    if severity in {"critical", "high", "medium", "low"}:
        findings.append(
            finding(
                f"{cve_id}: {description[:120]}",
                severity,
                description,
                "Review the vendor advisory, determine exposure using authorized asset data, and apply the vendor fix.",
                evidence=f"CVSS {score}" if score is not None else None,
            )
        )
    return ToolResult(
        summary={
            "cve_id": cve_id,
            "found": True,
            "description": description,
            "severity": severity,
            "cvss_score": score,
            "cvss_vector": vector,
            "weaknesses": cwe,
            "references": references,
            "published": published,
            "last_modified": modified,
        },
        findings=findings,
        metadata={"source": "NIST NVD 2.0"},
    )
