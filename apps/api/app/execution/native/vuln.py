from __future__ import annotations

import json
import re
from decimal import ROUND_CEILING, Decimal
from typing import Any

import httpx

from app.execution.context import ExecutionContext, ToolExecutionError, ToolResult, finding

# ------------------------------------------------------------------ CVSS 3.1

CVSS_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
CVSS_AC = {"L": 0.77, "H": 0.44}
CVSS_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
CVSS_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
CVSS_UI = {"N": 0.85, "R": 0.62}
CVSS_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
CVSS_LABELS = {
    "AV": "Attack Vector",
    "AC": "Attack Complexity",
    "PR": "Privileges Required",
    "UI": "User Interaction",
    "S": "Scope",
    "C": "Confidentiality",
    "I": "Integrity",
    "A": "Availability",
}


def _roundup(value: float) -> float:
    return float(Decimal(str(value)).quantize(Decimal("0.1"), rounding=ROUND_CEILING))


def cvss_severity(score: float) -> str:
    if score <= 0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


def calculate_cvss3_vector(vector: str) -> dict[str, Any]:
    raw = vector.strip()
    if raw.upper().startswith("CVSS:4"):
        raise ValueError("Only CVSS 3.0 and 3.1 base vectors are supported")
    parts = raw.split("/")
    prefix = parts[0].strip().upper()
    if prefix not in {"CVSS:3.0", "CVSS:3.1"}:
        raise ValueError("Vector must begin with CVSS:3.0 or CVSS:3.1")
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        if ":" not in part:
            raise ValueError(f"Malformed metric '{part}'")
        key, value = part.split(":", 1)
        key, value = key.strip().upper(), value.strip().upper()
        if key not in CVSS_LABELS:
            raise ValueError(f"Unknown metric '{key}'")
        if key in metrics:
            raise ValueError(f"Duplicate metric '{key}'")
        metrics[key] = value
    required = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
    missing = required - set(metrics)
    if missing:
        raise ValueError("Missing metric(s): " + ", ".join(sorted(missing)))
    try:
        av = CVSS_AV[metrics["AV"]]
        ac = CVSS_AC[metrics["AC"]]
        ui = CVSS_UI[metrics["UI"]]
        c = CVSS_CIA[metrics["C"]]
        i = CVSS_CIA[metrics["I"]]
        a = CVSS_CIA[metrics["A"]]
        scope_changed = metrics["S"] == "C"
        pr = (CVSS_PR_CHANGED if scope_changed else CVSS_PR_UNCHANGED)[metrics["PR"]]
    except KeyError as exc:
        raise ValueError(f"Invalid metric value: {exc.args[0]}") from exc
    if metrics["S"] not in {"U", "C"}:
        raise ValueError("Scope must be U or C")

    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        base = 0.0
    elif scope_changed:
        base = _roundup(min(1.08 * (impact + exploitability), 10.0))
    else:
        base = _roundup(min(impact + exploitability, 10.0))
    return {
        "vector": raw,
        "version": "3.1" if prefix == "CVSS:3.1" else "3.0",
        "metrics": metrics,
        "impact_subscore": round(impact, 3),
        "exploitability_subscore": round(exploitability, 3),
        "base_score": base,
        "severity": cvss_severity(base),
    }


async def cvss_calculator(ctx: ExecutionContext) -> ToolResult:
    vector = str(ctx.params["vector"]).strip()
    try:
        result = calculate_cvss3_vector(vector)
    except ValueError as exc:
        raise ToolExecutionError(str(exc)) from exc
    lines = [
        "CVSS v3 base score calculation",
        f"Vector: {vector}",
        "",
    ]
    for key, value in result["metrics"].items():
        lines.append(f"  {key:<3} {CVSS_LABELS.get(key, key):<20} {value}")
    lines += [
        "",
        f"Impact sub-score:         {result['impact_subscore']}",
        f"Exploitability sub-score: {result['exploitability_subscore']}",
        f"Base score:               {result['base_score']} ({result['severity'].upper()})",
        "",
        "Only the CVSS base metrics are evaluated. Environmental and temporal metrics",
        "require asset-specific context and are intentionally excluded.",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(summary=result)


# --------------------------------------------------------------------- NVD API

NVD_ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def parse_nvd_vulnerabilities(payload: dict) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for wrapper in payload.get("vulnerabilities") or []:
        item = wrapper.get("cve") if isinstance(wrapper, dict) else None
        if not isinstance(item, dict):
            continue
        descriptions = item.get("descriptions") or []
        description = next(
            (str(d.get("value", "")) for d in descriptions if isinstance(d, dict) and d.get("lang") == "en"),
            "",
        )
        severity, score = "info", None
        for metric_key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            metrics = (item.get("metrics") or {}).get(metric_key) or []
            if metrics and isinstance(metrics[0], dict):
                block = metrics[0].get("cvssData") or {}
                severity = str(block.get("baseSeverity") or metrics[0].get("baseSeverity") or "info").lower()
                score = block.get("baseScore")
                break
        results.append(
            {
                "id": str(item.get("id", ""))[:30],
                "description": description[:2000],
                "severity": severity if severity in {"critical", "high", "medium", "low", "info"} else "info",
                "cvss_score": score,
                "published": item.get("published"),
                "last_modified": item.get("lastModified"),
            }
        )
    results.sort(key=lambda entry: (entry["cvss_score"] or 0), reverse=True)
    return results


async def cve_search(ctx: ExecutionContext) -> ToolResult:
    keyword = str(ctx.params["keyword"]).strip()
    max_results = int(ctx.params.get("max_results", 10))
    await ctx.log("info", f"Searching the NVD for '{keyword}'")
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(30.0), trust_env=False) as client:
            response = await client.get(
                NVD_ENDPOINT,
                params={"keywordSearch": keyword, "resultsPerPage": max_results},
            )
    except httpx.HTTPError as exc:
        raise ToolExecutionError(f"NVD API request failed: {exc.__class__.__name__}") from exc
    if response.status_code == 429:
        raise ToolExecutionError("NVD API rate limit reached. Try again later.")
    if response.status_code != 200:
        raise ToolExecutionError(f"NVD API returned HTTP {response.status_code}")
    try:
        payload = response.json()
    except ValueError as exc:
        raise ToolExecutionError("NVD API returned an invalid response") from exc
    results = parse_nvd_vulnerabilities(payload)
    findings: list[dict] = []
    for item in results:
        if item["severity"] in {"critical", "high"}:
            findings.append(
                finding(
                    f"{item['id']}: {item['description'][:110] or 'NVD record'}",
                    item["severity"],
                    item["description"] or "No English description was provided by NVD.",
                    "Review the NVD record and vendor advisory, then determine exposure using authorized asset data.",
                    evidence=f"CVSS {item['cvss_score']}" if item["cvss_score"] is not None else None,
                )
            )
    lines = [f"NVD keyword search for '{keyword}': {len(results)} result(s)", ""]
    for item in results:
        score = f"CVSS {item['cvss_score']}" if item["cvss_score"] is not None else "no score"
        lines.append(f"{item['id']:<16} {item['severity'].upper():<8} {score}")
        lines.append(f"  {item['description'][:300] or '(no description)'}")
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={
            "keyword": keyword,
            "total_results": payload.get("totalResults"),
            "returned_results": len(results),
            "vulnerabilities": results,
        },
        findings=findings[:40],
        metadata={"source": "NIST NVD 2.0", "endpoint": NVD_ENDPOINT},
    )


# ------------------------------------------------------------------------ EPSS

EPSS_ENDPOINT = "https://api.first.org/data/v1/epss"


def parse_epss_payload(payload: dict, cve_id: str) -> dict[str, Any] | None:
    for entry in payload.get("data") or []:
        if not isinstance(entry, dict):
            continue
        if str(entry.get("cve", "")).upper() != cve_id.upper():
            continue
        try:
            score = float(entry.get("epss"))
            percentile = float(entry.get("percentile"))
        except (TypeError, ValueError):
            return None
        return {
            "cve_id": cve_id.upper(),
            "epss": round(score, 5),
            "percentile": round(percentile, 5),
            "date": entry.get("date"),
        }
    return None


async def epss_lookup(ctx: ExecutionContext) -> ToolResult:
    cve_id = str(ctx.params["cve_id"]).upper()
    await ctx.log("info", f"Querying FIRST EPSS for {cve_id}")
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(20.0), trust_env=False) as client:
            response = await client.get(EPSS_ENDPOINT, params={"cve": cve_id})
    except httpx.HTTPError as exc:
        raise ToolExecutionError(f"EPSS API request failed: {exc.__class__.__name__}") from exc
    if response.status_code != 200:
        raise ToolExecutionError(f"EPSS API returned HTTP {response.status_code}")
    try:
        payload = response.json()
    except ValueError as exc:
        raise ToolExecutionError("EPSS API returned an invalid response") from exc
    result = parse_epss_payload(payload, cve_id)
    if result is None:
        ctx.output.add(f"No EPSS score is published for {cve_id}.\n")
        return ToolResult(summary={"cve_id": cve_id, "found": False})
    findings: list[dict] = []
    if result["epss"] >= 0.1:
        findings.append(
            finding(
                f"{cve_id} has a high exploitation probability",
                "high" if result["epss"] >= 0.5 else "medium",
                f"The EPSS score is {result['epss']:.3f} (percentile {result['percentile']:.3f}), "
                "indicating elevated likelihood of exploitation in the next 30 days.",
                "Prioritize patch verification for Internet-exposed assets and check for exploitation evidence.",
                evidence=f"EPSS {result['epss']:.3f} ({result['percentile'] * 100:.1f}th percentile)",
            )
        )
    lines = [
        f"EPSS score for {result['cve_id']}",
        f"Probability of exploitation (30 days): {result['epss']:.5f}",
        f"Percentile: {result['percentile'] * 100:.2f}%",
        f"Model date: {result['date'] or 'unknown'}",
        "",
        "EPSS estimates exploitation likelihood, not impact. Combine it with CVSS and asset exposure.",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={**result, "found": True},
        findings=findings,
        metadata={"source": "FIRST EPSS"},
    )
