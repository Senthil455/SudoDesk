"""Public advisory metadata lookups without the searchsploit/msfconsole binaries.

Both lookups read the official public datasets maintained by Exploit-DB and
Metasploit, cache them locally and search them offline. No exploit code is
downloaded or executed, and no module is ever loaded.
"""

from __future__ import annotations

import csv
import io
import json
import re
import time
from pathlib import Path
from typing import Any

import httpx

from app.core.config import settings
from app.execution.context import ExecutionContext, ToolExecutionError, ToolResult

EXPLOITDB_CSV = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
METASPLOIT_INDEX = (
    "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"
)

CACHE_TTL_SECONDS = 7 * 24 * 3600
MAX_DOWNLOAD_BYTES = 60 * 1024 * 1024
QUERY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._:/-]{1,99}$")


def _cache_dir() -> Path:
    path = Path(settings.data_dir) / "advisory-index"
    path.mkdir(parents=True, exist_ok=True)
    return path


async def _cached_download(ctx: ExecutionContext, url: str, filename: str) -> Path:
    target = _cache_dir() / filename
    if target.exists() and time.time() - target.stat().st_mtime < CACHE_TTL_SECONDS:
        return target
    await ctx.log("info", f"Refreshing the public metadata index from {url.split('/')[2]}")
    temporary = target.with_suffix(target.suffix + ".part")
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(120.0), follow_redirects=True, trust_env=False) as client:
            async with client.stream("GET", url) as response:
                if response.status_code != 200:
                    raise ToolExecutionError(f"The metadata index returned HTTP {response.status_code}")
                size = 0
                with temporary.open("wb") as handle:
                    async for chunk in response.aiter_bytes():
                        size += len(chunk)
                        if size > MAX_DOWNLOAD_BYTES:
                            raise ToolExecutionError("The metadata index exceeded the download limit")
                        handle.write(chunk)
    except httpx.HTTPError as exc:
        temporary.unlink(missing_ok=True)
        raise ToolExecutionError(
            f"The public metadata index could not be downloaded ({exc.__class__.__name__}). "
            "This lookup needs outbound HTTPS access on first use."
        ) from exc
    except ToolExecutionError:
        temporary.unlink(missing_ok=True)
        raise
    temporary.replace(target)
    return target


def _terms(query: str) -> list[str]:
    return [term for term in re.split(r"[^A-Za-z0-9_.-]+", query.lower()) if term]


async def searchsploit_lookup(ctx: ExecutionContext) -> ToolResult:
    query = str(ctx.params["query"]).strip()
    if not QUERY_RE.fullmatch(query):
        raise ToolExecutionError(
            "Search query must be 2-100 characters and start with a letter or number"
        )
    index = await _cached_download(ctx, EXPLOITDB_CSV, "files_exploits.csv")
    await ctx.log("info", "Searching the cached Exploit-DB advisory metadata")
    terms = _terms(query)
    matches: list[dict[str, Any]] = []
    try:
        with index.open("r", encoding="utf-8", errors="replace", newline="") as handle:
            reader = csv.DictReader(handle)
            for row in reader:
                haystack = " ".join(
                    str(row.get(key, "")) for key in ("description", "author", "platform", "type", "tags", "codes")
                ).lower()
                if all(term in haystack for term in terms):
                    matches.append(
                        {
                            "id": str(row.get("id", ""))[:12],
                            "description": str(row.get("description", ""))[:200],
                            "type": str(row.get("type", ""))[:40],
                            "platform": str(row.get("platform", ""))[:40],
                            "date": str(row.get("date_published", ""))[:20],
                            "codes": str(row.get("codes", ""))[:80],
                        }
                    )
                    if len(matches) >= 200:
                        break
    except OSError as exc:
        raise ToolExecutionError("The cached Exploit-DB index could not be read") from exc

    lines = [f"Exploit-DB metadata matches for '{query}': {len(matches)}", ""]
    lines += [
        f"  {item['id']:<8} {item['platform']:<14} {item['type']:<12} {item['description']}"
        for item in matches[:50]
    ]
    if not matches:
        lines.append("  (no matching advisories)")
    lines += [
        "",
        "Metadata only: titles, dates and platforms are shown. Exploit code is never",
        "downloaded, mirrored or executed.",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={
            "query": query,
            "engine": "Exploit-DB public index",
            "matches": len(matches),
            "results": matches[:100],
        },
        metadata={"source": "exploitdb files_exploits.csv", "cached": str(index)},
    )


async def metasploit_search(ctx: ExecutionContext) -> ToolResult:
    query = str(ctx.params["query"]).strip()
    if not QUERY_RE.fullmatch(query):
        raise ToolExecutionError(
            "Search terms must be 2-100 characters and contain only letters, numbers, spaces and . _ / -"
        )
    index = await _cached_download(ctx, METASPLOIT_INDEX, "modules_metadata_base.json")
    await ctx.log("info", "Searching the cached Metasploit module metadata")
    try:
        payload = json.loads(index.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError) as exc:
        raise ToolExecutionError("The cached Metasploit module index could not be parsed") from exc
    if not isinstance(payload, dict):
        raise ToolExecutionError("The Metasploit module index had an unexpected shape")

    terms = _terms(query)
    modules: list[dict[str, Any]] = []
    for name, entry in payload.items():
        if not isinstance(entry, dict):
            continue
        entry_name = str(entry.get("fullname") or name)
        haystack = " ".join(
            [entry_name, str(entry.get("name", "")), str(entry.get("description", "")),
             str(entry.get("platform", "")), str(entry.get("module_type", ""))]
        ).lower()
        if all(term in haystack for term in terms):
            modules.append(
                {
                    "module": entry_name[:160],
                    "name": str(entry.get("name", ""))[:160],
                    "type": str(entry.get("type") or entry.get("module_type") or entry_name.split("/")[0])[:30],
                    "platform": str(entry.get("platform", ""))[:60],
                    "rank": str(entry.get("rank", ""))[:40],
                    "disclosure": str(entry.get("disclosure_date", ""))[:20],
                }
            )
            if len(modules) >= 200:
                break

    lines = [f"Metasploit module metadata matches for '{query}': {len(modules)}", ""]
    lines += [
        f"  {item['module']}  [{item['type']}] {item['platform']} {item['rank']}".rstrip()
        for item in modules[:50]
    ]
    if not modules:
        lines.append("  (no matching modules)")
    lines += [
        "",
        "This integration is metadata search only. It never loads a module, configures a",
        "payload, starts a handler or opens a session.",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={"query": query.strip(), "modules": [item["module"] for item in modules], "module_count": len(modules), "results": modules[:100]},
        metadata={"mode": "module metadata search only", "source": "rapid7 modules_metadata_base.json"},
    )
