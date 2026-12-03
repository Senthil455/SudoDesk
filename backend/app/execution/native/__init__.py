from __future__ import annotations

from typing import Awaitable, Callable

from app.execution.context import ExecutionContext, ToolExecutionError, ToolResult
from app.execution.native.files import binwalk_scan, exiftool_scan, file_analyzer, file_hash
from app.execution.native.intel import cve_lookup, hash_identify
from app.execution.native.network import (
    dns_lookup,
    ip_information,
    nikto_scan,
    nmap_scan,
    traceroute,
    whatweb_scan,
    whois_lookup,
)
from app.execution.native.web import http_headers, tls_inspect

Executor = Callable[[ExecutionContext], Awaitable[ToolResult]]

EXECUTORS: dict[str, Executor] = {
    "dns_lookup": dns_lookup,
    "whois": whois_lookup,
    "ip_info": ip_information,
    "nmap": nmap_scan,
    "traceroute": traceroute,
    "whatweb": whatweb_scan,
    "nikto": nikto_scan,
    "http_headers": http_headers,
    "tls_inspect": tls_inspect,
    "cve_lookup": cve_lookup,
    "hash_identify": hash_identify,
    "file_analyzer": file_analyzer,
    "file_hash": file_hash,
    "exiftool": exiftool_scan,
    "binwalk": binwalk_scan,
}


def resolve_executor(key: str) -> Executor:
    executor = EXECUTORS.get(key)
    if executor is None:
        raise ToolExecutionError("This tool integration is not available in the current release")
    return executor
