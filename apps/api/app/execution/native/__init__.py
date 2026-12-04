from __future__ import annotations

from typing import Awaitable, Callable

from app.execution.context import ExecutionContext, ToolExecutionError, ToolResult
from app.execution.native.advisories import metasploit_search, searchsploit_lookup
from app.execution.native.cryptotools import (
    certificate_chain_validate,
    csr_inspect,
    ssh_key_inspect,
)
from app.execution.native.diskimage import autopsy_analyze, volatility_scan
from app.execution.native.files import (
    file_analyzer,
    file_hash,
    secret_scan,
    strings_extractor,
)
from app.execution.native.forensics import (
    archive_inspect,
    email_header_analyze,
    entropy_map,
    ioc_extract,
    log_analyzer,
    office_macro_scan,
    pdf_inspect,
    plist_inspect,
    sqlite_inspect,
    xml_entity_scan,
)
from app.execution.native.hostscan import nmap_scan, traceroute
from app.execution.native.intel import cve_lookup, hash_identify
from app.execution.native.local_engines import (
    binwalk_scan,
    cyberchef_bake,
    exiftool_scan,
    hashcat_audit,
    john_audit,
    openssl_inspect,
)
from app.execution.native.network import (
    dns_lookup,
    ip_information,
    tcp_probe,
    whois_lookup,
)
from app.execution.native.passwords import password_list_audit
from app.execution.native.recon import (
    dns_security_audit,
    dns_zone_transfer,
    port_reference,
    subnet_calculator,
    tls_cipher_audit,
)
from app.execution.native.vuln import (
    cve_search,
    cvss_calculator,
    epss_lookup,
)
from app.execution.native.websurface import (
    cors_audit,
    html_form_audit,
    http_methods,
    jwt_inspect,
    path_discovery,
    security_txt,
    url_analyzer,
)
from app.execution.native.web import http_headers, tls_inspect
from app.execution.native.webscanners import (
    nikto_scan,
    nuclei_scan,
    whatweb_scan,
    zap_baseline_scan,
)

Executor = Callable[[ExecutionContext], Awaitable[ToolResult]]

EXECUTORS: dict[str, Executor] = {
    "dns_lookup": dns_lookup,
    "whois": whois_lookup,
    "ip_info": ip_information,
    "nmap": nmap_scan,
    "tcp_probe": tcp_probe,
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
    "nuclei": nuclei_scan,
    "searchsploit": searchsploit_lookup,
    # Network recon
    "subnet_calculator": subnet_calculator,
    "port_reference": port_reference,
    "dns_security_audit": dns_security_audit,
    "dns_zone_transfer": dns_zone_transfer,
    "tls_cipher_audit": tls_cipher_audit,
    # Web surface
    "jwt_inspect": jwt_inspect,
    "url_analyzer": url_analyzer,
    "http_methods": http_methods,
    "cors_audit": cors_audit,
    "path_discovery": path_discovery,
    "security_txt": security_txt,
    "html_form_audit": html_form_audit,
    # Vulnerability intelligence
    "cve_search": cve_search,
    "cvss_calculator": cvss_calculator,
    "epss_lookup": epss_lookup,
    # Forensics
    "email_header_analyze": email_header_analyze,
    "archive_inspect": archive_inspect,
    "sqlite_inspect": sqlite_inspect,
    "office_macro_scan": office_macro_scan,
    "pdf_inspect": pdf_inspect,
    "ioc_extract": ioc_extract,
    "entropy_map": entropy_map,
    "log_analyzer": log_analyzer,
    "plist_inspect": plist_inspect,
    "xml_entity_scan": xml_entity_scan,
    # Cryptography and password hygiene
    "csr_inspect": csr_inspect,
    "ssh_key_inspect": ssh_key_inspect,
    "certificate_chain_validate": certificate_chain_validate,
    "password_list_audit": password_list_audit,
    # File analysis
    "secret_scan": secret_scan,
    "strings_extractor": strings_extractor,
    # Built-in engines that replace external binaries
    "openssl": openssl_inspect,
    "volatility": volatility_scan,
    "john": john_audit,
    "hashcat": hashcat_audit,
    "metasploit": metasploit_search,
    "zap": zap_baseline_scan,
    "autopsy": autopsy_analyze,
    "cyberchef": cyberchef_bake,
}


def resolve_executor(key: str) -> Executor:
    executor = EXECUTORS.get(key)
    if executor is None:
        raise ToolExecutionError("This tool integration is not available in the current release")
    return executor
