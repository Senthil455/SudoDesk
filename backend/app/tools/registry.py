from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

ParamType = Literal[
    "text",
    "textarea",
    "select",
    "number",
    "host",
    "url",
    "ip",
    "port",
    "ports",
    "file",
    "hash",
    "pem",
]


@dataclass(frozen=True)
class Option:
    value: str
    label: str
    description: str = ""


@dataclass(frozen=True)
class ParamSpec:
    name: str
    label: str
    type: ParamType
    required: bool = True
    placeholder: str = ""
    help: str = ""
    options: list[Option] = field(default_factory=list)
    default: Any = None
    min: int | None = None
    max: int | None = None
    max_length: int = 500


@dataclass(frozen=True)
class ProfileSpec:
    id: str
    name: str
    description: str
    risk: Literal["low", "medium", "high"] = "low"


@dataclass(frozen=True)
class ToolDefinition:
    id: str
    name: str
    category: str
    description: str
    icon: str
    version: str
    runtime: Literal["native", "binary", "planned"]
    executor: str
    binary: str | None = None
    params: list[ParamSpec] = field(default_factory=list)
    profiles: list[ProfileSpec] = field(default_factory=list)
    target_param: str | None = None
    network_policy: Literal["none", "public-info", "lab", "fixed"] = "none"
    requires_authorization: bool = False
    requires_file: bool = False
    danger_level: Literal["low", "medium", "high"] = "low"
    supports_jobs: bool = True
    launch_route: str | None = None
    output_format: str = "text"
    tags: list[str] = field(default_factory=list)
    docs: str = ""
    notes: str = ""
    timeout_seconds: int | None = None


HOST_HELP = "Only evaluate systems you own or have explicit written authorization to test."

TOOLS: list[ToolDefinition] = [
    # ------------------------------------------------------------------ Network
    ToolDefinition(
        id="nmap",
        name="Nmap",
        category="network-security",
        description="Host discovery, TCP port scanning, service detection and structured inventory for authorized networks.",
        icon="radar",
        version="7.9x (system)",
        runtime="binary",
        binary="nmap",
        executor="nmap",
        target_param="target",
        network_policy="lab",
        requires_authorization=True,
        danger_level="high",
        profiles=[
            ProfileSpec("discovery", "Basic Discovery", "ICMP/ARP host discovery only. Fast and non-intrusive.", "low"),
            ProfileSpec("common", "Common Ports", "TCP connect scan of the 100 most common ports.", "medium"),
            ProfileSpec("service", "Service Detection", "Top 100 ports with service and version detection.", "medium"),
            ProfileSpec("comprehensive", "Comprehensive Assessment", "Top 1000 TCP ports with service detection. Slower.", "high"),
        ],
        params=[
            ParamSpec("target", "Authorized target", "host", placeholder="192.168.1.10 or lab.internal", help=HOST_HELP),
            ParamSpec(
                "profile",
                "Scan profile",
                "select",
                default="common",
                options=[
                    Option("discovery", "Basic Discovery", "Host discovery only"),
                    Option("common", "Common Ports", "Top 100 TCP ports"),
                    Option("service", "Service Detection", "Top 100 ports + versions"),
                    Option("comprehensive", "Comprehensive Assessment", "Top 1000 ports + versions"),
                ],
            ),
            ParamSpec(
                "port_range",
                "Custom ports (optional)",
                "ports",
                required=False,
                placeholder="22,80,443 or 8000-8100",
                help="Overrides the profile's default port list. Limited to 200 individual ports.",
                max_length=200,
            ),
        ],
        tags=["network", "ports", "inventory"],
        docs=(
            "Nmap runs inside the isolated execution worker with a fixed argument list. "
            "Profiles map to a small set of vetted flags; arbitrary flags are never accepted. "
            "The default lab policy only permits loopback, private networks and explicitly authorized hosts. "
            "Review scan scope before running, especially on shared infrastructure."
        ),
        timeout_seconds=600,
    ),
    ToolDefinition(
        id="dns-lookup",
        name="DNS Lookup",
        category="network-security",
        description="Resolve A, AAAA, MX, TXT, NS, CNAME and PTR records using the worker's configured resolver.",
        icon="globe-2",
        version="dnspython",
        runtime="native",
        executor="dns_lookup",
        target_param="name",
        network_policy="public-info",
        params=[
            ParamSpec("name", "Domain or IP", "text", placeholder="example.org", help="For PTR lookups enter an IP address.", max_length=253),
            ParamSpec(
                "record_type",
                "Record type",
                "select",
                default="A",
                options=[Option(v, v) for v in ["A", "AAAA", "MX", "TXT", "NS", "CNAME", "PTR"]],
            ),
        ],
        tags=["dns", "recon"],
        docs="Performs standard recursive DNS lookups. No zone transfers, brute forcing or resolver spoofing are exposed.",
    ),
    ToolDefinition(
        id="traceroute",
        name="Traceroute",
        category="network-security",
        description="Trace the network path to an authorized host with a bounded hop count.",
        icon="route",
        version="system",
        runtime="binary",
        binary="traceroute",
        executor="traceroute",
        target_param="target",
        network_policy="lab",
        requires_authorization=True,
        danger_level="medium",
        params=[
            ParamSpec("target", "Authorized target", "host", placeholder="10.10.10.1", help=HOST_HELP),
            ParamSpec("max_hops", "Maximum hops", "number", default=16, min=1, max=30),
        ],
        tags=["network", "routing"],
        docs="Runs `traceroute` with `-n -m <hops>` in the isolated worker. Raw socket privileges are not granted.",
    ),
    ToolDefinition(
        id="whois",
        name="WHOIS Lookup",
        category="network-security",
        description="Query public registry data for a domain or IP address.",
        icon="book-open-text",
        version="RFC 3912 client",
        runtime="native",
        executor="whois",
        target_param="query",
        network_policy="public-info",
        params=[
            ParamSpec("query", "Domain or IP", "text", placeholder="example.org", max_length=253),
        ],
        tags=["dns", "recon", "osint"],
        docs="Performs a minimal WHOIS TCP query (port 43). Only public registration data is retrieved; output is truncated safely.",
    ),
    ToolDefinition(
        id="ip-info",
        name="IP Information",
        category="network-security",
        description="Classify an IP address, detect special-purpose ranges and compute its network context without external APIs.",
        icon="map-pin",
        version="Python ipaddress",
        runtime="native",
        executor="ip_info",
        target_param="ip",
        network_policy="none",
        params=[
            ParamSpec("ip", "IP address", "ip", placeholder="192.168.1.10"),
        ],
        tags=["network", "ip", "offline"],
        docs="Entirely local analysis using Python's ipaddress module. No address is sent to a third party.",
    ),
    ToolDefinition(
        id="netcat",
        name="Netcat",
        category="network-security",
        description="Planned controlled TCP/UDP connectivity checks. Raw netcat execution is deliberately not exposed.",
        icon="cable",
        version="—",
        runtime="planned",
        executor="unavailable",
        network_policy="none",
        supports_jobs=False,
        tags=["network", "planned"],
        notes="Integration interface reserved. A bounded TCP-connect check utility is the intended first release.",
        docs="Netcat can trivially become an unrestricted tunnelling primitive. SudoDesk does not expose raw netcat flags or reverse shells through the web application.",
    ),
    # --------------------------------------------------------------- Web security
    ToolDefinition(
        id="http-headers",
        name="HTTP Header Analyzer",
        category="web-security",
        description="Fetch an authorized URL, inspect security headers and produce severity-ranked configuration findings.",
        icon="panel-top",
        version="native/httpx",
        runtime="native",
        executor="http_headers",
        target_param="url",
        network_policy="lab",
        requires_authorization=True,
        danger_level="low",
        params=[
            ParamSpec("url", "Authorized URL", "url", placeholder="http://lab.local", help="http:// or https:// only. Redirects are re-validated."),
            ParamSpec("follow_redirects", "Follow redirects (max 3)", "select", default="true", options=[Option("true", "Yes"), Option("false", "No")]),
        ],
        tags=["web", "headers", "tls"],
        docs="Performs a single GET request with a 15 second timeout and a 64 KB response cap. Bodies are not stored. Every redirect target is re-checked by the lab target policy.",
    ),
    ToolDefinition(
        id="tls-inspect",
        name="TLS Inspector",
        category="web-security",
        description="Inspect an authorized endpoint's certificate chain, expiry, negotiated protocol and cipher suite.",
        icon="lock-keyhole",
        version="native/openssl",
        runtime="native",
        executor="tls_inspect",
        target_param="host",
        network_policy="lab",
        requires_authorization=True,
        params=[
            ParamSpec("host", "Authorized host", "host", placeholder="lab.local", help=HOST_HELP),
            ParamSpec("port", "Port", "port", default=443, min=1, max=65535),
        ],
        tags=["web", "tls", "certificates"],
        docs="Opens a verified TLS connection with the standard library and reports certificate metadata. Certificate verification failures are reported, not suppressed.",
    ),
    ToolDefinition(
        id="whatweb",
        name="WhatWeb",
        category="web-security",
        description="Technology fingerprinting integration. Available when the binary is present in the execution worker.",
        icon="scan-eye",
        version="system",
        runtime="binary",
        binary="whatweb",
        executor="whatweb",
        target_param="url",
        network_policy="lab",
        requires_authorization=True,
        params=[ParamSpec("url", "Authorized URL", "url", placeholder="http://lab.local")],
        tags=["web", "fingerprint"],
        notes="Not installed in the default worker image. Install whatweb in a custom worker image to enable.",
        docs="Runs `whatweb --color=never --no-errors <url>` if the binary is available. Target policy is enforced before execution.",
    ),
    ToolDefinition(
        id="nikto",
        name="Nikto",
        category="web-security",
        description="Web server misconfiguration assessment integration for isolated lab workloads.",
        icon="bug",
        version="system",
        runtime="binary",
        binary="nikto",
        executor="nikto",
        target_param="url",
        network_policy="lab",
        requires_authorization=True,
        danger_level="high",
        params=[
            ParamSpec("url", "Authorized URL", "url", placeholder="http://lab.local"),
            ParamSpec("tuning", "Scan tuning", "select", default="1", options=[Option("1", "Interesting files"), Option("2", "Misconfiguration"), Option("3", "Information disclosure")]),
        ],
        tags=["web", "assessment"],
        notes="Not installed by default. Requires a dedicated worker image; active scanning is disabled unless explicitly enabled.",
        docs="The adapter uses bounded Nikto tuning profiles. It is intentionally absent from the default image and marked unavailable until an administrator installs it.",
    ),
    ToolDefinition(
        id="zap-baseline",
        name="OWASP ZAP Baseline",
        category="web-security",
        description="Passive ZAP baseline integration intended for disposable, authorized lab targets.",
        icon="shield-alert",
        version="system",
        runtime="planned",
        executor="zap",
        network_policy="lab",
        supports_jobs=False,
        tags=["web", "owasp", "container"],
        notes="Requires the dedicated ZAP sidecar profile. Intentionally not enabled for arbitrary public sites.",
        docs="OWASP ZAP should run as a separate, network-restricted container managed by an isolated execution broker. This build exposes the integration contract and documentation but does not route active scans to arbitrary URLs.",
    ),
    # --------------------------------------------------- Vulnerability assessment
    ToolDefinition(
        id="nuclei",
        name="Nuclei",
        category="vulnerability-assessment",
        description="Template-based vulnerability checks against authorized lab targets.",
        icon="crosshair",
        version="system",
        runtime="planned",
        executor="nuclei",
        network_policy="lab",
        supports_jobs=False,
        tags=["vulnerability", "templates"],
        notes="Not installed. Adding Nuclei requires a maintained template update process and an isolated network profile.",
        docs="Nuclei templates change frequently and can be intrusive. A production integration needs a pinned template bundle, update review and strict target authorization.",
    ),
    ToolDefinition(
        id="searchsploit",
        name="SearchSploit",
        category="vulnerability-assessment",
        description="Search a local Exploit-DB mirror for public advisories and proof-of-concept references.",
        icon="database-search",
        version="system",
        runtime="planned",
        executor="searchsploit",
        network_policy="none",
        supports_jobs=False,
        tags=["vulnerability", "exploit-db"],
        notes="Requires an offline Exploit-DB mirror. Not bundled in the default image.",
        docs="The integration is metadata-only. SudoDesk will not download or execute exploit code through this interface.",
    ),
    ToolDefinition(
        id="cve-lookup",
        name="CVE Lookup",
        category="vulnerability-assessment",
        description="Look up public CVE descriptions from the NVD API with severity metrics and references.",
        icon="shield-question",
        version="NVD API 2.0",
        runtime="native",
        executor="cve_lookup",
        target_param="cve_id",
        network_policy="fixed",
        params=[
            ParamSpec("cve_id", "CVE ID", "text", placeholder="CVE-2021-44228", help="Format: CVE-YYYY-NNNN", max_length=20),
        ],
        tags=["vulnerability", "cve", "nvd"],
        docs="Queries the public NIST NVD API for a single CVE. No user-controlled URL is fetched. API availability and rate limits apply.",
    ),
    # ------------------------------------------------------- Penetration testing
    ToolDefinition(
        id="metasploit",
        name="Metasploit Framework",
        category="penetration-testing",
        description="Isolated lab exploitation framework. Documentation and integration contract only in this build.",
        icon="skull",
        version="—",
        runtime="planned",
        executor="metasploit",
        network_policy="lab",
        supports_jobs=False,
        tags=["pentest", "lab", "planned"],
        notes="Deliberately not exposed. Requires a dedicated private lab network and operator approval workflow.",
        docs="SudoDesk does not expose exploitation, payload generation or Meterpreter sessions through the public application. A future lab integration must be isolated, operator-approved and fully audited.",
    ),
    ToolDefinition(
        id="exploit-notes",
        name="Lab Exercise Notes",
        category="penetration-testing",
        description="Structured, private notes and checklists for authorized lab exercises.",
        icon="notebook-pen",
        version="native",
        runtime="native",
        executor="unavailable",
        network_policy="none",
        supports_jobs=False,
        launch_route="/documentation?section=lab",
        tags=["pentest", "documentation"],
        docs="Use the documentation and reporting workflows to record authorized lab activities. No exploitation tooling is launched.",
    ),
    # ----------------------------------------------------------- Digital forensics
    ToolDefinition(
        id="exiftool",
        name="ExifTool",
        category="digital-forensics",
        description="Extract embedded metadata from images, documents and media in isolated storage.",
        icon="image",
        version="system",
        runtime="binary",
        binary="exiftool",
        executor="exiftool",
        target_param="file_id",
        network_policy="none",
        requires_file=True,
        params=[
            ParamSpec("file_id", "Evidence file", "file", help="Uploaded evidence is stored with a random name and never executed."),
        ],
        tags=["forensics", "metadata"],
        notes="Installed in the default worker image (libimage-exiftool-perl).",
        docs="Runs ExifTool in read-only mode against a single uploaded file. Files are size-limited, hashed and isolated from the host.",
    ),
    ToolDefinition(
        id="binwalk",
        name="Binwalk",
        category="digital-forensics",
        description="Survey embedded files and compressed streams in firmware or binary samples.",
        icon="layers",
        version="system",
        runtime="binary",
        binary="binwalk",
        executor="binwalk",
        target_param="file_id",
        network_policy="none",
        requires_file=True,
        params=[ParamSpec("file_id", "Binary sample", "file")],
        tags=["forensics", "firmware", "binary"],
        notes="Installed when available in the worker image; extraction is disabled.",
        docs="Runs signature scanning only (`binwalk <file>`). Extraction is intentionally disabled because it can produce dangerous output and decompression bombs.",
    ),
    ToolDefinition(
        id="volatility",
        name="Volatility 3",
        category="digital-forensics",
        description="Memory dump analysis integration for approved forensic lab workloads.",
        icon="memory-stick",
        version="—",
        runtime="planned",
        executor="volatility",
        network_policy="none",
        supports_jobs=False,
        tags=["forensics", "memory", "planned"],
        notes="Not bundled. Requires large, dedicated storage and a separate forensic profile.",
        docs="Memory image processing is resource-intensive. The registry reserves the interface; a future release will add a dedicated worker profile and evidence retention policy.",
    ),
    ToolDefinition(
        id="autopsy",
        name="Autopsy",
        category="digital-forensics",
        description="Disk image and case management integration placeholder for forensic laboratories.",
        icon="folder-search",
        version="—",
        runtime="planned",
        executor="autopsy",
        network_policy="none",
        supports_jobs=False,
        tags=["forensics", "case", "planned"],
        notes="Requires a dedicated forensic workstation or service. Not exposed by this deployment.",
        docs="Autopsy is not a browser-friendly single-request tool. It requires case databases, storage management and chain-of-custody controls.",
    ),
    # ------------------------------------------------------------- Password security
    ToolDefinition(
        id="hash-identify",
        name="Hash Identifier",
        category="password-security",
        description="Identify common password hash formats using length, alphabet and prefix heuristics.",
        icon="tags",
        version="native",
        runtime="native",
        executor="hash_identify",
        network_policy="none",
        params=[
            ParamSpec("hash", "Hash value", "hash", placeholder="5f4dcc3b5aa765d61d8327deb882cf99", max_length=512, help="Never submit a password — only its hash."),
        ],
        tags=["password", "hash", "offline"],
        docs="Uses local heuristics only. Identification is probabilistic; confirm format details before any offline audit. The input is not a password and is never used to log in.",
    ),
    ToolDefinition(
        id="password-strength",
        name="Password Strength Analyzer",
        category="password-security",
        description="Assess password entropy and policy quality in memory — values are never stored or logged.",
        icon="shield-check",
        version="native",
        runtime="native",
        executor="unavailable",
        network_policy="none",
        supports_jobs=False,
        launch_route="/passwords",
        tags=["password", "policy", "offline"],
        docs="A dedicated in-memory endpoint scores passwords without persisting them. Never submit your SudoDesk password or any live credential.",
    ),
    ToolDefinition(
        id="john",
        name="John the Ripper",
        category="password-security",
        description="Offline password audit integration for user-supplied hashes and lab wordlists.",
        icon="key-square",
        version="—",
        runtime="planned",
        executor="john",
        network_policy="none",
        supports_jobs=False,
        tags=["password", "audit", "planned"],
        notes="Not installed. Requires a dedicated worker profile and strict wordlist handling.",
        docs="Offline cracking is intentionally not enabled in the default deployment. Any future integration must restrict inputs to user-provided hashes/lab datasets and enforce resource limits.",
    ),
    ToolDefinition(
        id="hashcat",
        name="Hashcat",
        category="password-security",
        description="GPU-accelerated offline auditing integration placeholder for dedicated lab hosts.",
        icon="gauge",
        version="—",
        runtime="planned",
        executor="hashcat",
        network_policy="none",
        supports_jobs=False,
        tags=["password", "audit", "planned"],
        notes="GPU workers are outside the default deployment profile.",
        docs="Hashcat needs careful GPU/resource isolation. The registry documents the integration contract but exposes no auditing jobs.",
    ),
    # ---------------------------------------------------------------- Cryptography
    ToolDefinition(
        id="crypto-workbench",
        name="Crypto Workbench",
        category="cryptography",
        description="Encode, decode and hash data locally with a CyberChef-style operator workspace.",
        icon="binary",
        version="native",
        runtime="native",
        executor="unavailable",
        network_policy="none",
        supports_jobs=False,
        launch_route="/cryptography",
        tags=["crypto", "encoding", "hashing"],
        docs="Operations run server-side on short-lived request data. Inputs are not retained. Hashing is not encryption and is used for integrity checks only.",
    ),
    ToolDefinition(
        id="certificate-inspector",
        name="Certificate Inspector",
        category="cryptography",
        description="Parse and inspect PEM-encoded X.509 certificates, SANs and validity windows.",
        icon="file-badge",
        version="native/cryptography",
        runtime="native",
        executor="unavailable",
        network_policy="none",
        supports_jobs=False,
        launch_route="/cryptography?tab=certificate",
        tags=["crypto", "x509", "tls"],
        docs="Offline certificate parsing with the Python cryptography library. Uploaded PEM material is not stored.",
    ),
    ToolDefinition(
        id="openssl",
        name="OpenSSL Utilities",
        category="cryptography",
        description="Common OpenSSL operations integration for key and CSR inspection labs.",
        icon="terminal-square",
        version="—",
        runtime="planned",
        executor="openssl",
        network_policy="none",
        supports_jobs=False,
        tags=["crypto", "openssl", "planned"],
        notes="Use the Certificate Inspector for certificate parsing in this release.",
        docs="A general OpenSSL command builder is intentionally not exposed. Future work may add narrow, allowlisted operations such as CSR verification.",
    ),
    ToolDefinition(
        id="cyberchef",
        name="CyberChef",
        category="cryptography",
        description="Optional CyberChef integration. Not bundled due to independent upgrade and content-security requirements.",
        icon="flask-conical",
        version="—",
        runtime="planned",
        executor="cyberchef",
        network_policy="none",
        supports_jobs=False,
        tags=["crypto", "external", "planned"],
        notes="Use the native Crypto Workbench for supported operations.",
        docs="CyberChef can be integrated as a separately sandboxed static application. This build ships an equivalent core workbench for encoding, decoding and hashing.",
    ),
    # ---------------------------------------------------------------- File analysis
    ToolDefinition(
        id="file-analyzer",
        name="File Analyzer",
        category="file-analysis",
        description="Identify file type, hash content, measure entropy and extract printable strings from a sample.",
        icon="file-search",
        version="native",
        runtime="native",
        executor="file_analyzer",
        target_param="file_id",
        network_policy="none",
        requires_file=True,
        requires_authorization=False,
        params=[ParamSpec("file_id", "Sample file", "file", help=f"Max upload size is enforced server-side.")],
        tags=["files", "hashing", "entropy"],
        docs="Reads the uploaded sample in memory with a hard size limit. The file is never executed. Entropy and strings are computed locally.",
    ),
    ToolDefinition(
        id="file-hash",
        name="File Hash",
        category="file-analysis",
        description="Generate SHA-256, SHA-1 and MD5 digests for an uploaded evidence file.",
        icon="fingerprint",
        version="native",
        runtime="native",
        executor="file_hash",
        target_param="file_id",
        network_policy="none",
        requires_file=True,
        params=[ParamSpec("file_id", "Evidence file", "file")],
        tags=["files", "hashing", "integrity"],
        docs="Streams the uploaded file through hashlib. MD5/SHA-1 are offered for compatibility only, not for security decisions.",
    ),
]

TOOL_REGISTRY: dict[str, ToolDefinition] = {tool.id: tool for tool in TOOLS}

CATEGORY_ICONS: dict[str, str] = {
    "network-security": "network",
    "web-security": "globe",
    "vulnerability-assessment": "scan-search",
    "penetration-testing": "crosshair",
    "digital-forensics": "fingerprint",
    "password-security": "key-round",
    "cryptography": "binary",
    "file-analysis": "file-search",
}


def get_tool(tool_id: str) -> ToolDefinition | None:
    return TOOL_REGISTRY.get(tool_id)


def public_tool(tool: ToolDefinition) -> dict[str, Any]:
    """Serialize registry metadata (without server-only execution details)."""
    return {
        "parameters": [
            {
                "name": p.name,
                "label": p.label,
                "type": p.type,
                "required": p.required,
                "placeholder": p.placeholder,
                "help": p.help,
                "options": [
                    {"value": o.value, "label": o.label, "description": o.description} for o in p.options
                ],
                "default": p.default,
                "min": p.min,
                "max": p.max,
                "max_length": p.max_length,
            }
            for p in tool.params
        ],
        "profiles": [
            {"id": p.id, "name": p.name, "description": p.description, "risk": p.risk}
            for p in tool.profiles
        ],
        "supports_jobs": tool.supports_jobs,
        "launch_route": tool.launch_route,
        "output_format": tool.output_format,
        "docs_markdown": tool.docs,
        "notes": tool.notes,
        "network_policy": tool.network_policy,
        "requires_authorization": tool.requires_authorization,
        "requires_file": tool.requires_file,
    }
