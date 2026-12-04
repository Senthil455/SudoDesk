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
    runtime: Literal["native", "binary", "service", "planned"]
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
        runtime="native",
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
            ParamSpec("name", "Domain or IP", "host", placeholder="example.org", help="For PTR lookups enter an IP address.", max_length=253),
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
        runtime="native",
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
        name="Netcat (TCP Check)",
        category="network-security",
        description="Bounded TCP connectivity checks against authorized hosts with optional service banner capture.",
        icon="cable",
        version="native",
        runtime="native",
        executor="tcp_probe",
        target_param="target",
        network_policy="lab",
        requires_authorization=True,
        danger_level="medium",
        params=[
            ParamSpec("target", "Authorized target", "host", placeholder="10.10.10.20", help=HOST_HELP),
            ParamSpec(
                "ports",
                "TCP ports",
                "ports",
                default="22,80,443",
                placeholder="22,80,443 or 8000-8010",
                help="Up to 200 ports per check.",
                max_length=200,
            ),
            ParamSpec("timeout_seconds", "Connect timeout (seconds)", "number", default=3, min=1, max=10),
            ParamSpec(
                "banner",
                "Capture service banner",
                "select",
                required=False,
                default="false",
                options=[Option("false", "No"), Option("true", "Yes (up to 256 bytes)")],
            ),
        ],
        tags=["network", "ports", "connectivity"],
        notes="Native TCP-connect implementation; no raw netcat flags, listeners, tunnels or shell escapes are exposed.",
        docs=(
            "Performs an ordinary TCP connect() to an explicit port list on an authorized target and reports "
            "open/closed/timeout states. Optional banner capture reads at most 256 bytes from services that "
            "send data immediately. This is not a general netcat replacement: it cannot listen, relay, create "
            "tunnels, send arbitrary payloads or execute a shell."
        ),
        timeout_seconds=180,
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
        runtime="native",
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
        runtime="native",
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
        description="Run the ZAP baseline scan against an authorized URL and import its alerts as findings.",
        icon="shield-alert",
        version="zap-baseline.py",
        runtime="native",
        executor="zap",
        target_param="url",
        network_policy="lab",
        requires_authorization=True,
        danger_level="medium",
        params=[
            ParamSpec("url", "Authorized URL", "url", placeholder="http://lab.local", help=HOST_HELP),
        ],
        tags=["web", "owasp", "zap"],
        notes="Requires the ZAP baseline script (for example from the official ZAP Docker image) in the execution worker.",
        docs=(
            "Runs `zap-baseline.py -t <url> -J report.json -m 5 -T <timeout> -I` with a fixed spider "
            "budget and no authenticated context. The JSON report is parsed into findings. Only run "
            "against disposable targets covered by the lab authorization policy."
        ),
        timeout_seconds=900,
    ),
    # --------------------------------------------------- Vulnerability assessment
    ToolDefinition(
        id="nuclei",
        name="Nuclei",
        category="vulnerability-assessment",
        description="Template-based vulnerability checks against authorized lab targets with fixed, non-interactive profiles.",
        icon="crosshair",
        version="system",
        runtime="native",
        executor="nuclei",
        target_param="url",
        network_policy="lab",
        requires_authorization=True,
        danger_level="high",
        params=[
            ParamSpec("url", "Authorized URL", "url", placeholder="http://lab.local", help="http:// or https:// only."),
            ParamSpec(
                "profile",
                "Template profile",
                "select",
                default="exposures",
                options=[
                    Option("exposures", "Exposures", "Exposed files, panels and metadata"),
                    Option("misconfiguration", "Misconfiguration", "Server and application misconfiguration"),
                    Option("technologies", "Technologies", "Technology fingerprint templates"),
                    Option("cves", "CVE checks", "Public CVE detection templates"),
                ],
            ),
        ],
        tags=["vulnerability", "templates"],
        notes="Requires the Nuclei binary and a pinned template bundle in the execution worker; not bundled by default.",
        docs=(
            "Runs Nuclei with a fixed, non-interactive argument list and only metadata-style template tags "
            "(exposure, misconfig, tech or cve). Headless mode, fuzzing, interactsh callbacks, template updates, "
            "custom template paths and exploit chains are never exposed. Install a pinned template bundle in a "
            "custom worker image and review updates before enabling this tool."
        ),
        timeout_seconds=600,
    ),
    ToolDefinition(
        id="searchsploit",
        name="SearchSploit",
        category="vulnerability-assessment",
        description="Search public Exploit-DB advisory metadata for proof-of-concept references.",
        icon="database-search",
        version="Exploit-DB index",
        runtime="native",
        executor="searchsploit",
        target_param="query",
        network_policy="public-info",
        params=[
            ParamSpec(
                "query",
                "Search terms",
                "text",
                placeholder="Apache 2.4.49",
                max_length=100,
                help="Metadata search only; exploit code is never downloaded or executed.",
            ),
        ],
        tags=["vulnerability", "exploit-db"],
        notes="Reads the public Exploit-DB index once and caches it locally; no searchsploit binary is required.",
        docs=(
            "The public Exploit-DB metadata index (files_exploits.csv) is downloaded once, cached for seven "
            "days and searched offline. Only titles, dates, platforms and reference codes are shown; exploit "
            "code is never downloaded, mirrored or executed."
        ),
        timeout_seconds=120,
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
        name="Metasploit Module Search",
        category="penetration-testing",
        description="Search public Metasploit module metadata for exploits and auxiliary modules by keyword.",
        icon="crosshair",
        version="Metasploit module index",
        runtime="native",
        executor="metasploit",
        network_policy="public-info",
        params=[
            ParamSpec(
                "query",
                "Module search terms",
                "text",
                placeholder="smb ms17_010",
                max_length=80,
                help="Metadata search only. Modules are never loaded or executed.",
            ),
        ],
        tags=["pentest", "metasploit", "modules"],
        notes="Reads the public Metasploit module metadata index and caches it locally; no msfconsole is required. Search-only.",
        docs=(
            "The official modules_metadata_base.json index is downloaded once, cached for seven days and "
            "searched offline with strict query validation. No module is loaded, no payload is configured, "
            "no listener is started and no session is opened."
        ),
        timeout_seconds=180,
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
        version="built-in metadata parser",
        runtime="native",
        executor="exiftool",
        target_param="file_id",
        network_policy="none",
        requires_file=True,
        params=[
            ParamSpec("file_id", "Evidence file", "file", help="Uploaded evidence is stored with a random name and never executed."),
        ],
        tags=["forensics", "metadata"],
        notes="Runs in-process; no ExifTool or Perl installation is required.",
        docs="Parses embedded metadata read-only: JPEG/TIFF EXIF, PNG text and EXIF chunks, GIF, PDF info dictionaries, Office core properties and MP3 ID3 tags. Files are size-limited, hashed and isolated from the host.",
    ),
    ToolDefinition(
        id="binwalk",
        name="Binwalk",
        category="digital-forensics",
        description="Survey embedded files and compressed streams in firmware or binary samples.",
        icon="layers",
        version="built-in signature scanner",
        runtime="native",
        executor="binwalk",
        target_param="file_id",
        network_policy="none",
        requires_file=True,
        params=[ParamSpec("file_id", "Binary sample", "file")],
        tags=["forensics", "firmware", "binary"],
        notes="Runs in-process; no binwalk installation is required. Extraction is disabled.",
        docs="Scans the sample for known file, archive, filesystem and key-material signatures and reports their offsets. Extraction is intentionally disabled because it can produce dangerous output and decompression bombs.",
    ),
    ToolDefinition(
        id="volatility",
        name="Volatility 3 Memory Triage",
        category="digital-forensics",
        description="Triage an uploaded memory image for process names, network indicators and injected artefacts.",
        icon="binary",
        version="built-in triage",
        runtime="native",
        executor="volatility",
        network_policy="none",
        requires_file=True,
        danger_level="medium",
        params=[
            ParamSpec("file_id", "Memory image", "file"),
            ParamSpec(
                "analysis",
                "Analysis focus",
                "select",
                default="overview",
                options=[
                    Option("overview", "Overview", "Processes, network indicators and artefacts"),
                    Option("processes", "Processes", "Process name candidates recovered from memory"),
                    Option("network", "Network indicators", "IPv4 addresses and URLs"),
                    Option("artifacts", "Artefacts", "Suspicious tooling, command lines and user agents"),
                ],
            ),
        ],
        tags=["forensics", "memory", "volatility"],
        notes="Built-in string and header triage; no Volatility install is required. It does not reconstruct kernel structures.",
        docs=(
            "The image is read read-only and scanned for process-name candidates, IPv4 addresses, URLs, "
            "PE/ELF headers, shell fragments and known offensive tooling names. Processing is bounded by "
            "the job timeout. Results are heuristic and must be corroborated with other evidence."
        ),
        timeout_seconds=600,
    ),
    ToolDefinition(
        id="autopsy",
        name="Autopsy Disk Analysis",
        category="digital-forensics",
        description="List filesystem entries, including deleted files, from FAT disk images and inspect MBR/GPT partition tables.",
        icon="database",
        version="built-in FAT parser",
        runtime="native",
        executor="autopsy",
        network_policy="none",
        requires_file=True,
        danger_level="medium",
        params=[
            ParamSpec("file_id", "Disk image", "file"),
            ParamSpec(
                "operation",
                "Listing operation",
                "select",
                default="file-list",
                options=[
                    Option("file-list", "File listing", "Recursive paths and cluster metadata"),
                    Option("deleted", "Deleted entries", "Recoverable deleted filesystem entries"),
                    Option("partitions", "Partition table", "MBR/GPT partitions and offsets"),
                ],
            ),
        ],
        tags=["forensics", "disk", "sleuthkit"],
        notes="Built-in MBR/GPT and FAT12/16/32 parser; no Sleuth Kit or Autopsy install is required. Other filesystems are reported, not guessed.",
        docs=(
            "Parses MBR/GPT partition tables and FAT12/16/32 directory entries, reporting paths, clusters, "
            "deleted entries and executable/script content. No filesystem is mounted and nothing is "
            "extracted. Disk images must come from authorized acquisitions and fit the upload limit."
        ),
        timeout_seconds=600,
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
        description="Run a bounded offline dictionary audit against an uploaded hash file.",
        icon="key-round",
        version="built-in dictionary engine",
        runtime="native",
        executor="john",
        network_policy="none",
        requires_file=True,
        danger_level="medium",
        params=[
            ParamSpec("file_id", "Hash file", "file", help="Upload only authorized lab hashes; never live passwords."),
            ParamSpec(
                "format",
                "Hash format",
                "select",
                default="auto",
                options=[
                    Option("auto", "Auto-detect", "Infer the algorithm from the hash length"),
                    Option("md5", "Raw MD5"),
                    Option("sha1", "Raw SHA-1"),
                    Option("sha256", "Raw SHA-256"),
                    Option("sha512", "Raw SHA-512"),
                    Option("ntlm", "NTLM"),
                ],
            ),
        ],
        tags=["password", "audit", "john"],
        notes="Built-in dictionary engine; no john installation is required. Uses only the bundled common list and masks recovered values.",
        docs=(
            "Runs a real dictionary attack in-process against the uploaded hash file using the bundled "
            "minimal wordlist. Incremental, mask and rule-based attacks, remote sessions and external "
            "wordlists are not exposed. Recovered plaintexts are masked and never printed; only the count "
            "and masked previews are stored."
        ),
        timeout_seconds=180,
    ),
    ToolDefinition(
        id="hashcat",
        name="Hashcat",
        category="password-security",
        description="Run a bounded dictionary audit against an uploaded hash file using the bundled minimal wordlist.",
        icon="hash",
        version="built-in dictionary engine",
        runtime="native",
        executor="hashcat",
        network_policy="none",
        requires_file=True,
        danger_level="medium",
        params=[
            ParamSpec("file_id", "Hash file", "file", help="Upload only authorized lab hashes."),
            ParamSpec(
                "mode",
                "Hash mode",
                "select",
                default="md5",
                options=[
                    Option("auto", "Auto-detect", "Infer the algorithm from the hash length"),
                    Option("md5", "MD5"),
                    Option("sha1", "SHA-1"),
                    Option("sha256", "SHA-256"),
                    Option("sha512", "SHA-512"),
                    Option("ntlm", "NTLM"),
                ],
            ),
        ],
        tags=["password", "audit", "hashcat"],
        notes="Built-in dictionary engine; no hashcat installation or GPU is required. Recovered values are masked.",
        docs=(
            "Runs a real dictionary attack in-process with the bundled minimal wordlist and a bounded "
            "runtime. Mask, rule and combinator attacks and external wordlists are not exposed. "
            "Recovered values are masked before storage. Use only against authorized datasets."
        ),
        timeout_seconds=300,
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
        name="OpenSSL Inspector",
        category="cryptography",
        description="Inspect public certificates, CSRs, CRLs and public keys with built-in X.509 parsing.",
        icon="terminal",
        version="built-in X.509 parser",
        runtime="native",
        executor="openssl",
        network_policy="none",
        requires_file=True,
        params=[
            ParamSpec("file_id", "PEM/DER artifact", "file", help="Public certificates, CSRs, CRLs or public keys only."),
            ParamSpec(
                "operation",
                "Operation",
                "select",
                default="certificate",
                options=[
                    Option("certificate", "Certificate", "Subject, issuer, validity, SANs and extensions"),
                    Option("csr", "CSR", "Subject, key and self-signature verification"),
                    Option("public-key", "Public key", "Key type and size"),
                    Option("crl", "CRL", "Revoked serials and next-update window"),
                ],
            ),
        ],
        tags=["crypto", "openssl", "pki"],
        notes="Runs in-process with the cryptography library; no OpenSSL binary is required. Private keys and signing/encryption are not accepted.",
        docs=(
            "Read-only parsing of X.509 certificates, CSRs, CRLs and public keys in PEM or DER form. "
            "Key generation, encryption, signing, private-key parsing and output files are intentionally "
            "not exposed."
        ),
        timeout_seconds=60,
    ),
    ToolDefinition(
        id="cyberchef",
        name="CyberChef",
        category="cryptography",
        description="Run a CyberChef-style recipe against short-lived input with the built-in engine.",
        icon="binary",
        version="built-in recipe engine",
        runtime="native",
        executor="cyberchef",
        network_policy="none",
        params=[
            ParamSpec(
                "input",
                "Input data",
                "textarea",
                placeholder="Hello, world!",
                max_length=20000,
                help="Processed in-process; input is never sent to a third party.",
            ),
            ParamSpec(
                "recipe",
                "Recipe JSON",
                "textarea",
                placeholder='[{"op":"To Base64"}]',
                max_length=10000,
                help="A CyberChef recipe: operation name, object or array of operations.",
            ),
            ParamSpec(
                "output_type",
                "Output type",
                "select",
                required=False,
                default="default",
                options=[
                    Option("default", "Default"),
                    Option("string", "String"),
                    Option("number", "Number"),
                ],
            ),
        ],
        tags=["crypto", "encoding", "cyberchef"],
        notes="Built-in recipe engine; no CyberChef server, Docker image or browser is required.",
        docs=(
            "Supports a documented subset of operations: Base64, Base32 and hex encode/decode, URL encode/decode, "
            "ROT13, MD5/SHA-1/SHA-256/SHA-512, case conversion, reverse, whitespace/HTML stripping, gzip/zlib "
            "inflate and UNIX timestamps. Recipes are validated and limited to 20 operations. "
            "Unsupported operations are rejected with the supported list."
        ),
        timeout_seconds=60,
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
    # ------------------------------------------------------- Recon additions
    ToolDefinition(
        id="subnet-calculator",
        name="Subnet Calculator",
        category="network-security",
        description="Calculate network, broadcast, mask, usable host range and address counts for an IPv4 or IPv6 prefix.",
        icon="network",
        version="Python ipaddress",
        runtime="native",
        executor="subnet_calculator",
        network_policy="none",
        params=[
            ParamSpec("cidr", "CIDR block", "text", placeholder="192.168.10.0/24", max_length=80),
        ],
        tags=["network", "subnet", "offline"],
        docs="Performs local address arithmetic only; nothing is resolved or contacted. Host ranges are computed with Python's ipaddress module.",
    ),
    ToolDefinition(
        id="port-reference",
        name="Port & Service Reference",
        category="network-security",
        description="Map TCP ports to common services, bundled risk guidance and hardening recommendations.",
        icon="server",
        version="bundled reference",
        runtime="native",
        executor="port_reference",
        network_policy="none",
        params=[
            ParamSpec(
                "ports",
                "TCP ports",
                "ports",
                default="22,80,443,3389",
                placeholder="22,80,443 or 8000-8005",
                max_length=200,
            ),
        ],
        tags=["network", "ports", "reference"],
        docs="Offline lookup against a bundled subset of IANA-style service assignments. It does not scan or connect to the listed ports.",
    ),
    ToolDefinition(
        id="dns-security-audit",
        name="DNS Security Audit",
        category="network-security",
        description="Audit SPF, DMARC, DKIM selectors, CAA, DNSSEC and MX records for a domain using public DNS.",
        icon="shield-check",
        version="dnspython",
        runtime="native",
        executor="dns_security_audit",
        target_param="domain",
        network_policy="public-info",
        params=[
            ParamSpec("domain", "Domain", "host", placeholder="example.org", max_length=253),
        ],
        tags=["dns", "email", "spf", "dmarc", "dnssec"],
        docs="Collects public DNS records through the worker resolver. DKIM selectors are discovered only by probing a short list of common names; custom selectors may be missed. SPF/DMARC evaluation is heuristic.",
        timeout_seconds=120,
    ),
    ToolDefinition(
        id="dns-zone-transfer",
        name="DNS Zone Transfer Check",
        category="network-security",
        description="Test whether an authorized nameserver permits an AXFR zone transfer and list the returned records.",
        icon="route",
        version="dnspython",
        runtime="native",
        executor="dns_zone_transfer",
        target_param="nameserver",
        network_policy="lab",
        requires_authorization=True,
        danger_level="medium",
        params=[
            ParamSpec("domain", "Domain", "host", placeholder="lab.internal", max_length=253),
            ParamSpec("nameserver", "Authorized nameserver", "host", placeholder="10.10.10.53", max_length=253),
        ],
        tags=["dns", "axfr", "network"],
        docs="Sends a single AXFR request to the named server over TCP/53 and caps the captured records. Only run this against nameservers you own or are explicitly authorized to test.",
        timeout_seconds=60,
    ),
    ToolDefinition(
        id="tls-cipher-audit",
        name="TLS Cipher Audit",
        category="network-security",
        description="Probe which TLS protocol versions and cipher suites an authorized endpoint negotiates, and flag legacy configurations.",
        icon="shield",
        version="native/ssl",
        runtime="native",
        executor="tls_cipher_audit",
        target_param="host",
        network_policy="lab",
        requires_authorization=True,
        params=[
            ParamSpec("host", "Authorized host", "host", placeholder="10.10.10.20", help=HOST_HELP),
            ParamSpec("port", "Port", "port", default=443, min=1, max=65535),
        ],
        tags=["tls", "crypto", "network"],
        docs="Performs one handshake per TLS version with verification disabled so lab certificates can be assessed. It reports the negotiated suite and flags TLS 1.0/1.1 and legacy ciphers; it does not enumerate the full cipher preference list.",
        timeout_seconds=120,
    ),
    # ------------------------------------------------------ Web surface tools
    ToolDefinition(
        id="jwt-inspect",
        name="JWT Inspector",
        category="web-security",
        description="Decode a JSON Web Token, review its header and claims and flag unsigned or long-lived tokens.",
        icon="key-round",
        version="native",
        runtime="native",
        executor="jwt_inspect",
        network_policy="none",
        params=[
            ParamSpec(
                "token",
                "JWT",
                "textarea",
                placeholder="eyJhbGciOi...",
                max_length=12000,
                help="The token is decoded locally and is never sent to a third party.",
            ),
        ],
        tags=["jwt", "web", "tokens"],
        docs="Base64url-decodes the header and payload and checks for alg=none, an empty signature, missing or excessive expiry, remote key URLs and suspicious key identifiers. The signature is NOT verified.",
    ),
    ToolDefinition(
        id="url-analyzer",
        name="URL & Phishing Analyzer",
        category="web-security",
        description="Triage a URL offline for punycode, IP hosts, risky TLDs, shorteners, credential tricks and executable downloads.",
        icon="globe",
        version="native",
        runtime="native",
        executor="url_analyzer",
        network_policy="none",
        params=[
            ParamSpec("url", "URL to analyze", "text", placeholder="hxxps://user@example.tld/login", max_length=2048),
        ],
        tags=["phishing", "url", "offline"],
        docs="Performs lexical analysis only; the URL is never requested. Indicators are heuristics and a clean result does not prove a link is safe.",
    ),
    ToolDefinition(
        id="http-methods",
        name="HTTP Method Audit",
        category="web-security",
        description="Check which HTTP methods an authorized endpoint advertises and whether TRACE reflects request headers.",
        icon="terminal",
        version="native/httpx",
        runtime="native",
        executor="http_methods",
        target_param="url",
        network_policy="lab",
        requires_authorization=True,
        params=[
            ParamSpec("url", "Authorized URL", "url", placeholder="http://lab.local", help=HOST_HELP),
        ],
        tags=["web", "http", "methods"],
        docs="Sends OPTIONS and a single TRACE request with a unique probe header. State-changing verbs are never sent.",
    ),
    ToolDefinition(
        id="cors-audit",
        name="CORS Configuration Audit",
        category="web-security",
        description="Test an authorized endpoint for reflected origins, wildcard credentials and missing Vary headers.",
        icon="shield-alert",
        version="native/httpx",
        runtime="native",
        executor="cors_audit",
        target_param="url",
        network_policy="lab",
        requires_authorization=True,
        params=[
            ParamSpec("url", "Authorized URL", "url", placeholder="https://lab.local/api/me", help=HOST_HELP),
        ],
        tags=["web", "cors", "headers"],
        docs="Sends two GET requests with the fixed probe origins https://sudodesk-cors-probe.invalid and null, then inspects only the CORS response headers.",
    ),
    ToolDefinition(
        id="path-discovery",
        name="Content Discovery",
        category="web-security",
        description="Probe a bounded, fixed list of common sensitive paths on an authorized web origin.",
        icon="file-search",
        version="native/httpx",
        runtime="native",
        executor="path_discovery",
        target_param="url",
        network_policy="lab",
        requires_authorization=True,
        danger_level="medium",
        params=[
            ParamSpec("url", "Authorized URL", "url", placeholder="https://lab.local", help=HOST_HELP),
            ParamSpec(
                "profile",
                "Path profile",
                "select",
                default="common",
                options=[
                    Option("common", "Common sensitive files", "dotfiles, backups, API docs, status endpoints"),
                    Option("admin", "Admin surfaces", "admin panels, login pages, consoles, API roots"),
                    Option("backup", "Backups and configuration", "archives, dumps, config and compose files"),
                ],
            ),
        ],
        tags=["web", "discovery", "content"],
        docs="Sends at most 30 GET requests from a fixed list with concurrency 5 and a 12 second timeout. It does not download bodies, follow redirects or accept custom paths. Response status codes are heuristic indicators, not proof of exposure.",
        timeout_seconds=300,
    ),
    ToolDefinition(
        id="security-txt",
        name="security.txt & Policy Review",
        category="web-security",
        description="Validate RFC 9116 security.txt, robots.txt and change-password discovery documents on an authorized origin.",
        icon="file-text",
        version="RFC 9116",
        runtime="native",
        executor="security_txt",
        target_param="url",
        network_policy="lab",
        requires_authorization=True,
        params=[
            ParamSpec("url", "Authorized URL", "url", placeholder="https://lab.local", help=HOST_HELP),
        ],
        tags=["web", "policy", "security-txt"],
        docs="Fetches four fixed paths (/.well-known/security.txt, /security.txt, /robots.txt and /.well-known/change-password), caps each response and checks contact and expiry fields.",
    ),
    ToolDefinition(
        id="html-form-audit",
        name="HTML Form Audit",
        category="web-security",
        description="Inspect a page's forms for GET credentials, CSRF gaps, insecure actions and external submission targets.",
        icon="file-text",
        version="native",
        runtime="native",
        executor="html_form_audit",
        target_param="url",
        network_policy="lab",
        requires_authorization=True,
        params=[
            ParamSpec("url", "Authorized URL", "url", placeholder="https://lab.local/login", help=HOST_HELP),
        ],
        tags=["web", "forms", "csrf"],
        docs="Fetches at most 1 MB of HTML and parses form markup without executing scripts. CSRF findings are based on visible hidden fields only and must be confirmed server-side.",
    ),
    # ------------------------------------------------ Vulnerability additions
    ToolDefinition(
        id="cve-search",
        name="CVE Search",
        category="vulnerability-assessment",
        description="Search the NIST NVD by keyword and rank matching CVEs by CVSS base score.",
        icon="scan-search",
        version="NVD API 2.0",
        runtime="native",
        executor="cve_search",
        network_policy="fixed",
        params=[
            ParamSpec("keyword", "Keyword", "text", placeholder="Apache 2.4", max_length=100),
            ParamSpec("max_results", "Maximum results", "number", default=10, min=1, max=20),
        ],
        tags=["vulnerability", "cve", "nvd"],
        docs="Queries the fixed NIST NVD 2.0 endpoint. No user-controlled URL is fetched. API availability and unauthenticated rate limits apply.",
        timeout_seconds=120,
    ),
    ToolDefinition(
        id="cvss-calculator",
        name="CVSS 3.1 Calculator",
        category="vulnerability-assessment",
        description="Compute the CVSS v3.0/v3.1 base score and severity from a vector string, offline.",
        icon="tags",
        version="CVSS 3.1",
        runtime="native",
        executor="cvss_calculator",
        network_policy="none",
        params=[
            ParamSpec(
                "vector",
                "CVSS vector",
                "text",
                placeholder="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                max_length=200,
            ),
        ],
        tags=["cvss", "risk", "offline"],
        docs="Implements the official CVSS v3 base equation with ceiling rounding. Environmental and temporal metrics are intentionally excluded.",
    ),
    ToolDefinition(
        id="epss-lookup",
        name="EPSS Lookup",
        category="vulnerability-assessment",
        description="Retrieve the FIRST EPSS exploitation probability and percentile for a CVE.",
        icon="shield-alert",
        version="FIRST EPSS",
        runtime="native",
        executor="epss_lookup",
        network_policy="fixed",
        params=[
            ParamSpec("cve_id", "CVE ID", "text", placeholder="CVE-2021-44228", max_length=20),
        ],
        tags=["vulnerability", "epss", "risk"],
        docs="Queries the fixed FIRST EPSS API. EPSS estimates exploitation likelihood, not impact; combine it with CVSS and asset exposure.",
    ),
    # ------------------------------------------------------ Forensics additions
    ToolDefinition(
        id="email-header-analyze",
        name="Email Header Analyzer",
        category="digital-forensics",
        description="Parse an .eml message for authentication results, spoofing indicators, attachments and suspicious links.",
        icon="file-text",
        version="native/email",
        runtime="native",
        executor="email_header_analyze",
        network_policy="none",
        requires_file=True,
        params=[ParamSpec("file_id", "Email file (.eml)", "file")],
        tags=["email", "phishing", "forensics"],
        docs="Parses headers and the first text/plain body in memory. Attachments are listed by name and size but never opened or extracted.",
    ),
    ToolDefinition(
        id="archive-inspect",
        name="Archive Inspector",
        category="digital-forensics",
        description="List ZIP/TAR metadata and detect path traversal, links, setuid entries, embedded executables and zip-bomb ratios.",
        icon="file-search",
        version="native/zipfile",
        runtime="native",
        executor="archive_inspect",
        network_policy="none",
        requires_file=True,
        params=[ParamSpec("file_id", "Archive sample", "file")],
        tags=["archive", "forensics", "zip"],
        docs="Reads archive metadata only; extraction is disabled. RAR and 7-Zip samples are identified but cannot be enumerated, and legacy OLE documents are reported as unsupported.",
    ),
    ToolDefinition(
        id="sqlite-inspect",
        name="SQLite Inspector",
        category="digital-forensics",
        description="Open an uploaded SQLite database read-only and report schema, row counts and sensitive columns.",
        icon="database",
        version="native/sqlite3",
        runtime="native",
        executor="sqlite_inspect",
        network_policy="none",
        requires_file=True,
        params=[ParamSpec("file_id", "SQLite database", "file")],
        tags=["forensics", "database", "sqlite"],
        docs="Opens the database with mode=ro&immutable=1 and query_only enabled. No writes or schema changes are possible; row counts are limited to the first 100 tables.",
    ),
    ToolDefinition(
        id="office-macro-scan",
        name="Office Macro Scanner",
        category="digital-forensics",
        description="Detect VBA macros, external relationships and embedded objects in OOXML and legacy Office documents.",
        icon="file-text",
        version="native/ooxml",
        runtime="native",
        executor="office_macro_scan",
        network_policy="none",
        requires_file=True,
        params=[ParamSpec("file_id", "Office document", "file")],
        tags=["forensics", "office", "macros"],
        docs="Inspects OOXML container parts without executing macros. Legacy OLE documents are identified but not decompiled.",
    ),
    ToolDefinition(
        id="pdf-inspect",
        name="PDF Inspector",
        category="digital-forensics",
        description="Survey a PDF for JavaScript, launch actions, embedded files, forms and encryption markers.",
        icon="file-text",
        version="native",
        runtime="native",
        executor="pdf_inspect",
        network_policy="none",
        requires_file=True,
        params=[ParamSpec("file_id", "PDF document", "file")],
        tags=["forensics", "pdf", "malware"],
        docs="Pattern-based structural inspection with no rendering. Compressed object streams are not decoded, so a clean result is not proof of safety.",
    ),
    ToolDefinition(
        id="ioc-extract",
        name="IOC Extractor",
        category="digital-forensics",
        description="Extract defanged URLs, domains, emails, IPs, file hashes and CVE IDs from a sample.",
        icon="tags",
        version="native",
        runtime="native",
        executor="ioc_extract",
        network_policy="none",
        requires_file=True,
        params=[ParamSpec("file_id", "Text or sample", "file")],
        tags=["forensics", "ioc", "threat-intel"],
        docs="Reads up to 20 MB as text and applies regular-expression extraction. Results are defanged for safe inclusion in reports; domain matching can produce false positives.",
    ),
    ToolDefinition(
        id="entropy-map",
        name="Entropy Map",
        category="digital-forensics",
        description="Measure overall and per-chunk entropy, printable ratios and embedded executable signatures in a sample.",
        icon="binary",
        version="native",
        runtime="native",
        executor="entropy_map",
        network_policy="none",
        requires_file=True,
        params=[ParamSpec("file_id", "Binary sample", "file")],
        tags=["forensics", "entropy", "packing"],
        docs="Computes Shannon entropy over the file and 4 KB chunks. High entropy suggests packing or encryption but is not proof of malicious intent.",
    ),
    ToolDefinition(
        id="log-analyzer",
        name="Log Analyzer",
        category="digital-forensics",
        description="Analyze web access or SSH auth logs for brute force, enumeration, scanner traffic and sensitive-path probes.",
        icon="file-text",
        version="native",
        runtime="native",
        executor="log_analyzer",
        network_policy="none",
        requires_file=True,
        params=[ParamSpec("file_id", "Log file", "file")],
        tags=["forensics", "logs", "detection"],
        docs="Supports Apache-style combined access logs and common sshd authentication lines. It parses at most 50,000 lines and reads up to 20 MB; unsupported formats are rejected.",
    ),
    ToolDefinition(
        id="plist-inspect",
        name="Property List Inspector",
        category="digital-forensics",
        description="Inspect macOS/iOS property lists for launchd persistence keys, shell arguments and credential-like fields.",
        icon="file-text",
        version="native/plistlib",
        runtime="native",
        executor="plist_inspect",
        network_policy="none",
        requires_file=True,
        params=[ParamSpec("file_id", "Property list", "file")],
        tags=["forensics", "macos", "persistence"],
        docs="Parses XML and binary plists with plistlib in memory (never loaded as a system preference) and reports key names rather than secret values.",
    ),
    ToolDefinition(
        id="xml-entity-scan",
        name="XML Entity Scanner",
        category="digital-forensics",
        description="Detect DTDs, external entities, parameter entities and XInclude in an XML document.",
        icon="file-text",
        version="native",
        runtime="native",
        executor="xml_entity_scan",
        network_policy="none",
        requires_file=True,
        params=[ParamSpec("file_id", "XML document", "file")],
        tags=["forensics", "xml", "xxe"],
        docs="Pattern-scans the document without parsing entity declarations, so no external resource is ever resolved.",
    ),
    # ------------------------------------------------ Password list analysis
    ToolDefinition(
        id="password-list-audit",
        name="Password List Auditor",
        category="password-security",
        description="Assess an uploaded password list for weak lengths, duplicates, common values and complexity gaps, with values masked.",
        icon="key-round",
        version="native",
        runtime="native",
        executor="password_list_audit",
        network_policy="none",
        requires_file=True,
        params=[ParamSpec("file_id", "Password list", "file")],
        tags=["password", "policy", "offline"],
        docs="Analyses at most 200,000 entries in memory and masks values in output. It does not hash, crack or attempt authentication against any system.",
    ),
    # ----------------------------------------------------- Cryptography tools
    ToolDefinition(
        id="csr-inspect",
        name="CSR Inspector",
        category="cryptography",
        description="Parse and verify a PEM certificate signing request, including SANs, key strength and signature hash.",
        icon="file-text",
        version="native/cryptography",
        runtime="native",
        executor="csr_inspect",
        network_policy="none",
        params=[
            ParamSpec(
                "pem",
                "PEM-encoded CSR",
                "textarea",
                placeholder="-----BEGIN CERTIFICATE REQUEST-----",
                max_length=50000,
                help="Only the public request is analyzed; no private key is requested.",
            ),
        ],
        tags=["crypto", "pki", "csr"],
        docs="Verifies the self-signature offline and reports key and SAN details. It does not contact a certificate authority.",
    ),
    ToolDefinition(
        id="ssh-key-inspect",
        name="SSH Key Inspector",
        category="cryptography",
        description="Identify SSH public or private keys, compute fingerprints and flag weak algorithms without printing key material.",
        icon="key-round",
        version="native/cryptography",
        runtime="native",
        executor="ssh_key_inspect",
        network_policy="none",
        requires_file=True,
        params=[ParamSpec("file_id", "SSH key file", "file")],
        tags=["crypto", "ssh", "keys"],
        docs="Supports OpenSSH and PEM public/private keys. Encrypted keys are reported as encrypted and are never brute-forced. Uploaded private keys should be considered compromised.",
    ),
    ToolDefinition(
        id="certificate-chain-validate",
        name="Certificate Chain Validator",
        category="cryptography",
        description="Validate a PEM certificate bundle for ordering, signatures, validity windows, key strength and weak hashes.",
        icon="shield-check",
        version="native/cryptography",
        runtime="native",
        executor="certificate_chain_validate",
        network_policy="none",
        params=[
            ParamSpec(
                "pem",
                "PEM certificate bundle",
                "pem",
                placeholder="-----BEGIN CERTIFICATE-----",
                max_length=50000,
                help="Paste the certificate chain, leaf first.",
            ),
        ],
        tags=["crypto", "pki", "chain"],
        docs="Checks issuer links and signatures within the supplied bundle. The system trust store is not consulted and revocation (CRL/OCSP) is not checked.",
    ),
    # ------------------------------------------------------ File analysis tools
    ToolDefinition(
        id="secret-scan",
        name="Secret Scanner",
        category="file-analysis",
        description="Scan a sample for private keys, cloud tokens, JWTs, credential-bearing URLs and generic secret assignments.",
        icon="fingerprint",
        version="native",
        runtime="native",
        executor="secret_scan",
        network_policy="none",
        requires_file=True,
        params=[ParamSpec("file_id", "Sample file", "file")],
        tags=["secrets", "credentials", "scan"],
        docs="Pattern matching only; values are masked in the report. A match does not prove the credential is live, and a clean result does not prove none exists.",
    ),
    ToolDefinition(
        id="strings-extractor",
        name="Strings Extractor",
        category="file-analysis",
        description="Extract printable ASCII and UTF-16LE strings with offsets, plus URLs and command-like content.",
        icon="terminal",
        version="native",
        runtime="native",
        executor="strings_extractor",
        network_policy="none",
        requires_file=True,
        params=[
            ParamSpec("file_id", "Sample file", "file"),
            ParamSpec("min_length", "Minimum length", "number", default=6, min=4, max=32),
            ParamSpec(
                "encoding",
                "String encoding",
                "select",
                default="ascii",
                options=[
                    Option("ascii", "ASCII", "Printable 7-bit strings"),
                    Option("utf-16le", "UTF-16LE", "Windows-style wide strings"),
                    Option("both", "Both", "ASCII and UTF-16LE"),
                ],
            ),
            ParamSpec("max_results", "Maximum results", "number", default=500, min=10, max=2000),
        ],
        tags=["strings", "forensics", "binary"],
        docs="Reads up to 50 MB, never executes the sample and caps returned strings and offsets. Command-like strings are indicators, not proof of malicious behavior.",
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
