# Tool containers

SudoDesk runs catalog tools inside the execution worker, never in the API process
and never by shelling out to an operating-system package. Every catalog tool is a
**built-in Python executor** (61 of 61), so the worker image needs no security
binaries: behaviour is identical on Linux, macOS and Windows. The table below lists
the built-in executors and their implementation modules; tool names such as Nmap,
WhatWeb, Nikto, ZAP, Nuclei, ExifTool, Binwalk, Volatility, Autopsy, John, Hashcat,
OpenSSL and CyberChef describe the built-in engine's behaviour, not a real binary.

| Tool (built-in executor) | Implementation |
| --- | --- |
| Nmap (built-in executor) | `hostscan.nmap_scan` — asyncio TCP connect scan, banner and HTTP version detection |
| Traceroute (built-in executor) | `hostscan.traceroute` — UDP/TTL hop probe where supported, always reports TCP reachability |
| WhatWeb (built-in executor) | `webscanners.whatweb_scan` — header, cookie and markup fingerprinting |
| Nikto (built-in executor) | `webscanners.nikto_scan` — bounded exposure and misconfiguration checks |
| OWASP ZAP Baseline (built-in executor) | `webscanners.zap_baseline_scan` — passive review plus bounded crawl and exposure checks |
| Nuclei (built-in executor) | `webscanners.nuclei_scan` — built-in exposure, misconfiguration and technology checks |
| ExifTool (built-in executor) | `local_engines.exiftool_scan` — EXIF/TIFF, PNG, GIF, PDF, OOXML and ID3 parsers |
| Binwalk (built-in executor) | `local_engines.binwalk_scan` — signature scanner (extraction disabled) |
| OpenSSL Inspector (built-in executor) | `local_engines.openssl_inspect` — `cryptography` X.509/CSR/CRL/public-key parsing |
| Volatility 3 (built-in executor) | `diskimage.volatility_scan` — string, header and indicator triage |
| Autopsy Disk Analysis (built-in executor) | `diskimage.autopsy_analyze` — MBR/GPT and FAT12/16/32 parser |
| John / Hashcat (built-in executors) | `local_engines.john_audit` / `hashcat_audit` — dictionary engine, masked results |
| SearchSploit (built-in executor) | `advisories.searchsploit_lookup` — cached public Exploit-DB metadata index |
| Metasploit Module Search (built-in executor) | `advisories.metasploit_search` — cached public module metadata index |
| CyberChef (built-in executor) | `local_engines.cyberchef_bake` — built-in recipe engine |
| WHOIS, DNS, TCP check, HTTP/TLS, file, forensics tools (built-in executors) | native Python, no guest binaries |

John and Hashcat accept only an uploaded hash file and the bundled minimal
wordlist, cap the runtime and mask recovered values before storage. Memory and
disk results are heuristics and must be corroborated. Metasploit is metadata
search only and never loads modules or opens sessions. The advisory indexes are
downloaded once and cached under `data/advisory-index/`.

## Terminal gateway

`terminal/` builds the isolated terminal service. It receives a signed, expiring
token from the backend, verifies it with HMAC-SHA256, and spawns `/bin/bash` in a
per-session workspace inside the container. It has no host bind mounts, no Docker
socket, no backend environment and no database credentials. CPU, memory, process
and file-descriptor limits are applied with `setrlimit`; the container itself is
read-only with `cap_drop: ALL` and a tmpfs workspace.

## Adding a new tool safely

1. Add a `ToolDefinition` to `apps/api/app/tools/registry.py` with an allowlisted
   parameter schema and an executor name.
2. Implement the executor in `apps/api/app/execution/native/` using the standard
   library, `httpx` or `cryptography` — never shell out to an OS package.
3. Register it in `app/execution/native/__init__.py`.
4. Add a backend test covering rejected parameters and the target policy.
5. Only then mark the tool `enabled` in the catalog.

Every new tool must also be a built-in Python executor; the worker image must not
gain any external security binary. Container-per-tool isolation (one short-lived
container per execution) is a future hardening step; the current worker is a
separate, least-privilege container from the API and database.
