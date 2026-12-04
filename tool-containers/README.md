# Tool containers

SudoDesk executes catalog tools in a dedicated **worker image**, never in the API
process or on the host. The default worker image
(`infrastructure/docker/worker.Dockerfile`) contains these job-capable binaries:

| Tool | Package | Executed by |
| --- | --- | --- |
| Nmap | `nmap` | `app.execution.native.network.nmap_scan` (fixed argv) |
| Traceroute | `traceroute` | fixed argv |
| WHOIS | none | native TCP client |
| DNS Lookup | none (`dnspython`) | native resolver |
| Netcat (TCP Check) | none | native bounded TCP connect + optional banner |
| ExifTool | `libimage-exiftool-perl` | fixed argv |
| Binwalk | `binwalk` | fixed argv |
| OpenSSL Inspector | `openssl` | fixed `x509` / `req` / `pkey` / `crl` argv |
| File Analyzer / Hash | Python | native, entropy + hashing |

The following integrations are implemented as fixed-argv adapters but are
intentionally **not installed by default**: WhatWeb, Nikto, Nuclei, SearchSploit,
OWASP ZAP (`zap-baseline.py`), Metasploit (`msfconsole`, module search only),
Volatility 3 (`vol`), John, Hashcat and Autopsy/Sleuth Kit (`fls`). The registry
marks them `unavailable` until an administrator adds the executable (and, for
Nuclei, a pinned template bundle) to a custom worker image. CyberChef is a service
integration: set `CYBERCHEF_URL` to a CyberChef-compatible `/bake` endpoint, and
the tool reports `unavailable` while it is unset.

John and Hashcat accept only an uploaded hash file and the bundled minimal
wordlist, cap the runtime and mask recovered values before storage. Volatility,
Sleuth Kit and ZAP results are heuristics and must be corroborated. Metasploit is
search-only and never loads modules or opens sessions.

## Terminal gateway

`terminal/` builds the isolated terminal service. It receives a signed, expiring
token from the backend, verifies it with HMAC-SHA256, and spawns `/bin/bash` in a
per-session workspace inside the container. It has no host bind mounts, no Docker
socket, no backend environment and no database credentials. CPU, memory, process
and file-descriptor limits are applied with `setrlimit`; the container itself is
read-only with `cap_drop: ALL` and a tmpfs workspace.

## Adding a new tool safely

1. Add a `ToolDefinition` to `backend/app/tools/registry.py` with an allowlisted
   parameter schema and an executor name.
2. Implement the executor in `backend/app/execution/native/` using fixed argv
   arrays — never shell strings.
3. Add the binary/runtime to the worker image and extend
   `probe_binary_capabilities()` if it should be detected.
4. Add a backend test covering rejected parameters and the target policy.
5. Only then mark the tool `enabled` in the catalog.

Container-per-tool isolation (one short-lived container per execution) is a
future hardening step; the current worker is a separate, least-privilege
container from the API and database.
