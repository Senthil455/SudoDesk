# SudoDesk user guide

## Who this is for

Security engineers, analysts, students and administrators working in labs or on
systems they are explicitly authorized to assess.

## First sign-in

1. Open the SudoDesk URL provided by your administrator.
2. Sign in, or register if self-registration is enabled.
3. New accounts are standard users. Administrators can change roles in **Admin →
   Users**.

The dashboard shows only real backend data. If a dependency is offline, the system
status card says so.

## Navigation

| Area | Purpose |
| --- | --- |
| Overview | Live statistics, activity chart, recent jobs, system health |
| My Workspace | Favorites, recent executions and quick access |
| All Tools | Searchable tool registry with availability and docs |
| Favorites | Starred tools |
| Recent Activity | Timeline of your latest jobs |
| Cybersecurity categories | Tools grouped by security domain |
| Terminal | Isolated per-user shell |
| Running Jobs | Filter, inspect and cancel jobs |
| Scan History | Finished executions with results and reports |
| Reports | Generate, download and delete deliverables |
| Settings | Password, active sessions, preferences |
| Admin Console | Users, tools, system monitoring, audit, configuration |

Use the global search (`Ctrl/Cmd+K`) to jump to tools and pages.

## Running a tool

1. Open a category or **All Tools** and select a tool.
2. Review the availability banner. Every tool ships a built-in engine, so the
   only reasons a tool cannot run are an administrator disabling it or a missing
   network route to the target.
3. Complete the typed form. Required fields are marked.
4. For network tools, read the authorization notice and tick the confirmation.
   Optionally record a ticket/reference.
5. Press **Run job**. Live status, safe logs and output appear on the right.
6. When finished, inspect **Findings** and **Summary**, export JSON, or create a
   report (PDF/JSON/CSV/HTML).
7. Use **Save** to store the form locally in this browser. Only form values are
   stored — never job output or credentials.

### Target policy

Active network tools only accept:

- loopback (`127.0.0.0/8`, `::1`),
- private ranges (`10/8`, `172.16/12`, `192.168/16`, link-local),
- `.localhost`, `.local`, `.test`, `.internal`, `.lan` hostnames, or
- hosts an administrator added to `AUTHORIZED_TARGETS`.

Public targets are blocked, including mixed DNS answers. CIDR ranges are checked
at both ends so a wide prefix cannot include public space.

### Nmap profiles

| Profile | Behaviour |
| --- | --- |
| Basic Discovery | Host discovery only; custom ports are rejected |
| Common Ports | TCP connect scan of the top 100 ports |
| Service Detection | Top 100 ports with service/version detection |
| Comprehensive Assessment | Top 1000 TCP ports; slower and higher impact |

No arbitrary flags are accepted. The built-in scanner is unprivileged: it uses
TCP connect scans, banner reads and HTTP/TLS probes rather than OS fingerprinting.
These profiles describe the built-in Nmap-style executor, not a real nmap binary.

### Web and forensics tools

- HTTP Header Analyzer reports security headers and response metadata for an
  authorized URL.
- TLS Inspector inspects certificate and protocol posture for an authorized host.
- WhatWeb, Nikto, OWASP ZAP Baseline and Nuclei run built-in header, cookie, form,
  exposure and fingerprint checks within the lab policy — they are built-in Python
  executors, not wrappers around those tools.
- ExifTool-style and Binwalk-style parsers parse uploaded files in-process, never
  touching the host filesystem, and the Binwalk-style scanner never extracts embedded content.
- File Analyzer detects type, entropy, hashes, URLs, IPs, email addresses and
  suspicious keywords; File Hash returns SHA-256/SHA-1/MD5.

### Uploaded files

Uploads are hashed, size-limited and stored under the analysis area with generated
names. They are never served back as executables. Delete old uploads to free your
quota.

All forensics and file tools (ExifTool-style, Binwalk-style, Volatility-style,
autopsy-style, OpenSSL-style) are built-in Python executors that parse data in-process.

## Cryptography workbench

- **Encode/decode:** Base64, URL, hex and HTML entities.
- **Hashing:** MD5, SHA-1, SHA-256, SHA-512.
- **Hash identifier:** probabilistic format matching.
- **Passphrase strength:** entropy, policy checks and offline estimate. Values are
  never stored, logged or audited.
- **Certificate:** subject, issuer, validity, SANs, key and SHA-256 fingerprint.
- **OpenSSL-style inspector, CSR/SSH-chain inspection** — built-in `cryptography` parsing, not a real openssl binary.

## Password security

Use this page for your own hashes or authorized lab datasets. The built-in
dictionary engine supports MD5, SHA-1, SHA-256, SHA-512 and NTLM against the
uploaded file and a bundled wordlist; mask, rule and GPU attacks are not exposed.
These are John/Hashcat-style built-in executors — not real John or Hashcat — and
recovered values are masked before storage.

## Browser terminal

- Create a terminal session; up to three can be active.
- Tabs keep multiple shells open; close a tab to release the session.
- Sessions expire after the configured TTL and idle timeout.
- Every command is written to the audit log.
- The terminal has no host filesystem, Docker socket or backend credentials.
- With the gateway enabled it is a real restricted bash shell inside an isolated
  container; without it, a restricted emulator handles common commands.

## Jobs and reports

**Running Jobs** lists only your jobs (admins can cross-check). Open a job to see
metadata, parameters, output, findings, summary and logs. Cancelling a finished job
returns a conflict; active jobs are signalled to stop.

To create a report, open **Reports → New report**, choose a finished job, title and
format. Downloads are re-authorized per request, so sharing a URL does not grant
access.

## Admin console

Administrators can:

- promote/demote users and enable/disable accounts,
- enable or disable catalog tools,
- inspect service health, resource usage, worker capabilities and tool status,
- edit server configuration values,
- review the append-only audit log.

Installing binaries is an image/deployment task, not a UI toggle. The console
never pretends a missing tool is available.

## Good practice

1. Confirm authorization in writing before testing.
2. Start with the least intrusive profile.
3. Keep scope narrow (specific hosts or ports).
4. Do not upload personal or third-party data without permission.
5. Treat reports as sensitive evidence.
6. Review the raw output yourself; an empty findings list does not prove security.
7. Stop and report immediately if you encounter an unexpected incident.
