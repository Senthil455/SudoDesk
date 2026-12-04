# Security controls and limitations

This document describes what SudoDesk enforces, what it deliberately does not do,
and what operators must configure before production use. The root
[SECURITY.md](../SECURITY.md) is the authoritative summary; this page focuses on
deployment verification.

## Controls implemented

### Authentication and sessions

- Argon2id password hashing (`argon2-cffi`) with per-hash unique salts.
- Password policy: minimum 10 characters, upper/lower/digit/symbol; common
  passwords rejected.
- Server-side sessions stored hashed (`SHA-256` of a 256-bit random token) in the
  database; raw tokens exist only in the browser cookie.
- HttpOnly, SameSite=Lax cookies; `Secure` when `SECURE_COOKIES=true`.
- CSRF token required on every mutating API request.
- Login rate limiting per IP and per account, progressive lockout, and constant-time
  dummy verification for unknown accounts.
- Password reset tokens are single-use, hashed at rest and expire after 30 minutes.
  A reset revokes all sessions.
- Session list with per-session revocation.

### Authorization

- Every protected endpoint requires a valid session.
- Admin endpoints use a separate role guard.
- Jobs and reports are owner-scoped; other users receive 404, not 403, to avoid
  resource enumeration.
- Admins can inspect platform-wide reports and audit events; they do not gain
  access to another user's password material.

### Input and execution

- Pydantic schemas and tool-specific parsers validate every field.
- Tools use fixed argv arrays; user input is never interpolated into a shell
  command. There is no general command-execution endpoint.
- Host/IP/URL/CIDR/port/hash/PEM validation is tool-aware.
- The lab target policy blocks public targets and mixed DNS answers at execution
  time.
- CPU/output limits, timeouts, cancellation and per-user concurrency limits.
- Uploads: size/type limits, generated storage names, extension normalization,
  quota checks and path containment.

### Transport and headers

- Security headers on API responses: `nosniff`, `DENY`, `no-referrer`,
  permissions policy, no-store caching, CSP for API responses.
- Nginx edge sets CSP, frame denial and caching policy for the SPA.
- CORS is restricted to configured origins; cookies are same-origin in the
  provided deployment.

### Data and audit

- Parameterized SQLAlchemy queries throughout.
- Audit log of authentication, jobs, reports, terminal and administrative events.
- Report downloads re-authorized on every request; CSV output guarded against
  formula injection; HTML report fields escaped.
- Secrets are read from environment variables only; no secret is bundled in the
  frontend.

### Container isolation

- Separate API, worker, terminal gateway, frontend and edge proxy containers.
- PostgreSQL and Redis are on an internal network without published ports.
- The terminal network is internal and contains only the backend and gateway.
- Containers run with `no-new-privileges`, `cap_drop: ALL` (API, worker, gateway),
  read-only root filesystems, tmpfs working areas and memory/PID limits.
- No host Docker socket is mounted anywhere.
- Every tool runs in-process from the shared codebase; no guest binaries are installed in any image.

## Operational checklist

- [ ] Set unique `SECRET_KEY` and `POSTGRES_PASSWORD`.
- [ ] Set `ENVIRONMENT=production`, `DEBUG=false`.
- [ ] Terminate TLS in front of Nginx and set `SECURE_COOKIES=true`.
- [ ] Restrict `ALLOWED_ORIGINS` and `FRONTEND_URL` to the real origin.
- [ ] Replace `AUTHORIZED_TARGETS` with the lab ranges/hosts you own.
- [ ] Configure SMTP or deliver reset links out-of-band.
- [ ] Create named administrator accounts; remove bootstrap credentials afterwards.
- [ ] Keep PostgreSQL, Redis and the worker on internal networks.
- [ ] Back up PostgreSQL and the data volume together.
- [ ] Review the audit log and admin system page routinely.
- [ ] Patch images and rebuild the worker when tool binaries update.

## Known limitations

1. **Shared worker.** Jobs run in one isolated worker container, not a container
   per execution. A compromised tool process is limited by the worker's
   container/RBAC controls, not a VM boundary.
2. **Unprivileged scans.** The built-in scanner uses TCP connect and userland
   probes; raw-socket techniques that require root are not used.
3. **Built-in engines replace guest binaries.** Every catalog tool — including
   ZAP-, Nuclei-, Metasploit-, Volatility-, John-, Hashcat-, Autopsy-, ExifTool-,
   Binwalk- and OpenSSL-style entries — runs from in-process Python code. These
   are built-in executors, not wrappers around those tools. Fidelity is therefore
   bounded by that implementation: memory triage recovers strings, headers and
   indicators rather than reconstructing kernel structures; disk analysis parses
   MBR/GPT and FAT12/16/32 (other filesystems are reported, not guessed); password
   audits use a bundled wordlist and mask recovered values; and Metasploit remains
   metadata search only. SearchSploit and Metasploit read their public indexes once
   and cache them locally. Nothing is simulated: a check that cannot observe evidence
   reports nothing.
4. **Active native checks are scope-bound.** DNS audit, AXFR, TLS cipher probing,
   HTTP method/CORS checks, content discovery and form inspection connect only to
   targets permitted by the lab policy. Content discovery uses a fixed path list
   and never downloads bodies; TLS probing intentionally disables certificate
   verification to assess lab endpoints. None of these tools prove exploitability.
5. **Terminal audit granularity.** The local emulator logs commands. In gateway
   mode the connection is audited, but raw PTY keystrokes are not parsed into
   per-command records.
6. **No MFA.** Multi-factor authentication is not implemented.
7. **No per-tool network egress allowlist.** The terminal network is internal, but
   the worker must reach lab targets; restrict it at the host firewall/network
   level to your authorized ranges.
8. **Rate limiting is in-memory** in the bundled deployment. Replace with a shared
   Redis-backed limiter for multi-replica API deployments.
9. **Reset delivery.** Without SMTP, reset tokens are exposed only in development
   mode; production must configure email or handle resets administratively.
10. **No built-in TLS.** Use a TLS-terminating proxy/load balancer.

## Reporting a vulnerability

Do not open a public issue for a vulnerability. Contact the maintainer or your
platform administrator privately with:

- affected version/commit,
- reproduction steps and impact,
- any proof-of-concept (do not include third-party data),
- suggested remediation if known.

Never test vulnerabilities against systems you do not own.
