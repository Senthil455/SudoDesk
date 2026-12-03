# Security policy

SudoDesk is a self-hosted security workbench. It contains powerful tooling and must
be deployed deliberately.

## Supported use

SudoDesk is for authorized security testing, defensive operations, education and
lab environments. You must own or hold explicit written authorization for every
target you assess. The platform enforces a lab target policy but cannot verify your
legal authorization.

## Reporting a vulnerability

Do not disclose vulnerabilities publicly. Report them privately to the maintainer
or the administrator operating your instance, including the affected version,
reproduction steps and impact. Do not test against third-party systems.

## Security model

| Layer | Controls |
| --- | --- |
| Identity | Argon2id hashes, strong-password policy, lockout, rate limits, session expiry |
| Session | HttpOnly SameSite=Lax cookie, hashed server-side token, per-session CSRF token |
| Authorization | Role guards, owner-scoped jobs/reports (404 on foreign resources) |
| Input | Pydantic + tool-specific validation, fixed argv arrays, no shell execution endpoint |
| Network policy | Loopback/private/lab suffixes or explicit `AUTHORIZED_TARGETS`; public targets blocked |
| Files | Size/type limits, generated names, quota, path containment, no executable serving |
| Reports | Generated from real results, re-authorized downloads, escaped HTML, CSV injection guard |
| Audit | Authentication, jobs, reports, terminal and admin actions recorded |
| Terminal | Per-user sandbox, HMAC token, no host mounts/socket, read-only container, resource limits |
| Containers | Separate API/worker/gateway/frontend, internal DB/Redis networks, capability drops |

## Required production configuration

1. Generate a unique `SECRET_KEY` (≥32 random bytes) and database password.
2. Serve over HTTPS and set `SECURE_COOKIES=true`.
3. Set `ENVIRONMENT=production` and `DEBUG=false`.
4. Restrict `ALLOWED_ORIGINS`/`FRONTEND_URL` to your real origin.
5. Scope `AUTHORIZED_TARGETS` to assets you own.
6. Do not publish PostgreSQL or Redis.
7. Never mount the Docker socket into any container.
8. Configure SMTP or an out-of-band reset process.
9. Remove bootstrap admin credentials after first login.
10. Restrict outbound network access from the worker to authorized lab ranges at
    the firewall level.

## Deliberate limitations

- The worker is a shared least-privilege container, not a per-execution VM.
- Privileged scan techniques (raw sockets, OS fingerprinting) are unavailable.
- Planned integrations (ZAP, Nuclei, Metasploit, Autopsy, Volatility, John,
  Hashcat, CyberChef) are not executable.
- Multi-factor authentication and SSO are not implemented.
- The in-memory rate limiter is per-process; use a shared limiter for multiple API
  replicas.
- The terminal gateway audits connections and the local emulator audits commands,
  but raw PTY keystrokes in gateway mode are not decomposed per command.
- No built-in TLS termination.

See [docs/SECURITY.md](docs/SECURITY.md) for the full control matrix and
deployment checklist.
