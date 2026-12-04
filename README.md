# SudoDesk

**One Desk. Every Security Tool.**

SudoDesk is a browser-based cybersecurity workspace that brings authorized
network scanning, web assessment, forensics, cryptography, password analysis,
reporting and an isolated terminal into one application.

It is intended for **legitimate security education, defensive security, lab work
and authorized penetration testing**. Every active network tool is gated by a
server-side target policy, and every job, report and terminal action is recorded.

> Only test systems you own or are explicitly authorized to assess. Unauthorized
> access is illegal.

---

## Status

| Area | State |
| --- | --- |
| Backend API (FastAPI, 54 documented v1 operations + OpenAPI/Redoc/health) | Working, 124 automated tests passing (backend) / 4 (frontend) |
| Frontend (React/Vite, 20+ pages) | Working, builds cleanly, 4 tests passing |
| Authentication, RBAC, CSRF, rate limits | Working |
| Tool registry and availability reporting | Working (61 tools; all 61 built-in native engines — no OS security binaries required) |
| Job execution, logs, live WebSocket updates | Working |
| Reports (PDF, JSON, CSV, HTML) | Working |
| Browser terminal | Working via restricted emulator; optional isolated PTY gateway included |
| Admin console (users, tools, system, audit, config) | Working |
| Docker Compose stack | Written; images were **not built** in this environment because the Docker daemon was unavailable |

## Main features

- **Real dashboard** — statistics, activity chart, system health and tool
  availability come from live backend endpoints.
- **Tool registry** — 61 tools across 8 categories, each with a typed parameter
  schema, availability status, documentation and per-tool workspace.
- **Validated execution** — fixed argv arrays, allowlisted parameters, lab target
  policy, output limits, cancellation, timestamps and stored results.
- **Live job telemetry** — authenticated WebSocket updates with polling fallback.
- **Forensics and crypto utilities** — file analysis/hashing, metadata extraction,
  secret scanning, archive/SQLite/Office/PDF triage, email and log analysis,
  IOC extraction, SSH/CSR/chain inspection, encoding, hashing, hash identification,
  passphrase assessment and X.509
  inspection.
- **Reports** — generated from stored jobs only, with branding, findings and
  recommendations; PDF/JSON/CSV/HTML downloads are owner-authorized.
- **Browser terminal** — xterm.js, multiple sessions, per-user isolation, expiry,
  idle timeout and command auditing (local emulator or gateway mode).
- **Administration** — user roles/activation, tool enablement, resource and service
  monitoring, editable system configuration and an append-only audit log.
- **Security by default** — Argon2id passwords, HttpOnly session cookies, CSRF
  tokens on mutations, login lockout, rate limiting, security headers and strict
  CSP/container defaults.

## Screenshots

No screenshots are committed with this repository. To review the interface, run
the stack locally (see below) and open `http://localhost:5173`; the deployment
guide is in [docs/INSTALLATION.md](docs/INSTALLATION.md).

## Technology stack

**Frontend:** React 18, TypeScript 5.6, Vite 5, Tailwind CSS 3.4, shadcn-style
Radix primitives, Lucide, React Router 6, TanStack Query 5, Zustand 5, xterm.js,
Recharts.
**Backend:** Python 3.12+, FastAPI, Pydantic 2, SQLAlchemy 2 (async), Alembic,
PostgreSQL, Redis, Celery, WebSockets.
**Infrastructure:** Docker, Docker Compose, Nginx, isolated worker and terminal
gateway images.
**Testing:** Pytest/HTTPX (backend), Vitest/Testing Library (frontend).

Dependencies are pinned in `apps/api/requirements.txt` and
`apps/web/package.json`.

## Architecture

```text
Browser (React + TanStack Query)
        │  HTTPS + cookie session + CSRF header
        ▼
Nginx ──► FastAPI API ──► PostgreSQL
             │      └──► Redis ──► Celery worker + beat (isolated tool image)
             │                          └── stored job results
             ├──► WebSocket: job logs + terminal
             └──► Terminal gateway (optional, signed token, PTY sandbox)
```

Detailed data flow and trust boundaries: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Project structure

```text
sudodesk/
├── apps/
│   ├── web/                  React SPA, UI system, tests, nginx image
│   └── api/                  FastAPI app, models, services, execution, tests
│       ├── app/api/v1/       Auth, tools, jobs, reports, crypto, files, terminal, admin
│       ├── app/execution/    Native executors and fixed-argv command builders
│       ├── app/tools/        Tool registry and parameter validation
│       ├── app/workers/      Celery app and tasks
│       ├── alembic/          Database migrations
│       └── tests/            Python test suite
├── packages/
│   └── typescript-config/    Shared tsconfig bases consumed by apps/web
├── infrastructure/           Docker worker image + Nginx edge configuration
├── tool-containers/          Isolated terminal gateway image
├── docs/                     Architecture, API, installation, user guide, security
├── scripts/                  Local development helpers
├── .github/workflows/        CI: pnpm install, typecheck, build, tests
├── package.json              Workspace scripts (pnpm + Turborepo)
├── pnpm-workspace.yaml
├── turbo.json
├── docker-compose.yml
├── .env.example
└── SECURITY.md
```

## Prerequisites

- Python 3.12+ (3.14 verified locally)
- Node.js 20+ and pnpm (via `corepack enable`; version pinned in `package.json`)
- PostgreSQL 16 and Redis 7 for the Docker/Celery profile
- Docker Desktop / Engine + Compose v2 for the containerized profile
- No host Docker socket is required by any service

SQLite works for local development and tests; PostgreSQL is required for the full
production-like stack.

## Quick start (development)

The repository is a **pnpm workspace orchestrated by Turborepo**. The Python API
lives in `apps/api/` and the React app in `apps/web/`; both are workspace packages.

```bash
corepack enable                      # provides pnpm (pinned in package.json)
pnpm install                         # installs workspace dependencies

# 1. Python environment (one-time)
cd apps/api
python -m venv .venv
# Windows: .venv\Scripts\activate    Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
cd ..

# 2. Database schema and registry
pnpm db:migrate                      # alembic upgrade head
pnpm db:init                         # seeds registry; bootstraps admin if configured

# 3. Both apps (Turborepo runs them in parallel)
pnpm dev                             # API :8000 and UI :5173
```

Useful workspace commands: `pnpm build` (frontend typecheck + production build),
`pnpm test` (backend pytest + frontend Vitest), `pnpm clean`, and
`pnpm --filter @sudodesk/api <script>` to target one package.

Environment defaults use SQLite at `apps/api/data/sudodesk.db` and inline
execution, so Redis and PostgreSQL are optional for this path. See
[docs/INSTALLATION.md](docs/INSTALLATION.md) for environment variables and admin
creation.

## Running with Docker

```bash
cp .env.example .env
# Set SECRET_KEY and POSTGRES_PASSWORD in .env at minimum.
# Optionally set BOOTSTRAP_ADMIN_EMAIL / BOOTSTRAP_ADMIN_PASSWORD for first start.
docker compose up --build -d
# Open http://localhost:8080
```

The stack provides PostgreSQL, Redis, the API, a Celery worker with a dedicated
beat scheduler, the terminal gateway, the frontend and an Nginx edge proxy. PostgreSQL and Redis are not
published. The full guide, including health checks and post-start admin creation,
is in [docs/INSTALLATION.md](docs/INSTALLATION.md).

## Database migrations

```bash
cd apps/api
alembic upgrade head                 # apply
alembic revision --autogenerate -m "change"
alembic downgrade -1
```

Production containers run `alembic upgrade head` from `apps/api/entrypoint.sh`
before serving traffic. Automatic table creation is refused in production.

## Creating the first administrator

Either set `BOOTSTRAP_ADMIN_EMAIL` and `BOOTSTRAP_ADMIN_PASSWORD` (strong password)
before the first `python -m app.cli init`, or run:

```bash
cd apps/api
python -m app.cli create-admin --email admin@example.com --name "Administrator"
```

You will be prompted for the password. Never pass secrets on the command line in
shared environments.

## Adding new tools

1. Add a `ToolDefinition` to `apps/api/app/tools/registry.py` with typed parameters.
2. Implement an executor in `apps/api/app/execution/native/` using the standard
   library, `httpx` or `cryptography` — no operating-system package.
3. Add tests for parameter rejection and target policy.
4. Enable the tool through the admin console once it is genuinely available.

Every one of the 61 catalog entries ships a **built-in engine**, so nothing
depends on nmap, exiftool, ZAP, Volatility, hashcat or any other OS package being
installed. Tools run identically on Linux, macOS and Windows (and inside the
worker image) because the analysis is plain Python plus `httpx`/`cryptography`.
Two advisory lookups (SearchSploit, Metasploit module search) read the official
public indexes once and cache them locally. The registry, dashboard and admin
console expose available, unavailable, planned and disabled counts, and the
registry can be filtered by status. SudoDesk never fabricates scan results.

Network access is still required for tools that inspect a target (DNS, HTTP, TLS,
port scans) and for the first advisory-index download.

## Testing

```bash
pnpm test                            # backend pytest + frontend Vitest via turbo
pnpm build                           # frontend typecheck + production build
pnpm --filter @sudodesk/api test  # backend only
pnpm --filter @sudodesk/web test # frontend only
```

Backend tests cover authentication, authorization, validation, target policy,
job lifecycle, report generation, uploads and terminal sessions. Frontend tests
cover formatting helpers and honest tool availability rendering. Tests never scan
external systems.

## Troubleshooting

| Symptom | Cause / action |
| --- | --- |
| `Unable to reach the SudoDesk API` | Backend not running, or the Vite proxy target is wrong. Start uvicorn on `:8000`. |
| Login succeeds then redirects back | Cookies blocked, or the UI and API served on different origins without the proxy. Serve both through the same origin. |
| `Missing or invalid CSRF token` | A client called a mutating endpoint without the token from `/api/v1/auth/me`. |
| Health shows Redis unavailable | Redis is not running; set `EXECUTION_MODE=inline` for development or start Redis. |
| Tool shows `unavailable` | Only possible if the catalog row was disabled by an administrator; every tool ships a built-in engine. |
| Traceroute shows no hops | Hop discovery needs Linux ICMP error-queue support; the tool still reports TCP reachability. |
| Advisory lookup fails | The first SearchSploit/Metasploit search needs outbound HTTPS to fetch and cache the public index. |
| Terminal is disabled | An administrator disabled it, or the session cap/expiry was reached. |
| Docker build cannot connect | Ensure the Docker daemon is running; Compose config alone can be checked with `docker compose config`. |

## Security considerations

Read [SECURITY.md](SECURITY.md) before deploying. Key points: use TLS and
`SECURE_COOKIES=true`; set unique secrets; keep PostgreSQL/Redis internal; replace
default lab targets; run behind the provided Nginx; review every tool's
authorization requirements; and understand that the bundled worker is a separate
container, not a per-tool VM.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Installation](docs/INSTALLATION.md)
- [API reference](docs/API.md)
- [User guide](docs/USER_GUIDE.md)
- [Security model](docs/SECURITY.md)
- [Tool containers](tool-containers/README.md)

## License

Apache-2.0. See [LICENSE](LICENSE).
