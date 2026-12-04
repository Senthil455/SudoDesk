# Installation

SudoDesk supports two paths:

1. **Local development** — SQLite + inline execution; no PostgreSQL/Redis required.
2. **Docker Compose** — PostgreSQL, Redis, Celery worker and beat scheduler,
   terminal gateway, frontend and Nginx edge.

## Prerequisites

| Component | Recommended |
| --- | --- |
| Python | 3.12+ (3.14 verified) |
| Node.js | 20+ (24 verified) and pnpm via `corepack enable` |
| PostgreSQL | 16 (Compose profile) |
| Redis | 7 (Compose profile) |
| Docker | Engine/Desktop with Compose v2 |

### Runtime dependencies

There are **no tool packages to install**. Every catalog tool runs in-process
using Python, `httpx` and `cryptography`, so nmap, exiftool, binwalk, ZAP, Nuclei,
Metasploit, SearchSploit, Volatility, John, Hashcat and OpenSSL are not required
on the API host or in the worker image. No extra system library is required on the worker; the base image already provides everything the executors need.

## Environment configuration

Copy the template and edit it:

```bash
cp .env.example .env
```

Generate secrets:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Minimum production values:

| Variable | Purpose |
| --- | --- |
| `SECRET_KEY` | Session/token signing; unique, random, at least 32 bytes |
| `POSTGRES_PASSWORD` | Database password (Compose) |
| `ENVIRONMENT` | `production` in real deployments |
| `DATABASE_URL` | `postgresql+asyncpg://...` or SQLite for development |
| `REDIS_URL` / `CELERY_*` | Queue endpoints |
| `EXECUTION_MODE` | `inline`, `local` or `celery` |
| `ALLOWED_ORIGINS` | Public frontend origin(s) |
| `FRONTEND_URL` | Used in password reset links |
| `SECURE_COOKIES` | `true` only behind HTTPS |
| `AUTHORIZED_TARGETS` | Comma-separated extra hosts/CIDRs you own |
| `TERMINAL_GATEWAY_SECRET` | Optional; set explicitly in production |
| `TERMINAL_GATEWAY_HEALTH_URL` | Optional; defaults to the gateway host on port 8082 |
| `BOOTSTRAP_ADMIN_*` | One-time first administrator |

Never commit `.env`. It is ignored by git.

## Local development (no Docker)

### 1. Backend

```bash
cd apps/api
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# Development defaults use SQLite. Create/upgrade the schema:
export DATABASE_URL="sqlite+aiosqlite:///./data/sudodesk.db"
alembic upgrade head
python -m app.cli init

uvicorn app.main:app --reload --port 8000
```

`python -m app.cli init` seeds categories/tools/configuration and creates the
bootstrap administrator only when the database has no users and the
`BOOTSTRAP_ADMIN_EMAIL` / `BOOTSTRAP_ADMIN_PASSWORD` pair is set.

Check:

```bash
curl http://127.0.0.1:8000/health
```

### 2. Workspace dependencies and both servers

The repository is a pnpm workspace with a Turborepo task graph. `apps/web/` and
`apps/api/` are workspace packages; the backend package only wraps the Python
commands so `turbo` can run both services together.

```bash
corepack enable            # provides the pnpm version pinned in package.json
pnpm install               # installs from the workspace pnpm-lock.yaml
pnpm dev                   # API on :8000, Vite on :5173 (Ctrl-C stops both)
```

Prefer `./scripts/dev.sh` to also apply migrations and seed the registry first.

Open `http://localhost:5173`. Vite proxies `/api` and `/health` to
`127.0.0.1:8000` (override with `VITE_PROXY_TARGET`).

Turborepo commands: `pnpm build`, `pnpm test`, `pnpm typecheck`, `pnpm clean`, and
`pnpm --filter <@sudodesk/api|@sudodesk/web> <script>` for a single package.

### 3. Register or create an administrator

With `ALLOW_REGISTRATION=true`, use `/register`. To promote/create an admin:

```bash
cd apps/api
python -m app.cli create-admin --email admin@example.com --name "Administrator"
```

The password is prompted and stored only as an Argon2id hash.

## Docker Compose deployment

```bash
cp .env.example .env
# edit SECRET_KEY, POSTGRES_PASSWORD, BOOTSTRAP_ADMIN_* and origins
docker compose up --build -d
docker compose ps
```

Open `http://localhost:8080` (change `HTTP_PORT` in `.env` to expose another port).

Startup order:

1. PostgreSQL and Redis become healthy.
2. The backend entrypoint runs `alembic upgrade head`, seeds the registry and
   bootstraps the first admin if configured.
3. The API reports healthy through `/api/v1/system/ping`.
4. The worker joins the Celery queue and builds its built-in executor capability list.
5. The beat scheduler enqueues the periodic worker heartbeat.
6. Frontend and Nginx come up; Nginx exposes the SPA and proxies `/api`.

### Health checks

```bash
curl http://localhost:8080/health
docker compose ps
docker compose logs -f backend
```

### Verify executors in the worker

Open **Admin → System** while signed in as an administrator and inspect
*Worker capabilities*, or:

```bash
docker compose exec worker python -c "from app.execution.native import EXECUTORS; print(len(EXECUTORS))"
```

All 57 built-in executors are bundled in the worker image, so no binary checks are needed. The two
advisory lookups (SearchSploit, Metasploit module search) download their public
index once and cache it under `data/advisory-index/`.

### Create an administrator after startup

```bash
docker compose exec backend python -m app.cli create-admin --email admin@example.com
```

### Persistent data

| Volume | Contents |
| --- | --- |
| `sudodesk_pgdata` | PostgreSQL data |
| `sudodesk_redisdata` | Redis append-only file |
| `sudodesk_sudodesk_data` | Uploads, reports, terminal workspaces |

Back up PostgreSQL and the `sudodesk_data` volume together so report files and
their database rows stay consistent.

### Updating

```bash
git pull
docker compose build
docker compose up -d
# backend entrypoint applies new Alembic migrations automatically
```

### Custom tool executors

Every catalog tool is a built-in Python executor; there are no external binaries to install. If you add a new tool, implement its executor in `apps/api/app/execution/native/` and rebuild the worker image. Do not add tool binaries to the API image.

## Optional terminal gateway

The gateway is included in the default Compose stack. The backend detects
`TERMINAL_GATEWAY_URL` and switches terminal sessions from the restricted local
emulator to the isolated PTY container.

For a non-Compose deployment, run the gateway image on an internal-only network,
point `TERMINAL_GATEWAY_URL` at `ws://<host>:8081`, ensure the backend can reach
that network, and set the same `TERMINAL_GATEWAY_SECRET` on both services. When
the variable is empty the backend derives the secret from `SECRET_KEY`; the
gateway container does the same only if given `SECRET_KEY`.

The gateway serves its HTTP health check on port `8082`. The backend probes
`http://<gateway-host>:8082/health` by default; set
`TERMINAL_GATEWAY_HEALTH_URL` if the gateway is reachable through a different
hostname, port or path. Compose sets this automatically.

## SMTP and password resets

Set `SMTP_*` values to deliver reset links. Without SMTP, reset tokens are only
returned when `ENVIRONMENT` is `development` and
`EXPOSE_RESET_TOKEN_IN_DEV=true`. Change the first administrator's password via
the settings page in that case.

## Running tests

```bash
pnpm test        # backend pytest + frontend Vitest through Turborepo
pnpm build       # frontend typecheck + production build
```

Backend tests use an isolated temporary SQLite database and inline execution.
They do not scan external hosts.

## Troubleshooting

| Issue | Resolution |
| --- | --- |
| `alembic` cannot connect | Check `DATABASE_URL`; ensure the database is running and reachable. |
| Compose refuses to start | `SECRET_KEY` and `POSTGRES_PASSWORD` are required by the manifest. |
| `permission denied` on `/data` | Ensure the mounted volume is writable by uid/gid `10001`. |
| Redis health check fails | Inspect `docker compose logs redis`; Redis must be on the internal `data` network. |
| Frontend shows API errors | Confirm the edge proxy routes `/api` and WebSocket upgrades. |
| Login redirects immediately | Cookies are blocked or the origin does not match `ALLOWED_ORIGINS` / `FRONTEND_URL`. |
| Reports missing after restart | Mount and preserve the `sudodesk_data` volume. |
| Terminal gateway unavailable | Check gateway logs, secret parity and that the backend is on the `terminal` network. |

## Limitations of this repository snapshot

- Docker Compose configuration was validated with `docker compose config`, but
  images were not built in the development environment because its Docker daemon
  was unavailable. Run `docker compose build` on a host with a running daemon.
- PostgreSQL and Redis were not exercised by the automated test suite (SQLite +
  inline mode are used).
- Per-execution container isolation is not implemented; the worker is a separate
  least-privilege container shared by jobs.
