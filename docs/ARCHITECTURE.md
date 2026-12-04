# SudoDesk architecture

## Overview

SudoDesk is a monorepo with a React single-page application, a FastAPI backend, a
separate Celery worker for tool execution, PostgreSQL for durable state, Redis for
queues/cache primitives and an optional isolated terminal gateway.

```text
┌──────────────────────────────┐
│ Browser                      │
│ React · TanStack Query       │
│ xterm.js · Zustand           │
└──────────────┬───────────────┘
               │ HTTPS (cookie session + CSRF header)
┌──────────────▼───────────────┐
│ Nginx edge                   │
│ SPA + /api proxy + WebSocket │
└───────┬──────────────┬───────┘
        │              │
┌───────▼──────┐  ┌────▼─────────────────────────┐
│ Frontend      │  │ FastAPI                      │
│ static assets │  │ auth · tools · jobs · reports│
└──────────────┘  │ crypto · files · terminal    │
                  │ admin · audit · rate limits  │
                  └───┬─────────┬───────────┬────┘
                      │         │           │
              ┌───────▼───┐ ┌───▼────┐ ┌────▼──────────────┐
              │PostgreSQL │ │ Redis  │ │ Terminal gateway  │
              │ jobs,     │ │ queue  │ │ signed token → PTY│
              │ reports,  │ │ + beat │ │ sandbox container │
              │ audit     │ └───┬────┘ └───────────────────┘
              └───────────┘     │
                          ┌─────▼──────────────┐
                          │ Celery worker      │
                          │ isolated tool image│
                          │ built-in executors │
                          └────────────────────┘
```

## Data flow: creating and running a job

1. The browser posts `POST /api/v1/jobs` with a tool ID and parameters. The session
   cookie authenticates the user and `X-CSRF-Token` is verified.
2. `normalize_params` validates every field against the tool's `ParamSpec`
   (types, allowlisted selections, hostname/URL syntax, port bounds, hash format,
   file ownership).
3. `evaluate_target` enforces the lab target policy: loopback/private ranges,
   lab suffixes or explicitly authorized hosts; DNS is resolved before execution
   and mixed public/private answers are blocked.
4. If authorization is required, the request must include
   `authorization_confirmed: true`.
5. A `Job` row is created with a UUID, status `queued`, owner, target, sanitized
   parameters and initial log. In Celery mode the job ID is dispatched to Redis.
6. The worker loads the job, marks it `running`, builds a fixed argv array and
   executes the tool through the native executor or `subprocess` with a timeout
   and output cap.
7. Results are sanitized and stored: `output_text`, structured `summary`,
   `findings`, duration and final status. Errors are recorded honestly.
8. The browser receives updates over `/api/v1/jobs/{id}/ws`; TanStack Query keeps
   polling as a fallback.
9. Reports are generated on demand from the stored result (PDF/JSON/CSV/HTML),
   written under `REPORT_DIR` and indexed in PostgreSQL.

## Trust boundaries

| Boundary | Control |
| --- | --- |
| Browser → API | Cookie session, per-mutation CSRF token, rate limits, input validation |
| API → worker | Queue job ID only; worker re-loads and validates state |
| Worker → target | Target policy checked before dispatch; fixed argv; timeouts |
| API → database | Parameterized SQLAlchemy queries; no raw SQL from users |
| API → filesystem | Reports re-authorized; uploads stored with generated names; path checks |
| API → terminal gateway | HMAC-signed, expiring token; per-user session ID |
| Terminal → host | No host mounts, no Docker socket, read-only container, tmpfs workspace, `cap_drop: ALL`, resource limits |

## Backend modules

| Path | Responsibility |
| --- | --- |
| `app/api/v1/` | HTTP + WebSocket endpoints |
| `app/api/deps.py` | Session authentication, CSRF, role guards |
| `app/core/` | Settings, database, logging, errors, rate limiting, crypto helpers |
| `app/models/` | SQLAlchemy models: users, tools, jobs, results, reports, favorites, sessions, audit |
| `app/schemas/` | Pydantic request/response contracts |
| `app/services/` | Business logic: jobs, targets, reports, dashboard, health, audit, seed |
| `app/execution/` | Execution context, fixed-argv builders, native tool executors |
| `app/tools/` | Registry definitions and parameter validation |
| `app/workers/` | Celery application and task entrypoints |
| `alembic/` | Schema migrations |

## Execution modes

- `inline` — jobs run in the request/worker thread immediately. Used by tests.
- `local` — jobs execute in an asyncio background task in the API process.
- `celery` — jobs are dispatched to the separate worker container (production
  Compose profile).

Every tool executor is built into the application code (standard library, `httpx`
and `cryptography`), so the API process and the worker run identical engines and no image needs any external security binary; every tool is a built-in Python executor.

## Frontend architecture

- `src/components/ui` — shadcn-style primitives (Radix + CVA).
- `src/components/layout` — sidebar, topbar, command palette, guards.
- `src/features/*` — route-level features: dashboard, tools, jobs, reports,
  terminal, crypto, settings, admin, docs.
- `src/lib/api.ts` — fetch client with CSRF and normalized errors.
- `src/lib/queries.ts` — all TanStack Query hooks.
- `src/store` — Zustand auth and UI state.
- Routes are lazily loaded; the shell handles loading and error boundaries.

## Database highlights

- UUID primary keys for users, jobs, reports, files and sessions.
- Job status/progress timestamps and duration.
- Findings stored with job results; reports reference jobs.
- Foreign keys with cascade where child records cannot outlive their parent.
- Audit log is append-only at the application level.
- Alembic migration `20261202_fed51a383675_initial_schema` is the baseline.

## Extension points

- Add tools in `app/tools/registry.py` + an executor in `app/execution/native/` + rebuild the worker image.
- Add report formats in `app/services/report_service.py`.
- Add API modules under `app/api/v1/` and include the router in `app/main.py`.
- Add UI features under `src/features/` and register a lazy route.
