# SudoDesk API

Base URL: `/api/v1`. Interactive OpenAPI docs are served at `/docs` (for example
`http://localhost:8000/docs` in development, `http://localhost:8080/docs` behind
the Compose edge proxy).

## Authentication model

- Login creates a server-side session and sets an HttpOnly, SameSite=Lax cookie.
- Every authenticated response from `/auth/me` and `/auth/login` includes a
  `csrf_token`. Send it as `X-CSRF-Token` on **all non-GET requests**.
- Sessions expire (24h by default, 7 days with `remember`) and can be revoked.
- Failed logins are rate limited and lock the account after repeated failures.
- API responses are `no-store` and carry request IDs and security headers.

### Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/auth/setup-status` | Whether setup/registration is open (public) |
| POST | `/auth/register` | Create a standard user (public) |
| POST | `/auth/login` | Create a session (public) |
| GET | `/auth/me` | Current user, CSRF token, permissions, preferences |
| POST | `/auth/logout` | Revoke the current session |
| POST | `/auth/forgot-password` | Issue a reset token/link (public) |
| POST | `/auth/reset-password` | Consume a reset token (public) |
| POST | `/auth/change-password` | Change password; revokes other sessions |
| GET | `/auth/sessions` | List active sessions |
| DELETE | `/auth/sessions/{id}` | Revoke another session |
| PATCH | `/auth/profile` | Update full name |
| PUT | `/auth/preferences` | Replace user preferences JSON |

### Tools

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/tools` | List tools; filters: `category`, `search`, `status` (`available`, `unavailable`, `planned`, `disabled`), `available`, `favorites` |
| GET | `/tools/categories` | Categories with tool/available counts |
| GET | `/tools/{tool_id}` | Full tool definition (parameters, docs, availability) |
| GET | `/tools/{tool_id}/status` | Fresh availability probe |
| GET | `/favorites` | Favorite tools |
| POST | `/favorites` | Body `{ "tool_id": "nmap" }` |
| DELETE | `/favorites/{tool_id}` | Remove favorite |

### Jobs

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/jobs` | Create/execute a job |
| GET | `/jobs` | List own jobs; `status`, `tool_id`, `search`, `all_users` (admin) |
| GET | `/jobs/{job_id}` | Job detail with output, summary and findings |
| POST | `/jobs/{job_id}/cancel` | Request cancellation (finished jobs return 409) |
| GET | `/jobs/{job_id}/logs` | Log entries; `after` sequence for incremental reads |
| WS | `/jobs/{job_id}/ws` | Authenticated live updates until completion |

Create body:

```json
{
  "tool_id": "nmap",
  "params": { "target": "192.168.1.10", "profile": "common" },
  "authorization_confirmed": true,
  "authorization_reference": "TICKET-123"
}
```

(`tool_id` values are the built-in executor IDs from the registry, e.g. `nmap`,
`whatweb`, `exiftool`, `openssl`, `cyberchef`; there are 61 tools, all built-in.)

Jobs are owner-scoped. Invalid parameters return 422 with the validation message;
blocked targets return 422 citing the lab policy; disabled tools return 422.

### Reports

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/reports` | List own reports; filters: `search`, `format`; `all_users` for admins |
| POST | `/reports` | Generate from a finished owned job |
| GET | `/reports/{id}` | Report metadata |
| GET | `/reports/{id}/download` | Authorized file download |
| DELETE | `/reports/{id}` | Delete record and file |

Body: `{ "job_id": "<uuid>", "title": "Lab assessment", "format": "pdf" }`
Formats: `pdf`, `json`, `csv`, `html`.

### Dashboard and health

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/dashboard/overview` | Stats, recent jobs, favorites, categories, activity, system |
| GET | `/dashboard/activity` | Recent jobs |
| GET | `/dashboard/system-status` | Dependency health |
| GET | `/system/health` | Same system status (authenticated) |
| GET | `/health` (root) | Liveness + dependency summary (public) |
| GET | `/system/ping` | Lightweight DB probe for health checks |

### Cryptography

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/crypto/algorithms` | Supported operations and hashes |
| POST | `/crypto/encode` | Base64/URL/hex/HTML encode or decode |
| POST | `/crypto/hash` | MD5/SHA-1/SHA-256/SHA-512 digest |
| POST | `/crypto/identify-hash` | Heuristic hash format candidates |
| POST | `/crypto/password-strength` | Entropy/policy assessment (never stored) |
| POST | `/crypto/certificate` | Parse a PEM X.509 certificate |

### Files

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/files` | List owned uploaded files |
| POST | `/files` | Multipart upload (`file`); quota and type checks |
| DELETE | `/files/{id}` | Delete an owned upload |

### Terminal

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/terminal/sessions` | Create a session (max 3 active) |
| GET | `/terminal/sessions` | List sessions |
| DELETE | `/terminal/sessions/{id}` | Close a session |
| WS | `/terminal/sessions/{id}/ws` | Cookie-authenticated terminal stream |

### Administration (admin role required)

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/admin/stats` | Platform counts |
| GET | `/admin/users` | Paginated users; `search`, `role` |
| PATCH | `/admin/users/{id}` | `role`, `is_active`, `full_name` |
| GET | `/admin/tools` | All tools with availability |
| PATCH | `/admin/tools/{id}` | `enabled`, `notes` |
| GET | `/admin/system` | Services, resources, worker capabilities |
| GET | `/admin/audit` | Paginated audit log; `search`, `action`, `status` |
| GET | `/admin/config` | Editable system configuration |
| PUT | `/admin/config/{key}` | Update a configuration value |

## Errors

```json
{
  "detail": "Human-readable message",
  "error": { "code": "validation_error", "message": "Human-readable message" }
}
```

| Status | Meaning |
| --- | --- |
| 400 | Invalid reset token / bad current password |
| 401 | Not authenticated or expired session |
| 403 | CSRF failure, disabled account or insufficient role |
| 404 | Resource not found or not owned by the caller |
| 409 | Conflict (job not cancellable, duplicate favorite) |
| 422 | Validation or target-policy rejection |
| 423 | Account temporarily locked |
| 429 | Rate limit exceeded (`Retry-After`) |
| 500 | Unexpected server error (details are not leaked) |

## Example session (curl)

```bash
BASE=http://localhost:8000/api/v1
curl -c cookies.txt -X POST $BASE/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"admin@example.com","password":"…"}'
CSRF=$(curl -s -b cookies.txt $BASE/auth/me | jq -r .csrf_token)
curl -b cookies.txt -H "X-CSRF-Token: $CSRF" $BASE/tools
```
