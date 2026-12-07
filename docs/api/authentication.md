# Dashboard API authentication

The Go dashboard API stores users and sessions in Oracle. Public registration
defaults to disabled. Provision local users with `userctl`, then use the
`/api/v1/auth` endpoints to sign in and manage sessions.

## Oracle schema

Apply [versioned migrations](../database/migrations.md) before starting the API.
Migration `000002_create_users.sql` adds `USERS` and
`000003_create_sessions.sql` adds `SESSIONS`. These migrations preserve the
existing log table, its data, and migration 000001.

| Table | Column | Oracle type | Nullability |
| --- | --- | --- | --- |
| USERS | USER_ID | RAW(16) | NOT NULL |
| USERS | EMAIL | VARCHAR2(254 CHAR) | NOT NULL |
| USERS | PASSWORD_HASH | VARCHAR2(512 CHAR) | NOT NULL |
| USERS | DISPLAY_NAME | VARCHAR2(100 CHAR) | NOT NULL |
| USERS | STATUS | VARCHAR2(16 CHAR) | NOT NULL |
| USERS | CREATED_AT, UPDATED_AT | TIMESTAMP(6) WITH TIME ZONE | NOT NULL |
| USERS | LAST_LOGIN_AT | TIMESTAMP(6) WITH TIME ZONE | Nullable |
| SESSIONS | SESSION_ID, USER_ID | RAW(16) | NOT NULL |
| SESSIONS | TOKEN_HASH | RAW(32) | NOT NULL |
| SESSIONS | CREATED_AT, EXPIRES_AT, LAST_SEEN_AT | TIMESTAMP(6) WITH TIME ZONE | NOT NULL |
| SESSIONS | REVOKED_AT | TIMESTAMP(6) WITH TIME ZONE | Nullable |

`USERS` has a primary key on `USER_ID` and a unique normalized `EMAIL`.
Checks require a 16-byte ID, lowercase trimmed email of at most 254 bytes, and
an account status of `ACTIVE`, `SUSPENDED` or `DISABLED`. Update time cannot
precede creation, and the optional last login falls between creation and update.

`SESSIONS` has a primary key on `SESSION_ID`, a foreign key to `USERS.USER_ID`,
and a unique `TOKEN_HASH`. Checks require a 16-byte session ID and a 32-byte
digest. Expiration follows creation, last-seen falls within that interval,
and revocation, when set, is at or after last-seen. Indexes cover user-scoped
queries on `(USER_ID, CREATED_AT DESC, SESSION_ID DESC)` and expiration
maintenance on `(EXPIRES_AT)`. There are no column defaults.

User and session identifiers are independently generated random UUID v4 values.
Oracle writes timestamps in UTC with microsecond precision. JSON uses UTC
RFC3339 timestamps with fractional precision when present.

## Passwords and sessions

Passwords accept 12–128 Unicode characters and at most 512 UTF-8 bytes.
Whitespace is preserved. Emails are trimmed and lowercased without removing
dots or aliases. Display names are trimmed, contain 1–100 Unicode characters,
and reject control characters within the resulting name.

The Argon2id PHC string records version 19, 65,536 KiB of memory, three
iterations, parallelism one, a random 16-byte salt, and a 32-byte key.
Verification compares derived keys in constant time and can replace an older,
supported hash at login. It rejects malformed hashes or parameters exceeding
65,536 KiB, three iterations or four lanes. A precomputed dummy hash gives
missing and inactive accounts comparable cryptographic work. Two derivations
can run concurrently by default. The configurable range is one to eight,
which bounds active Argon2 memory to 128 MiB by default or 512 MiB at the
maximum, plus Go runtime overhead. Waiting for a slot respects cancellation.
An Argon2 derivation that has started runs to completion.

Every successful login creates a fresh session and updates `LAST_LOGIN_AT`
in one transaction. The API generates a 32-byte random secret, encodes it as
unpadded URL-safe Base64, and stores the SHA-256 digest of the original bytes.
The cookie carries the encoded secret. Authentication reads the session and
current account status from Oracle. Expired or revoked sessions and inactive
accounts fail authentication. A session has a fixed expiration, 168 hours by
default. Qualifying requests update last-seen at most once every five minutes
by default, including across API instances. After a last-seen update attempt,
the API rechecks the session and account before authorizing the request.

`sentinel_session` is host-only with `Path=/`, `HttpOnly`, `SameSite=Lax`, and
`Secure` enabled by default in Go. Login sets `Max-Age` and `Expires` using the
remaining session lifetime at HTTP cookie precision. Logging out, revoking the current session, or presenting an
invalid session clears the cookie using the same attributes. Oracle failures
return 503 and preserve the cookie so valid sessions can recover. Store
authentication only in the browser cookie.

Logout-all revokes every unrevoked session for that account. A later successful
login creates a new session. Targeted revocation is idempotent when repeated
from a valid session. Expired and revoked database rows remain until an
operator removes them under a retention policy. The application does not
schedule background cleanup.

## HTTP endpoints

Every path in this table starts with `/api/v1/auth`. Protected requests use
the session cookie. POST and DELETE require a trusted `Origin` or `Referer`.
Register and login require `Content-Type: application/json` and accept at
most 8 KiB of JSON. Request objects require every documented field and reject
unknown or duplicate fields, malformed text, and trailing JSON.

| Method and path | Session | Success |
| --- | --- | --- |
| POST `/register` | Public with registration enabled | 201 public user, no session created |
| POST `/login` | Public | 200 public user and session cookie |
| GET `/me` | Required | 200 public user |
| POST `/logout` | Required | 204 with an empty body, current session revoked and cookie cleared |
| POST `/logout-all` | Required | 204 with an empty body, all account sessions revoked and cookie cleared |
| GET `/sessions` | Required | 200 with active sessions for the current user |
| DELETE `/sessions/:id` | Required | 204 with an empty body, owned session revoked |

Register sends an email, password and display name. Login sends only the
email and password.

```json
{
  "email": "user@example.com",
  "password": "a long example password",
  "display_name": "Example User"
}
```

A successful registration returns the public user below. Successful login
and `/me` use the same keys. `last_login_at` is a timestamp after a successful
login.

```json
{
  "user_id": "aef37041-12ef-46b3-8e29-55a609722a85",
  "email": "user@example.com",
  "display_name": "Example User",
  "status": "ACTIVE",
  "created_at": "2026-12-05T10:00:00.123456Z",
  "updated_at": "2026-12-05T10:00:00.123456Z",
  "last_login_at": null
}
```

Session listings include only unexpired, unrevoked sessions, ordered by
creation time descending with session ID descending as the tie-breaker.
An empty result uses `{"sessions":[]}`.

```json
{
  "sessions": [
    {
      "session_id": "5fd37e18-b3d9-4e72-8653-e28c655fd602",
      "created_at": "2026-12-05T10:00:00Z",
      "expires_at": "2026-12-12T10:00:00Z",
      "last_seen_at": "2026-12-05T10:05:00Z",
      "current": true
    }
  ]
}
```

A malformed session UUID returns 400. Unknown and foreign session IDs
both return 404. Revoking the current session clears its cookie.

```json
{
  "error": {
    "code": "INVALID_CREDENTIALS",
    "message": "Invalid email or password."
  }
}
```

| Status | Codes |
| --- | --- |
| 400 | VALIDATION_ERROR |
| 401 | UNAUTHENTICATED, INVALID_CREDENTIALS |
| 403 | FORBIDDEN, REGISTRATION_DISABLED, CSRF_VALIDATION_FAILED |
| 404 | NOT_FOUND |
| 409 | EMAIL_ALREADY_EXISTS |
| 429 | RATE_LIMITED |
| 500 | INTERNAL_ERROR |
| 503 | SERVICE_UNAVAILABLE |

Failed login uses the same 401 response for missing accounts, invalid
passwords, and inactive accounts. Oracle enforces email uniqueness and
resolves concurrent duplicate registration attempts. Structured event logs
report operations and outcomes without account identifiers or credentials.

## Origins and rate limits

The API compares the normalized scheme, hostname, and port of `Origin` and
`Referer` with `AUTH_ALLOWED_ORIGINS`. Either header can be used. When both
are present, they must agree. Null origins, malformed or repeated headers,
and unsafe requests missing both headers return 403. The allowlist only
accepts explicit HTTP(S) origins. The API ignores forwarded and Host headers
when deciding which origins to trust. Use a same-origin reverse proxy on
HTTPS deployments. Vite uses its existing same-origin `/api` proxy.

Login permits 10 attempts per minute per transport IP and five per minute
per normalized email. Public registration permits five attempts per ten
minutes per transport IP. Failed credentials count. Rejected attempts do not
extend the fixed window. The limiter ignores forwarded IP headers, and a
reverse proxy will therefore share an IP bucket across its requests. Each
of the three limiters holds up to 10,000 live keys. At capacity, new keys
receive 429 until an entry expires. Rate-limited responses include a
`Retry-After` delay in seconds. Use a shared limiter or upstream enforcement
before horizontally scaling the API. The built-in limits apply to a single
API replica and its counters reset when that replica restarts.

| Variable | Go default |
| --- | --- |
| AUTH_REGISTRATION_ENABLED | false |
| AUTH_SESSION_TTL | 168h |
| AUTH_COOKIE_SECURE | true |
| AUTH_ALLOWED_ORIGINS | http://localhost:3001,http://localhost:5173 |
| AUTH_SESSION_TOUCH_INTERVAL | 5m |
| AUTH_HASH_MAX_CONCURRENCY | 2 |
| AUTH_LOGIN_IP_ATTEMPTS / AUTH_LOGIN_IP_WINDOW | 10 / 1m |
| AUTH_LOGIN_ACCOUNT_ATTEMPTS / AUTH_LOGIN_ACCOUNT_WINDOW | 5 / 1m |
| AUTH_REGISTRATION_IP_ATTEMPTS / AUTH_REGISTRATION_IP_WINDOW | 5 / 10m |

Durations use Go duration syntax. The session TTL has a 1 µs minimum for
Oracle precision. Set explicit HTTPS origins and keep secure cookies for
HTTPS deployments. Local Compose binds the dashboard to loopback and
explicitly sets `AUTH_COOKIE_SECURE=false` for HTTP. For a host-run Go API
behind Vite, export `AUTH_COOKIE_SECURE=false` and use the default trusted
origin `http://localhost:5173` when opening Vite. Use the same browser
hostname throughout a session. These settings apply to the dashboard API.
Ingestion and migrations retain their separate configuration.

## Provision a local user

Start Oracle and run `make migrate-up`. Export `ORACLE_USER`,
`ORACLE_APP_PASSWORD`, and `ORACLE_CONNECT_STRING` for the application schema.
Run from the repository root.

```bash
make userctl
backend/bin/userctl create --email user@example.com --display-name "Example User"
```

The terminal password prompt hides input. Local automation can explicitly
select stdin and redirect a protected file containing a single password line.

```bash
backend/bin/userctl create --email user@example.com --display-name "Example User" \
  --password-stdin < "$PASSWORD_FILE"
```

Provisioning uses the same validation and hashing as registration and works
while public registration is disabled. The new user has `ACTIVE` status.
The CLI returns 2 for usage errors and 1 for validation, duplicate accounts,
or operational failures.

## Verify locally

HTTP clients and automated tests send the origin explicitly. For a test login
with a protected JSON file, use the following commands on the loopback stack.

```bash
umask 077
cookie_jar=$(mktemp)
curl --fail-with-body -c "$cookie_jar" \
  -H 'Origin: http://localhost:3001' -H 'Content-Type: application/json' \
  --data-binary "@$LOGIN_JSON_FILE" http://localhost:3001/api/v1/auth/login
curl --fail-with-body -b "$cookie_jar" http://localhost:3001/api/v1/auth/me
curl --fail-with-body -b "$cookie_jar" -c "$cookie_jar" -X POST \
  -H 'Origin: http://localhost:3001' http://localhost:3001/api/v1/auth/logout
rm -f "$cookie_jar"
```

The live suite creates and removes randomly named schemas. Use an isolated
Oracle PDB with the repository bootstrap applied. Export `ORACLE_CONNECT_STRING`
and `MIGRATION_TEST_SYS_PASSWORD` for that PDB.

```bash
cd backend
RUN_ORACLE_AUTH_INTEGRATION=1 go test -count=1 -v \
  -run '^TestOracleAuthentication$' ./internal/database/migration
```

## Organization access

Use the session cookie with the [organization API](organizations.md). Access
is based on the current organization membership and its [role](rbac.md).
Organization writes recheck the actor account and session under Oracle locks.
Read requests already authorized can complete after a concurrent revocation.

`GET /api/health` remains public. `/api/logs` is permanently removed and a
GET returns 410 with `LEGACY_ENDPOINT_REMOVED`. Historical and newly ingested
logs remain unassigned and are excluded from organization-scoped reads. The
current React dashboard requires authentication and organization integration.
API-key authentication and tenant-aware ingestion are not implemented.
