# Log Analysis & Anomaly Detection System

A local, Oracle-backed log-processing pipeline. It accepts HTTP log events,
buffers them in Kafka, extracts Drain3 templates, detects anomalies with
Isolation Forest, asks local Ollama for incident explanations, and displays the
results through a Go API and React dashboard.

## Architecture

```text
HTTP producer -> Go ingestion -> Kafka -> Python processor -> Oracle Database Free
                                                    |                 |
                                             Ollama / Llama 3.2      Go dashboard API -> React dashboard
```

Prometheus collects service metrics and Grafana provides the supplied overview.
The supported deployment is the Docker Compose stack in this repository.
Ingestion resolves each API key to an organization. The processor persists the
trusted organization and key IDs from versioned Kafka events and keeps
detector and template state scoped to each organization and service. The Go
dashboard API checks the signed-in user's organization membership and
permissions for reads, analytics, and WebMorph composition.

## Prerequisites

- Docker Engine or Docker Desktop with Docker Compose

Local development and checks use Go 1.25.6+, Python 3.11+, and Node.js 22+.
The production dashboard image uses Node.js only during the React build.

## Start the application

Follow the [resource policy](docs/development/resource-management.md) to select
and verify the external Oracle volume before starting the canonical Compose
project. Follow its separate first-install procedure for a new deployment.
Keep the existing ignored `.env` and credentials for a retained database.

The first Oracle start takes several minutes. Oracle bootstraps the application
account, tablespace and grants. The one-shot `migrate` service then applies the
versioned SQL files in `db/migrations/`. Ingestion, dashboard and processor wait
for it to exit successfully. On an existing legacy volume, version 1 is recorded after
the runner verifies the legacy history marker and `logs` schema. See the
[Oracle migration guide](docs/database/migrations.md).

| Service | Address |
| --- | --- |
| Dashboard | http://localhost:3001 |
| Ingestion API | http://localhost:8080 |
| Grafana | http://localhost:3000 |
| Prometheus | http://localhost:9090 |

Oracle is bound only to `127.0.0.1:1521`; Ollama remains on host port `11435`.

## Send a log

```bash
curl -X POST http://localhost:8080/ingest \
  -H "Authorization: Bearer ${INGESTION_API_KEY:?Set the organization ingestion key}" \
  -H 'Content-Type: application/json' \
  -d '{"service":"checkout","level":"error","message":"database connection refused"}'
```

The Go API uses Oracle-backed users and sessions. Public registration is disabled
by default. See the [authentication guide](docs/api/authentication.md) for
provisioning with `make userctl`, login, and session management.

An authenticated user can create an organization, manage its memberships as
authorized and read logs at `GET /api/v1/organizations/{organization_id}/logs`.
See the [organization API](docs/api/organizations.md) and the
[fixed role-permission matrix](docs/api/rbac.md).

`/api/logs` has been permanently removed and returns 410 with
`LEGACY_ENDPOINT_REMOVED` for GET. Historical unassigned logs remain in
Oracle and are excluded by organization-scoped APIs. Owners and administrators
issue ingestion keys through the scoped API. The React dashboard requires the
frontend integration described in the [frontend contract](docs/development/frontend-contract.md)
and [OpenAPI specification](docs/api/openapi.yaml).

`GET /api/health` checks that the application account can query `logs`. It
returns HTTP 503 when Oracle or the schema is unavailable. The API checks
readiness before it starts listening.

Run the included demonstration with an issued test key in
`INGESTION_API_KEY` after the stack is healthy:

```bash
python3 scripts/demo.py
```

## Dashboard development

Start Oracle with the repository's Compose file and export the Oracle
application settings from the ignored `.env` file. Use a shell-compatible
`.env` when sourcing it.

```bash
docker compose up -d --no-build --wait --wait-timeout 240 oracle
make migrate-up
set -a
. ./.env
set +a
export AUTH_COOKIE_SECURE=false  # Local HTTP only
make api
```

In a second terminal, run `cd dashboard && npm ci && npm run dev`, then open
http://localhost:5173. Vite proxies `/api` to the Go API on port 3001. Set
`VITE_API_PROXY_TARGET` when starting Vite if the API listens elsewhere.

The API uses the existing `ORACLE_USER`, `ORACLE_APP_PASSWORD`,
`ORACLE_CONNECT_STRING`, `ORACLE_POOL_MIN`, and `ORACLE_POOL_MAX` settings.
Direct connections accept Oracle Easy Connect addresses such as
`localhost:1521/FREEPDB1` and full Oracle connect descriptors. A TNS alias can
be supplied as its resolved connect descriptor. The pure-Go
`github.com/sijms/go-ora/v3` driver uses password authentication for the
Oracle Free application account. It disables fast login because the pinned
Oracle Free image closes subsequent pooled connections when that feature is
enabled.

`ORACLE_POOL_MIN` sets the number of sessions opened at startup.
`ORACLE_POOL_MAX` bounds both open and idle sessions. Idle sessions are
retired after `ORACLE_IDLE_TIMEOUT` even if the pool falls below its initial
size. `ORACLE_IDLE_TIMEOUT`, `ORACLE_CONNECT_TIMEOUT`, and
`ORACLE_QUERY_TIMEOUT` accept Go durations and default to `60s`, `10s`,
and `10s`, respectively.

For a local production build, run `cd dashboard && npm ci && npm run build`
before starting the Go API from `backend/`. The API serves
`../dashboard/dist` by default. The runtime image sets `DASHBOARD_DIST_DIR`
to `/app/dist`. Frontend navigation URLs fall back to `index.html`. Missing
assets and unknown API routes return HTTP 404.

## Checks

```bash
cd backend && go test -race ./...
cd ../processing-service && python -m pytest -q
cd ../dashboard && npm ci && npm run lint && npm test && npm run build
cd .. && ORACLE_DATA_VOLUME=compose-validation docker compose config --quiet
python -m pytest tests/integration/test_docker_build.py
```

Run `make test-oracle` against an isolated, migrated test PDB to execute the
migration, authentication, organization/RBAC and dashboard repository suites.
The [Oracle migration guide](docs/database/migrations.md) lists the required
environment variables and individual commands.

Run `make migrate-status`, `make migrate-validate`, or `make migrate-version`
to inspect migration state. The [Oracle migration guide](docs/database/migrations.md)
includes the opt-in integration suite and recovery procedure.

`make up`, `make status`, `make test`, and `make lint` offer the same focused
development tasks. Set `DOCKER_CONTEXT=desktop-linux` with Make to select
Docker Desktop explicitly. CI verifies linting, tests, Dockerfile structure,
and image builds. A manual workflow dispatch runs the live Oracle suites.

## Repository contents

```text
.github/workflows/ci.yml       Essential validation workflow
dashboard/                     React UI and dashboard Dockerfile
db/init/01_schema.sh           Oracle account and tablespace bootstrap
db/migrations/                 Versioned application SQL
docs/api/                      Authentication, organization and RBAC contracts
docs/database/                 Oracle migration and verification guide
backend/                       Shared Go module
  cmd/api/                      Dashboard API and frontend server
  cmd/ingestion/                Ingestion service entry point
  cmd/migrate/                  Oracle migration CLI
  cmd/userctl/                  Local account provisioning CLI
  internal/                     Dashboard and ingestion implementation
monitoring/                    Prometheus and Grafana provisioning
processing-service/            Kafka-to-Oracle analysis service
scripts/demo.py                Ingestion demonstration
scripts/verify_oracle.py       Oracle persistence verifier
tests/integration/             Dockerfile structure test
docker-compose.yml             Supported local deployment
```

AWS, Kubernetes, release automation, contribution templates, and historical
architecture documents are retained locally but intentionally excluded from the
published repository. They are not supported deployment paths.

## License

Copyright (c) 2025 SR-SHREYAS

This project is licensed under the [MIT License](LICENSE).
