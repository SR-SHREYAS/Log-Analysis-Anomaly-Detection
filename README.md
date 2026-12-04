# Log Analysis & Anomaly Detection System

A local, Oracle-backed log-processing pipeline. It accepts HTTP log events,
buffers them in Kafka, extracts Drain3 templates, detects anomalies with
Isolation Forest, asks local Ollama for incident explanations, and displays the
results through an Express API and React dashboard.

## Architecture

```text
HTTP producer -> Go ingestion -> Kafka -> Python processor -> Oracle Database Free
                                                    |                 |
                                             Ollama / Llama 3.2      Express API -> React dashboard
```

Prometheus collects service metrics and Grafana provides the supplied overview.
The supported deployment is the Docker Compose stack in this repository.

## Prerequisites

- Docker Desktop with the `desktop-linux` context
- Docker Compose

For local development and checks: Go 1.25+, Python 3.11+, and Node.js 22+.

## Start the application

```bash
cp .env.example .env
# Set secure values for ORACLE_DB_PASSWORD and ORACLE_APP_PASSWORD in .env.

docker --context desktop-linux compose up -d --build
docker --context desktop-linux compose exec ollama ollama pull llama3.2:1b
docker --context desktop-linux compose ps
```

The first Oracle start takes several minutes. The schema initializer at
`db/init/01_schema.sh` is idempotent and creates the restricted application
user, log table, replay-protection constraint, and dashboard index.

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
  -H 'Content-Type: application/json' \
  -d '{"service":"checkout","level":"error","message":"database connection refused"}'
```

The dashboard reads `GET /api/logs` from Express. This JSON contract is kept
stable while Express reads Oracle through `node-oracledb`.

Run the included end-to-end demonstration after the stack is healthy:

```bash
python3 scripts/demo.py
```

## Checks

```bash
cd backend && go test -race ./...
cd ../processing-service && python -m pytest -q
cd ../dashboard && npm ci && npm run lint && npm test && npm run build
cd .. && docker --context desktop-linux compose config --quiet
```

`make up`, `make status`, `make test`, and `make lint` offer the same focused
development tasks. CI verifies linting, tests, Dockerfile structure, and image
builds; it does not publish images or deploy infrastructure.

## Repository contents

```text
.github/workflows/ci.yml       Essential validation workflow
dashboard/                     React UI and Express Oracle API
db/init/01_schema.sh           Oracle initialization
backend/                       Go HTTP-to-Kafka service
  cmd/ingestion/                Service entry point
  internal/                     Ingestion implementation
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
