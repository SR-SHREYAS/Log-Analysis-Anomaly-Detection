# Development workstation resource policy

The development workstation runs Fedora 44 on an AMD Ryzen 7 with an RTX 3050,
16 GB physical RAM, 8 GiB zram swap, a 94 GB root partition, and a 156 GB home
partition. Use native Docker Engine in the default context. Keep Docker's
storage configuration and the Docker Desktop installation and virtual disk
intact.

## Preflight and limits

Run this preflight before substantial builds, Oracle operations, or live
verification, and repeat it afterward. Inspect actual running services each
time. Use Docker permission escalation when the socket is restricted.

```bash
df -h / /home
free -h
docker system df
docker ps
cat /proc/pressure/cpu
cat /proc/pressure/memory
cat /proc/pressure/io
```

- Warn below 15 GB free on root. Below 10 GB, obtain explicit approval before any additional storage-intensive operation.
- Warn below 3 GiB available RAM. Below 2 GiB or during sustained significant memory pressure, pause additional memory-intensive operations.
- Run at most one Oracle instance. Run compilation, Oracle initialization, and local model inference sequentially.
- Check whether existing images already contain the needed source. Build changed services individually with reused layers and bounded parallelism. Use `docker compose --parallel 1 build SERVICE` for the specific changed service, and run Go checks with `GOMAXPROCS=4` and `-p 2` or lower.
- Use bounded readiness, network and test timeouts. Preserve useful images and dependency caches. Put temporary binaries in a task-specific temporary directory and remove them after verification.
- If preflight blocks one operation, continue independent lightweight work and record the blocker in the checkpoint.

## Canonical development stack

The Compose project is `log-analysis-anomaly-detection`. Choose
`ORACLE_DATA_VOLUME` from the documented authoritative inventory. Leave the
existing ignored `.env` and its credentials in place. Set the non-secret volume
selection in the shell or local configuration after checking the checkpoint.

On the SpectoV workstation the selected volume is
`webmorph-build-verify_oracle_data`. The existing database credentials are held
in the local owner-only `.env.spectov-oracle` override. Use both ignored files
for each canonical command on this workstation:

```bash
dc() { docker compose --env-file .env --env-file .env.spectov-oracle "$@"; }
dc config --quiet
dc up -d --no-build --pull never --wait --wait-timeout 240 oracle
dc run --rm --no-deps migrate validate
dc run --rm --no-deps migrate up
dc up -d --no-build --pull never --wait --wait-timeout 120 dashboard ingestion-service processing-service
dc stop -t 60
```

```bash
export ORACLE_DATA_VOLUME=<selected-existing-volume>
docker volume inspect --format '{{.Name}}' "$ORACLE_DATA_VOLUME"
docker compose config --format json | jq -e --arg v "$ORACLE_DATA_VOLUME" '
  .volumes.oracle_data.external and .volumes.oracle_data.name == $v and
  any(.services.oracle.volumes[]; .source == "oracle_data" and .target == "/opt/oracle/oradata")'
docker ps --filter ancestor=0d714311690f --format '{{.Names}}'
docker compose create --no-build --pull never oracle
docker inspect --format '{{range .Mounts}}{{if eq .Destination "/opt/oracle/oradata"}}{{.Name}}{{end}}{{end}}' log-analysis-anomaly-detection-oracle-1
docker compose up -d --no-build --wait --wait-timeout 240 oracle
```

Compare the attached name with the selected name before starting Oracle and
confirm the running-instance check is empty. A missing volume is a Compose
error. Normal startup also refuses an uninitialized data directory. Start
services after validating the Oracle ledger and completing any pending
migrations. Start only the services needed for the session. Local Ollama is
optional.

```bash
docker compose run --rm --no-deps migrate validate
docker compose run --rm --no-deps migrate up
docker compose up -d --no-build dashboard
# After confirming Kafka compatibility with the selected Oracle data:
docker compose up -d --no-build ingestion-service processing-service
docker compose stop -t 60
```

Stop gracefully and retain canonical volumes. Remove only identified disposable
containers and networks created for the current verification.

Inspect existing Kafka and ZooKeeper metadata together. Compare the retained
broker partition ranges and processor group offsets with Oracle
`(kafka_topic, kafka_partition, kafka_offset)` for the selected database before
connecting ingestion or processing. A broker recreated with lower offsets can
collide with Oracle's idempotency keys. A group ahead of the selected database
can skip needed records. Preserve the old broker pair and seek explicit
reconciliation of any gap. When introducing a new stream, arrange a new topic
identity in both producer and processor before sending data. Keep historical
Oracle rows and the old topic intact. Grafana, Ollama and processor model data
may be reused when compatible. Preserve legacy model artifacts and use scoped
model paths for tenant-aware processing.

Set `KAFKA_LOG_TOPIC` consistently for ingestion and processing. The DLQ name
is the selected topic followed by `-dlq`. Set `KAFKA_PROCESSOR_GROUP` for the
processor. The SpectoV baseline uses `spectov-webmorph-v1` and
`sentinel-processor-webmorph-v1`. Keep the earlier `raw-logs` topic and
`sentinel-processor` group for recovery. Create the log and DLQ topics explicitly
on the existing broker before using a new baseline.

## Intentional fresh installation

Choose a new, project-specific external volume name only for a genuinely new
deployment. Confirm the name is unused and preflight passes. For a new checkout
without an environment file, copy `.env.example` to the ignored `.env` and set
the application and administrator passwords before starting. This workflow
allocates a multi-gigabyte Oracle database.

```bash
export ORACLE_DATA_VOLUME=log-analysis-anomaly-detection_oracle_fresh
docker volume inspect "$ORACLE_DATA_VOLUME"    # expected to fail for an unused name
docker volume create "$ORACLE_DATA_VOLUME"
ORACLE_FRESH_INSTALL=1 docker compose up -d --no-build --wait --wait-timeout 420 oracle
docker compose --parallel 1 build migrate
docker compose run --rm --no-deps migrate up
docker compose run --rm --no-deps migrate validate
```

Keep `ORACLE_FRESH_INSTALL` scoped to the initial command. Follow ordinary
startup for subsequent runs. If first boot is interrupted after Oracle creates
its initialization marker, preserve the new volume, inspect the bootstrap state
and recover with the configured application account and the existing migration
recovery procedure.

## Verification, interruption and cleanup

Use read-only evidence first. Inspect candidates sequentially with the compatible
retained image and application clients stopped. Query counts and metadata without
selecting secrets. Use the Go migration runner to validate checksums and apply
pending files to the selected database. Check version before and after and rerun
`up` to verify no-op behavior. Use uniquely named, disposable schemas inside the
same instance for rollback, failure and destructive test cases. Keep the
authoritative application schema out of those operations.

Record the branch and HEAD, decisions, containers and images, volumes, networks,
schemas, fixture IDs, temporary files, commands and outcomes in the backend
checkpoint. Clean up current-session test schemas, containers, networks and
temporary files on success and failure. If interrupted, read that inventory
first, recheck resource guardrails, and verify any surviving instance is safely
stopped before proceeding.

Protect Melento and customer onboarding, SQL practice, Beep assessment, Docker
Desktop, model checkpoints, source and uncommitted changes, credentials,
browsers, IDE configuration and caches, and agent history. Use explicit
project-scoped resource operations. Global Docker pruning, broad filesystem
cleanup, canonical `docker compose down -v`, and deletion of retained Oracle
volumes or recovery copies without explicit authorization are prohibited.
