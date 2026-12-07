# Oracle database migrations

`db/init/01_schema.sh` provisions the Oracle application account, the
`SENTINEL_DATA` tablespace, quota and grants. `db/migrations/` contains
application schema changes. The Go CLI lives in `backend/cmd/migrate`, with
configuration in `backend/internal/config` and implementation in
`backend/internal/database/migration`.

## Files and SQL format

Name files `NNNNNN_descriptive_name.sql`. Use exactly six digits and a version
from 1 to 999999. The name starts with a lowercase ASCII letter, can use digits,
and uses single underscores to separate words. Names are limited to 100
characters. Versions are unique and run in ascending numeric order. Gaps are
allowed. A pending version below the highest applied version fails validation.

Files are UTF-8 and must contain at least one statement. End **every** statement
with a slash on its own line, optionally indented. Send Oracle SQL without a
trailing semicolon. The parser recognizes ordinary single-quoted string
literals, double-quoted identifiers, doubled quotes, line comments (`--`) and
block comments (`/* ... */`). A slash-only line within a quoted value or a
block comment is part of that value or comment. Semicolons in quoted values
and comments are allowed.

Supported statement types are `CREATE TABLE`, `CREATE [UNIQUE] INDEX`,
`CREATE SEQUENCE`, `ALTER TABLE`, `ALTER INDEX`, `ALTER SEQUENCE`, `INSERT INTO`,
`UPDATE`, `DELETE FROM` and `MERGE INTO`. Each delimited statement is submitted
individually for Oracle to validate and execute. PL/SQL, Oracle `q'...'` and
`nq'...'` quoting, SQL*Plus directives, explicit transaction commands, bind
variables in migration files, substitution variables and database-link syntax
are unsupported. See the initial migration for a two-statement example.

The runner hashes the original file bytes with SHA-256, including comments and
line endings. It validates all discovered SQL files before executing any
pending migration. Applied names and hashes are immutable. Restore the original
file from the release artifact if it is missing or changed. The original
version 1 file is also required before establishing a fresh or legacy baseline.

## History in Oracle

The runner owns `SENTINEL_SCHEMA_MIGRATIONS` in the application schema.

| Column | Physical Oracle type | Constraints and values |
| --- | --- | --- |
| `VERSION` | `NUMBER(6,0)` | `NOT NULL`, primary key `SENTINEL_MIGRATION_PK`, `VERSION > 0` |
| `NAME` | `VARCHAR2(100 CHAR)` | `NOT NULL`, case-sensitive pattern `^[a-z][a-z0-9]*(_[a-z0-9]+)*$` |
| `CHECKSUM` | `VARCHAR2(64 CHAR)` | `NOT NULL`, case-sensitive pattern `^[0-9a-f]{64}$` |
| `STATUS` | `VARCHAR2(8 CHAR)` | `NOT NULL`, restricted to `APPLYING`, `APPLIED` or `FAILED` |
| `STARTED_AT` | `TIMESTAMP(6) WITH TIME ZONE` | `NOT NULL`, written in UTC |
| `APPLIED_AT` | `TIMESTAMP(6) WITH TIME ZONE` | UTC and required for `APPLIED`. Null for all other states |
| `EXECUTION_MS` | `NUMBER(19,0)` | Nullable and non-negative. Null for `APPLYING` and for the reconciled legacy baseline |

There are no column defaults. Committed `APPLYING` is written before the first
statement. The runner records elapsed milliseconds when it writes `APPLIED` or
`FAILED`. A `FAILED` row has no application timestamp.

## Fresh initialization and legacy reconciliation

Compose waits until the application user can connect to Oracle and see the
bootstrap grant on `SYS.DBMS_LOCK`. The one-shot `migrate` container creates
history and runs `000001_initial_logs.sql` to create `logs`, the primary and
Kafka-coordinate uniqueness constraints, the anomaly check and the existing
descending index. The runner then applies versions 2 and 3 for the
[authentication tables](../api/authentication.md). Existing versioned schemas
apply the pending versions in order and preserve log data. The dashboard,
processor and ingestion service wait for the runner to exit successfully.
Ingestion also depends on Kafka health.

The current release schema version is `000015`.

| Version | Change |
| --- | --- |
| `000004` | Add organizations with a unique normalized slug, creator FK and lifecycle checks |
| `000005` | Add the role and permission catalogs and their grant table |
| `000006` | Seed four fixed roles, 19 permissions and their [grants](../api/rbac.md) |
| `000007` | Add memberships, organization/user uniqueness and lookup indexes |
| `000008` | Add organization audit events, JSON metadata validation and listing/denial indexes |
| `000009` | Add nullable `LOGS.ORGANIZATION_ID`, its FK and `LOGS_ORG_NEWEST_IX` |
| `000010` | Add `MEMBERSHIPS_ACTIVE_OWNER_UK` to prevent duplicate active owners |
| `000011` | Add API key metadata, hash-only secret persistence and organization lookups |
| `000012` | Add versioned log event metadata, the organization/key FK and scoped event idempotency |
| `000013` | Add revisioned user and organization WebMorph preferences |
| `000014` | Add bounded feedback counters per user, organization, intent and component |
| `000015` | Index scoped service, anomaly and trace predicates followed by event timestamp |

Version `000009` leaves existing rows unassigned and leaves the existing
Kafka-coordinate uniqueness constraint intact. The processor assigns trusted
organization and API key IDs for authenticated v1 events. Recognized legacy
events remain unassigned. Organization-scoped reads exclude unassigned rows.
See the [organization schemas and contracts](../api/organizations.md).

When the runner finds legacy history, it checks the original
`VERSION VARCHAR2(100 CHAR)` primary key and
`APPLIED_AT TIMESTAMP(6) WITH TIME ZONE DEFAULT SYSTIMESTAMP NOT NULL`. It then
requires the `001_initial_logs` marker and verifies the real `logs` columns,
defaults, nullability, keys, check constraints and descending index in Oracle's
catalog. A schema mismatch or missing marker prevents reconciliation.

After verification it renames the original history table to
`SENTINEL_SCHEMA_MIGRATIONS_LEGACY` and creates the versioned history table.
It keeps all legacy rows. Only the known `001_initial_logs` marker is mapped
to version 1. The new row uses the original timestamp in UTC for both start
and completion and leaves duration null. A rerun after the archive rename or
the creation of empty versioned history checks the schema again and resumes.
Reconciliation leaves the existing `logs` object and rows in place.

## Commands and configuration

| Compose workflow | CLI | Result |
| --- | --- | --- |
| `make migrate-up` | `migrate up` | Validate and apply pending files. A no-op exits successfully |
| `make migrate-status` | `migrate status` | List version, name and `APPLIED`, `PENDING`, `FAILED` or `INTERRUPTED` |
| `make migrate-validate` | `migrate validate` | Validate files and history, including a pending legacy baseline |
| `make migrate-version` | `migrate version` | Print the highest successfully applied six-digit version, or `uninitialized` before the first versioned record |
| | `migrate --help` | Print usage |

The Make targets run the one-shot Compose service with the chosen command and
fail if the CLI exits nonzero. The CLI exits 0 for success, 1 for operational or
validation errors, and 2 for invalid usage. `status` can report damaged or
blocked history states. Use `validate` to enforce integrity. On a legacy schema
that still needs reconciliation, `status` lists version 1 as pending and
`version` reports `uninitialized`. The three read-only commands leave both
history and application tables untouched, including on a fresh schema.

For local development, follow the [volume selection and startup procedure](../development/resource-management.md),
build the migration image when its inputs change and run `make migrate-up`.
To run outside Docker, export the existing
`ORACLE_USER`, `ORACLE_APP_PASSWORD` and `ORACLE_CONNECT_STRING` settings, then
run `go run ./cmd/migrate up` from `backend/`. The driver keeps the existing
fast-login workaround and uses one dedicated session per CLI invocation.

| Variable | Default | Purpose |
| --- | --- | --- |
| `MIGRATIONS_DIR` | `../db/migrations` from `backend/`, `/app/migrations` in Compose | Directory containing the release's SQL files |
| `MIGRATION_LOCK_TIMEOUT` | `30s` | Positive Go duration up to `32766s` |
| `MIGRATION_STATEMENT_TIMEOUT` | `60s` | Positive Go duration for each migration statement and each history operation or preflight phase |

`ORACLE_CONNECT_TIMEOUT` bounds session establishment. The driver socket timeout
allows at least the configured lock wait and statement timeout.

## Deployment and privileges

Use the application schema owner with `CREATE SESSION`, `CREATE TABLE`, quota
on `SENTINEL_DATA`, and a direct `GRANT EXECUTE ON SYS.DBMS_LOCK`. The Compose
bootstrap provides these grants and retains the existing `CREATE SEQUENCE` and
`CREATE PROCEDURE` grants. `CREATE SEQUENCE` is needed for migrations that
create sequences. Run the bootstrap or provision the grants before migrating
an existing deployment. The migration service uses the existing application
credentials. Oracle administrator credentials are needed only for provisioning.

Deploy with the SQL files bundled into the release image. Pause existing
dashboard and processor instances during schema changes, take a recoverable
backup, run the release's `migrate validate` and `migrate up` on the target PDB,
and start the matching application services after the migration succeeds.
Compose dependency conditions gate service startup. Manage already running
instances as part of the rollout.

The runner reserves Oracle user lock ID `602717125`. It uses
`SYS.DBMS_LOCK.REQUEST` with `release_on_commit => FALSE` and an exclusive lock
for `up`, or a shared lock for read-only commands. Reserve this numeric ID
across deployments sharing the PDB. Runners can also serialize across
application schemas there. The same physical session holds
the lock and performs all migration work. It is released explicitly at exit
and Oracle releases it on session termination. A runner that cannot acquire the
lock exits before writing anything.
[Oracle DBMS_LOCK reference](https://docs.oracle.com/en/database/oracle/oracle-database/26/arpls/DBMS_LOCK.html)

## Failed or interrupted migrations

Oracle DDL can implicitly commit and can leave partially applied schema
changes. The runner commits statements individually. It stops at the first
error and reports the migration version, statement number, source line and
Oracle error code when available. The runner attempts to persist `FAILED`.
If the session disappears or the history write fails, `APPLYING` can remain.
Once the execution lock is available, `status` reports that state as
`INTERRUPTED`. Both states block further `up` and `validate` runs.

1. Pause automated rollouts and application writes. Check `migrate status` and
   retain the exact release SQL and error output. A DBA can acquire the same
   exclusive Oracle advisory lock on a dedicated session during recovery.
2. Review the affected version's statements in order. Inspect Oracle's actual
   schema and data to establish which effects committed. Take a backup of the
   current recovery state.
3. Restore a verified pre-migration backup that includes the matching history,
   or use a DBA-reviewed repair plan. For a repair that completes the migration,
   verify every intended change against the immutable file and its SHA-256.
   In a controlled transaction, back up the history row and update only that
   version and checksum from `FAILED` or `APPLYING` to `APPLIED`, with
   `APPLIED_AT` set to UTC. Check exactly one row changed and record the repair
   in the deployment audit. Keep `EXECUTION_MS` null if the duration is unknown.
4. Release the recovery lock and run `migrate validate`, then `migrate up`.
   Check API and processor readiness before resuming traffic.

## Adding and testing a migration

Choose an unused version above the latest released version. Write the SQL
using the documented delimiters and test the release on a fresh database and
an isolated copy of the expected existing schema. Review object and data
changes before publishing. Follow-up fixes use a new version.

Use a compatible Oracle instance with the repository bootstrap applied. The
migration, authentication, organization and WebMorph suites provision and clean
up randomly named schemas using `MIGRATION_TEST_SYS_PASSWORD`. The dashboard
repository suite uses the already migrated application schema and verifies
that an unmatched organization returns zero rows. Export
`ORACLE_CONNECT_STRING`, `ORACLE_USER`, `ORACLE_APP_PASSWORD` and
`MIGRATION_TEST_SYS_PASSWORD` for the test PDB before running
`make test-oracle` from the repository root. Install
`processing-service/requirements.txt` in the Python interpreter used for
the migration suite's processor compatibility check.

```bash
cd backend
# Optionally export MIGRATION_TEST_PYTHON to select the Python interpreter.
RUN_ORACLE_MIGRATION_INTEGRATION=1 go test -count=1 -v \
  -run '^TestOracleMigrations$' ./internal/database/migration
RUN_ORACLE_AUTH_INTEGRATION=1 go test -count=1 -v \
  -run '^TestOracleAuthentication$' ./internal/database/migration
RUN_ORACLE_ORGANIZATIONS_INTEGRATION=1 go test -count=1 -v \
  -run '^TestOracleOrganizations$' ./internal/database/migration
RUN_ORACLE_WEBMORPH_INTEGRATION=1 go test -count=1 -v \
  -run '^TestOracleWebmorph$' ./internal/database/migration
RUN_ORACLE_INTEGRATION=1 go test -count=1 -v \
  -run '^TestDashboardRepositoryLiveOracle$' ./internal/repository
```
