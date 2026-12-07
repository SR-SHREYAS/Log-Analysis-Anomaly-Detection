# Build 01 backend checkpoint

**Current status** Live acceptance passed on the canonical environment. Oracle is at 000015 and the backend is ready for frontend integration. The earlier recovery sections below record the prior blocked state.

Branch `feature/webmorph`, baseline `74e55ca` (organization-scoped authorization and tenant isolation). Recovery started with 65 modified or untracked files when counted individually. Preserve that working tree and every retained Oracle data source.

## Recovered implementation

| Module | Status on recovery | Evidence and next check |
| --- | --- | --- |
| Session auth and organization RBAC | Implemented and verified previously | Committed baseline, existing suites and final-regression migration log through 000010. Rerun affected routing and RBAC tests. |
| API key lifecycle | Implemented but incompletely verified | Management handlers, transaction code, and ingestion key repository are present. Read-only historical evidence confirms migration 000011 applied to the WebMorph verification volume. Verify lifecycle and cross-organization behavior through APIs. |
| Authenticated ingestion and tenant propagation | Implemented but incompletely verified | Go auth and Kafka envelope, Python processing, and migration 000012 exist. Verify the live chain and legacy handling. |
| Explorer, analytics, investigations and reporting | Implemented but incompletely verified | Scoped routes and repositories exist. Verify actual Oracle results and index compatibility. |
| Deterministic and optional Ollama intent | Implemented but incompletely verified | Interpreter and source tests exist. Verify scope and ambiguity through routes. |
| Component registry, ranking, grid and controls | Implemented and verified previously | Prior-session checkpoint reported targeted checks passed. Preserve the implementations and exercise API integration. |
| Compose and recompose | Partially implemented | Routes, handlers and startup wiring already exist. Review request-scoped permissions and selected log validation and test the production wiring. |
| Preferences and feedback | Implemented but incompletely verified | Scoped handlers and transactions exist with migrations 000013 and 000014. Verify revision updates and cross-request persistence. |
| Analytics indexes | Implemented but incompletely verified | Migration 000015 exists. Review Oracle query predicates and actual application. |

The runnable organization route groups already expose API key management, explorer and analytics, investigations and reports, and WebMorph intent, composition, components, preferences, feedback and reset. Ingestion uses its separate HTTP listener. Exact contracts are pending reconciliation with the actual DTOs.

## Storage baseline and migration evidence

Root free space 30 GiB, home free space 31 GiB, available RAM 6.3 GiB, swap used 2.5 GiB. CPU and memory pressure averages were zero. Docker reported 19 images (18.96 GB), seven stopped containers, 35 volumes (23.03 GB), and no build cache. The four stopped WebMorph project containers are Oracle, migrate, Kafka and ZooKeeper. No canonical Oracle volume exists. The Oracle image `0d714311690f` is local.

Preserved `webmorph-build-verify-migrate-1.log` records 000001–000012 APPLIED. Preserved final-regression log records 000001–000010 APPLIED. No preserved evidence yet verifies 000013–000015, current checksums, or authoritative data identity.

The five retained Oracle volumes and `oracle_data/organizations-verify` remain candidates. Canonical Kafka, ZooKeeper data and log volumes, and Ollama storage exist. Canonical Grafana and processing-model volumes were absent from the initial inventory. WebMorph verification Kafka and ZooKeeper volumes also remain. All existing resources are retained pending comparison. No resources have been created in this session.

## Resume

1. Compare candidate schemas sequentially with read-only queries and no application clients. Record unique data, migration ledgers and cleanup.
2. Resolve the external Oracle volume reference before normal startup. If records are ambiguous, continue application work and postpone database mutation.
3. Finish compose/recompose and backend verification, publish executable contracts, then run the established migration runner and bounded checks as permitted by the resource policy.

## Recovery milestones

- Oracle image and all six initialized data sources were identified using read-only mounts. The image digest matches the existing verification container. Candidate ledger and row comparisons are in progress. The default Compose project now requires an explicit external Oracle volume, verifies initialized storage at ordinary startup, and separates first provisioning. The real ignored environment file was left intact.
- Compose, recompose and intent now verify selected log IDs through organization-scoped Oracle reads. Recompose rejects an intent from a different organization before lookup. Explicit service names outside the 100 most active names are resolved with an exact scoped lookup. Adaptive reads occur after preferences. Layout validation checks placement configurations, and preference writes check permissions when accepting supplied component IDs.
- The resource policy is linked from the repository agent instructions. Documentation and verification are pending.

## Resumed execution

The eight-file interruption delta is preserved. The handler, preference
service, intent interpreter, composer and layout tests have implementation
changes pending executable verification. Compose and Make persistence changes
rendered with an explicit volume name. Infrastructure assertions still require
execution. Git remains on `feature/webmorph` at
`74e55ca6e4df62aa0f89097ba78b7ab0b38943a0`.

Read-only opening succeeded for the WebMorph and T05 recovery volumes (distinct
PDB DBIDs). The first aggregate inventory timed out after opening. Oracle
reported ORA-16005 for the final-regression and organizations-verification
volumes in read-only mode. No recovery or migrations were attempted against
those volumes. A network-less attempt produced ORA-00600 because the image
requires a private interface. The disposable inspection containers were
removed and Docker returned to zero running containers. The next attempt uses
individual bounded queries through the local Oracle image with no host ports or
application clients. The pre-existing canonical and verification networks are
retained. No volume or schema has been created.

Individual read-only checks inventoried the WebMorph volume, which is empty
in the application schema across users, sessions, organizations, memberships,
logs, keys and audit records. Its ledger contains 000001–000012 APPLIED. T05
recovery has the application user, but none of the application tables under
that owner. Check the remaining owners and candidate files before selecting
which development data to carry forward. The original authority question is
independent of the migration number. Inspection remained network-isolated from
application services and created no database volumes or schemas.

The frontend contract and OpenAPI now exist. The infrastructure validation
test asserts external persistence and authenticated ingestion's migration
dependency. Oracle lifecycle notes and API documents reflect the changes.
An opt-in Go integration suite provisions and cleans a single disposable
schema, exercises migrations, tenancy, key lifecycle, telemetry, and WebMorph
with real Oracle storage, and does not assume the authoritative schema is a
test fixture. Targeted Go checks are in progress.

Targeted Go run passed for `internal/webmorph`, `internal/handler`,
`internal/service`, `internal/router`, `internal/database/migration` and
`cmd/api`. The new opt-in Oracle test compiles and remains pending against a
live instance. Added explicit route-level session/CSRF/permission coverage and
strict duplicate-field rejection for optional Ollama suggestions. Final Go
regression and race verification will run sequentially.

Automatic approval review rejected the proposed normal-open candidate
comparison because Oracle crash recovery can modify the retained datafiles.
No normal-open command ran. Read-only filesystem metadata shows that the
organizations-verification named volume has no FREEPDB1 datafiles and the
prior-compose volume has no SENTINEL_DATA datafile. The bind recovery has a
full FREEPDB1 file set and distinct metadata from the T05 named copy. Final
regression has a complete application tablespace but reports ORA-16005.
Those two sources remain relevant to the authority decision. No candidate is
being used for development migrations while that decision remains unresolved.

The complete Go unit and race suites each passed 213 test/subtest entries
across 13 test-bearing packages, with five opt-in Oracle tests skipped. Go
formatting, vet and independent builds for api, ingestion and migrate passed.
The stopped WebMorph migration container's 12 packaged SQL files match the
working-tree files byte for byte by SHA-256. The 13–15 files passed runner
discovery and parsing in Go tests. Canonical Kafka storage contains
`raw-logs-0` and committed-offset partitions. The verification Kafka volume
has no stored partitions. Their offset state is not interchangeable. OpenAPI
route/registry validation found 54 operation mappings and all 19 component IDs.

## Final disposition and live verification blocker

All requested application modules have an implementation in the working tree.
The compose/recompose recovery, selected-log and service scoping, layout
configuration validation, changeable preferences, strict optional-provider
decoding and dynamic routes passed the applicable local checks. Existing
authentication, authorization, registry, ranking, workflow, API key, ingestion
and Python processing work was preserved. Live API and end-to-end behavior
remain unverified. The handoff contract can guide frontend development, and the
backend is pending live acceptance before frontend integration readiness.

| Retained data source | Classification | Evidence |
| --- | --- | --- |
| `webmorph-build-verify_oracle_data` (4.536 GB) | KEEP, verification baseline and candidate | Read-only inventory showed 000001–000012 APPLIED and zero users, sessions, organizations, memberships, logs, keys and audit events. The earlier migration image has matching source checksums. |
| `sentinel-final-regression_oracle_data` (4.381 GB) | KEEP, retention uncertain | Full application tablespace and preserved ledger through 000010. Read-only open returned ORA-16005, so unique rows could not be ruled out. |
| `sentinel-organizations-verify_oracle_data` (3.416 GB) | KEEP, retention uncertain | Contains container and seed files, with no FREEPDB1 files in the examined volume. Read-only open returned ORA-16005. Its recovery value is unresolved. |
| `sentinel-t05-prior-compose-data` (4.358 GB) | KEEP, recovery evidence | Contains PDB system files and older catalog evidence. No SENTINEL_DATA file was found. Records in other tablespaces and recovery value remain unverified. |
| `sentinel-t05-recovery-data` (4.596 GB) | KEEP, recovery evidence | Read-only PDB opened with the application user present. Expected application tables were absent for that owner. Preserve while the recovery chain is evaluated. |
| `oracle_data/organizations-verify` (previously approximately 4.2 GB) | KEEP, recovery evidence | Full PDB file set. File metadata differs from the T05 named copy. The bind was inspected read-only for metadata, and its catalog/data are unverified. |

Authority is unresolved. No existing source is approved for deletion or selected
by default. Opening existing datafiles in read-only database mode required
a writable mount for Oracle's runtime control-file activity. SQL inventory
queries did not write application rows. SQL shutdown in two inventories
exceeded its bounded window, so the disposable containers were stopped and
removed. A writable recovery open was rejected by automatic approval review
before execution. The risk is that Oracle can modify retained files during
crash recovery. Obtain explicit authorization for that recovery, or have the
owner establish the authoritative candidate, before any migration.

Before and after this recovery, the only directly inspected versioned ledger
remained at 000012 on the empty WebMorph candidate. No migration was applied.
Migration 000015's three indexes match the distinct scoped service, anomaly
and trace predicates and leave uniqueness constraints intact in the SQL.
Their creation, validity and performance still require the live checks.

The canonical Kafka partition `raw-logs-0` reached checkpoint 20. The last
`sentinel-processor` commit in its stored consumer-offset partition is 20.
The WebMorph verification Kafka volume has no stored topic partitions.
Comparing the committed next offset with the chosen Oracle data is required.
Continuing from the existing commit would skip the preceding records against
the empty WebMorph schema. Replacing the broker with the empty verification
storage could restart at offsets already used in another Oracle candidate.
Kafka, ZooKeeper and both broker histories were retained.

## Completed checks and infrastructure

| Check | Result |
| --- | --- |
| Targeted Go package tests | Six packages passed |
| `gofmt -l .` and `go vet -p 2 ./...` | Passed |
| `GOMAXPROCS=4 go test -p 2 -count=1 -timeout 90s ./...` | 213 passing tests/subtests, five Oracle suites skipped |
| `GOMAXPROCS=4 go test -race -p 2 -count=1 -timeout 120s ./...` | 213 passing tests/subtests, same five suites skipped |
| `go build -p 2 -o <temporary-directory>/ ./cmd/api ./cmd/ingestion ./cmd/migrate` | All three binaries built |
| `python -m pytest -p no:cacheprovider -q test_processor.py` | 33 passed using the retained processor image and byte-identical working-tree source copies. Two earlier harness attempts failed during test imports before the working pytest mount was assembled. |
| `python -m pytest -p no:cacheprovider -q tests/integration/test_docker_build.py` | 19 passed |
| `python -m openapi_spec_validator docs/api/openapi.yaml` | Passed. Additional checks matched 54 runnable method/path pairs, 19 registry component IDs and contract links. |
| `docker compose config --quiet` and deliberate absent selection/volume trials | Explicit selection rendered correctly. Missing selection failed interpolation. A configured but nonexistent external volume failed at `docker compose create` without creating it. |
| Migration artifact SHA-256 comparison | All files through 000012 matched the stopped migration container artifact. Go migration tests discovered and parsed all 15 files. |
| `git diff --check`, untracked whitespace, credential-pattern and artifact scan | Passed |

The live tests for migrations, authentication, organizations and RBAC,
dashboard repository, and WebMorph remain blocked by Oracle authority.
Mandatory live results for ingestion through Kafka, cross-tenant persistence,
real analytics, three objectives, device recomposition, and persistent
feedback must still be recorded. The isolated WebMorph suite is present and
compiles. The canonical stack and Oracle bootstrap smoke were not run.

The existing Oracle image `0d714311690f`, stopped migration image
`95136532e8ba`, Python processor image `7d415467101f`, Kafka image
`06e5d17d6c51` and Alpine image `bc21487101ae` were reused. Disposable
inspection, Kafka decoder, and processor-test containers were removed. The
original four stopped WebMorph verification containers remain. No Docker
image was built or downloaded. No permanent volume, network, or temporary
Oracle schema was created. Processor tests used container tmpfs. Both existing
Compose networks and all persistent volumes remain. Grafana and scoped model
volumes were absent from the canonical inventory. Test dependencies, generated
test output, SQL inspection scripts and three temporary binaries were confined
to session-owned paths under `/tmp`.

## Exact continuation

1. Run the preflight in [resource-management.md](resource-management.md). Resolve
   the two incomplete recovery candidates and establish the authoritative
   Oracle volume. Export `ORACLE_DATA_VOLUME` to the confirmed name. Validate
   the external volume and attachment using that policy's inspection commands.
2. Start only Oracle in the canonical project. Use the existing credential
   configuration. Rebuild the migration service when its SQL inputs differ
   from the installed image, and execute these commands against the confirmed
   database. Follow the failure procedure before attempting any repair.

   ```bash
   docker compose up -d --no-build --wait --wait-timeout 240 oracle
   docker compose --parallel 1 build migrate
   docker compose run --rm --no-deps migrate status
   docker compose run --rm --no-deps migrate version
   docker compose run --rm --no-deps migrate validate
   docker compose run --rm --no-deps migrate up
   docker compose run --rm --no-deps migrate version
   docker compose run --rm --no-deps migrate validate
   docker compose run --rm --no-deps migrate up
   ```

3. Run the integration suites described in the
   [migration guide](../database/migrations.md) using isolated schemas and a
   bounded timeout. In particular, set the existing test admin variables and
   run:

   ```bash
   cd backend
   RUN_ORACLE_WEBMORPH_INTEGRATION=1 GOMAXPROCS=4 go test -p 2 -count=1 -timeout 5m \
     -run '^TestOracleWebmorph$' ./internal/database/migration
   ```

4. Reconcile Kafka checkpoint 20 and the processor group's next offset with
   the chosen Oracle data before starting ingestion or processing. Run one
   bounded canonical smoke through real HTTP, Kafka and Oracle. Use the
   [frontend contract](frontend-contract.md) and [OpenAPI](../api/openapi.yaml)
   for exact routes and payloads. Clean up test-only fixtures and stop with
   `docker compose stop -t 60`. Record any remaining retention decisions.

Final post-cleanup measurements were 30 GiB free on root, 30 GiB free on home,
7.2 GiB available RAM, and 3.6 GiB swap used. Docker was back at 19 images
(18.96 GB), seven stopped containers, zero running containers, and 35 volumes
(23.03 GB). The 162 MiB session temporary directory and separately named
temporary scripts were removed. The final unstaged review shows 32 modified
tracked paths and 50 untracked paths, including preserved work. The branch and
HEAD did not change. No commit or push was performed.

## Live acceptance resumed

The owner explicitly selected `webmorph-build-verify_oracle_data` as the
development and demonstration database. The local ignored environment now
selects it. All other Oracle candidates remain untouched. Preflight showed
30 GiB free on both root and home, 7.2 GiB available RAM and 3.6 GiB swap used.
Oracle starts alone pending ledger validation. Kafka consumers remain paused.

Oracle opened the selected database. The first migration status attempt
returned ORA-28000. Local Oracle administration confirmed a timed account
lock, and a non-printing comparison showed the selected volume's preserved
app credential differs from the existing default environment. The recovery
uses the preserved configuration in a separate ignored owner-only dotenv file
and an account unlock, with no password reset. Earlier defaults are retained.

Selected Oracle ledger moved from 000012 to 000015 through the Go migration
runner. Both validations succeeded and the second up produced no migration
entries. Oracle catalog checks returned both WebMorph tables, all three valid
analytics indexes, and zero persisted `raw-logs` Kafka coordinates. The five
isolated live suites are running sequentially before broker acceptance.

All five live Oracle suites passed sequentially on the selected instance.
The migration, authentication, organization, and WebMorph suites used
temporary schemas. The dashboard repository suite performed scoped reads.
The authentication and organization suites intentionally exercised their
fault and rollback cases. Those expected injected errors passed.

Live broker inspection found `raw-logs-0` starting at offset 0 and ending at
20. The existing group still commits 20, with no active members. A direct
partition read classified all 20 records as legacy. The selected Oracle
schema has zero matching coordinates. The old topic, group and broker volumes
were retained. The canonical environment selects `spectov-webmorph-v1`,
`spectov-webmorph-v1-dlq`, and group `sentinel-processor-webmorph-v1`.
Verification uses a separate stream and group within the same broker.
Canonical backend images were refreshed from existing runtime layers, and the
rebuilt migration image validated the live ledger.

The canonical smoke passed with three version 1 Kafka events across two
organizations and matching persisted Oracle metadata. HTTP checks exercised
login and sessions, role resolution, key creation and revocation, tenant
override rejection, foreign and legacy-unassigned exclusion, log search,
actual totals/errors/rate, three distinct objectives and layouts, navigation
and controls, desktop/mobile recomposition, foreign selected-log rejection,
and viewer restrictions. Positive and negative feedback raised and lowered
the measured placement priority. Preferences and feedback survived a real
dashboard container restart. A revoked key returned HTTP 401. Local Ollama
was idle throughout. The original Kafka ledger was verified before the
smoke. The smoke application containers and verification resources are
being cleaned up.

Cleanup verified zero temporary acceptance users, organizations, and logs and
zero isolated test schemas. Both temporary Kafka topics are absent, and the
broker reported the temporary consumer group absent. The three smoke
application containers were removed. Oracle, Kafka and ZooKeeper stopped
gracefully. The canonical model volume and the broker images' two attached
configuration mounts are retained. All five historic Oracle sources, the
recovery directory, Kafka history, original topic and original consumer
offsets are retained. No Oracle database or Oracle volume was created.

Post-change verification passed targeted Go race checks for configuration,
Kafka, routing and services. The ingestion command compiled. The processor
suite passed 33 tests, and the Compose/Docker infrastructure suite passed
19. The previous full unit and race suites and the API contract checks carry
forward for unchanged code. There are no remaining live acceptance blockers.

Post-cleanup preflight measured 30 GiB free on root, 30 GiB free on home,
7.9 GiB available RAM and 3.6 GiB swap used. Docker had zero running
containers, 19 images (18.26 GB), 38 volumes (23.14 GB), and 619.5 MB of
retained build cache. The temporary session directory and binaries were
removed. Branch `feature/webmorph` remains at `74e55ca` with 32 modified
tracked paths and 50 untracked paths, including the existing implementation.
