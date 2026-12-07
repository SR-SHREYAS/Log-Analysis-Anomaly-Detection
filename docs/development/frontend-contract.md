# Build 01 frontend integration contract

The Go dashboard API serves port 3001 in local Compose. The React development
proxy forwards `/api` to that listener. The separate ingestion API serves port
8080 and is intended for producers. The [OpenAPI document](../api/openapi.yaml)
defines request and response field types, enums and nullability. Provisioning
and detailed account and membership lifecycle rules are in the
[authentication guide](../api/authentication.md),
[organization guide](../api/organizations.md), and [RBAC matrix](../api/rbac.md).

## Session and organization

Use same-origin requests with the HTTP-only `sentinel_session` cookie. Login
sets the cookie and returns the public user. Registration, where enabled,
creates an account and requires a separate login. Unsafe browser methods
require a trusted `Origin` or `Referer`. When both are present they must agree.
Auth and organization request bodies use UTF-8 JSON with a limit of 8 KiB.
Send the declared fields only. Empty 204 responses have no JSON body.

| Method and path | Input | Success |
| --- | --- | --- |
| POST `/api/v1/auth/register` | `email`, `password`, `display_name` | 201 public user |
| POST `/api/v1/auth/login` | `email`, `password` | 200 public user, session cookie |
| GET `/api/v1/auth/me` | Cookie | 200 public user |
| GET `/api/v1/auth/sessions` | Cookie | 200 `{sessions: Session[]}` |
| POST `/api/v1/auth/logout` | Cookie | 204, revokes current session |
| POST `/api/v1/auth/logout-all` | Cookie | 204, revokes all caller sessions |
| DELETE `/api/v1/auth/sessions/{id}` | Session UUID | 204 |
| GET `/api/v1/organizations` | Cookie | 200 `{organizations: Organization[]}` |
| POST `/api/v1/organizations` | `name`, `slug` | 201 organization |

Use the selected organization's UUID in every scoped URL. Read
`GET /api/v1/organizations/{organization_id}/permissions` after switching or
refreshing the organization. Each scoped request rechecks active membership and
permissions. All suffixes in the following tables are relative to this
organization URL.

| Method and suffix | Permission | Input and success |
| --- | --- | --- |
| GET on the organization URL | `organization:read` | Organization |
| PATCH on the organization URL | `organization:update` | `name` and/or `slug`, returns organization |
| DELETE on the organization URL | `organization:delete`, OWNER | 204 |
| GET `/permissions` | `organization:read` | Effective permissions |
| GET `/members` | `members:read` | `{members: Membership[]}` |
| POST `/members` | `members:manage`, `roles:assign` | `email`, `role`, returns membership with 201 |
| PATCH `/members/{membership_id}` | `members:manage`, `roles:assign` | `role`, returns membership |
| DELETE `/members/{membership_id}` | `members:manage` | 204 |
| POST `/leave` | Active non-owner | 204 |
| POST `/transfer-ownership` | `ownership:transfer`, OWNER | `membership_id`, returns previous and new owner IDs |
| GET `/audit-events` | `audit:read` | `size` 1–200, default 50. Returns `{events: AuditEvent[]}` |

Use the scoped organization URL without a trailing slash for GET, PATCH and
DELETE. `OWNER`, `ADMIN`, `ANALYST` and `VIEWER` are the fixed roles.
The permissions response is the source of UI eligibility. The API also enforces
role and target restrictions.

## Key management and ingestion

| Method and suffix | Permission | Success |
| --- | --- | --- |
| GET `/api-keys` | `api_keys:read` | 200 `{api_keys: APIKey[]}` |
| POST `/api-keys` | `api_keys:manage` | 201 `{api_key: APIKey, secret: string}` |
| POST `/api-keys/{api_key_id}/rotate` | `api_keys:manage` | 201 replacement key and one-time secret |
| DELETE `/api-keys/{api_key_id}` | `api_keys:manage` | 204, including repeated revocation |

Create with `name` (1–100 Unicode characters after trim) and optional
`expires_at` (future RFC 3339 timestamp or null). The key response includes
`api_key_id`, `organization_id`, `name`, `key_prefix`, `status` (ACTIVE or
REVOKED), `created_by`, `created_at`, `updated_at`, and nullable `expires_at`,
`last_used_at` and `revoked_at`. Expired keys can still have status ACTIVE in
metadata. Rotation requires an active unexpired key, preserves its name and
expiry, and revokes the original. The UI must display the secret immediately on
creation or rotation and discard its in-memory copy when done. List returns
metadata only. Management writes record scoped audit events in the same
transaction.

POST `/ingest` on port 8080 uses `Authorization: Bearer <secret>`. Send a JSON
object containing nonempty `service` (≤255 characters), nonempty `level`
(≤64), and optional `message`, `trace_id` (≤512), `host` (≤255),
`timestamp` (signed integer epoch seconds, with zero or omission using server
time) and `labels` (string-to-string object). The default body limit is 1 MiB.
The API derives organization and API key from Oracle and rejects client-sent
`organization_id`, `api_key_id`, `schema_version`, `event_id`, `accepted_at`
and `log`. The browser session belongs to the management API. A successful
202 contains `{status:"accepted",message:"log queued for ingestion"}` and
acknowledges queue acceptance. Read-after-write is asynchronous. Retrying a new
HTTP request can enqueue a new event.

Ingestion errors use `{error:string}`. Handle 400 invalid body, 401 missing,
invalid, revoked or expired key, 403 inactive organization, 413 body limit, 429
rate or queue limit, and 503 unavailable broker or authorization store. The
key-rate response includes `Retry-After`. The Kafka v1 envelope contains
`schema_version`, `event_id`, `organization_id`, `api_key_id`, `accepted_at`
and `log`. The partition key is the verified organization's 16 UUID bytes
followed by the UTF-8 service name. Oracle deduplicates by event and Kafka
coordinate. Recognized legacy records remain unassigned and outside scoped
query results. Unusable records follow the processor DLQ path.

## Explorer, analytics and reporting

| GET suffix | Permission | Response |
| --- | --- | --- |
| `/logs` | `logs:read` | Legacy scoped array with `size`, default 50, clamped 1–200 |
| `/logs/query` | `logs:read` | `{items: Log[], next_cursor: string|null, has_more: boolean}` |
| `/logs/{log_id}` | `logs:read` | Full matching log |
| `/services`, `/analytics/services` | `logs:read` | `{services: ServiceStatistics[]}` |
| `/analytics/summary` | `logs:read` | Summary totals and ratios |
| `/analytics/timeline` | `logs:read` | `{bucket_seconds: integer, points: TimelinePoint[]}` |
| `/analytics/severity` | `logs:read` | `{levels: {level: string,count: integer}[]}` |
| `/anomalies` | `anomalies:read` | Same pagination as explorer, anomaly only |
| `/analytics/anomalies` | `anomalies:read` | Range, count, up to 50 services and 20 recent logs |
| `/investigations/logs/{log_id}` | `incidents:investigate` | Selected log, evidence, explanations and hypotheses |
| `/reports/summary` | `reports:generate` | `{summary: Summary, services: ServiceStatistics[], severity: SeverityCount[]}` |
| `/logs/export` | `logs:export` | UTF-8 CSV attachment with `X-Export-Truncated` |

- Explorer filters are `from` inclusive and `to` exclusive (UTC RFC 3339), exact `service`, `host` and `trace_id`, literal case-insensitive message substring `q`, up to eight repeated `level` values normalized to uppercase, and `anomaly=true|false`. Use `limit` 1–200 (default 50). Ordering is newest event timestamp, nulls last, then log ID descending. Send the opaque `next_cursor` with the same filters and organization. Changing filters resets pagination. `LOG_CURSOR_SECRET` permits cursor reuse across API restarts when held stable.
- CSV accepts the same filters without a cursor, with `limit` 1–500 (default 500). CSV columns are `log_id,timestamp_log,service,level,trace_id,host,is_anomaly,message,ai_explanation`. Formula-like cells are escaped. Log lists, CSV and related evidence use preview fields (message up to 1,000 characters and assessment up to 512, subject to Oracle LOB conversion limits).
- Analytics accepts `from`, `to` and `service`. The default is the previous 24 hours and the maximum range is 31 days. A single bound implies a 24-hour window from or to that bound. Service statistics accept `limit` 1–100 (default 50), ordered by total logs descending and service ascending. Timeline buckets are 60, 300, 900, 3,600, 14,400 or 86,400 seconds. Omission selects the smallest width with no more than 400 buckets. Empty buckets are present with zero counts.
- Log IDs in responses are uppercase 32-digit hexadecimal. Detail and investigation accept that form or a hyphenated UUID. `timestamp_log` and `cluster_id` are nullable numbers. `timestamp_processed` is a numeric epoch value. Versioned events may include `ingestion_event_id`, `api_key_id`, `accepted_at` and `labels` as optional fields.
- Summary fields are `from`, `to`, `total_logs`, `error_logs`, `critical_logs`, `anomaly_count`, `service_count`, `error_rate` and `anomaly_rate`. Rates are fractions from 0 to 1. `ERROR`, `CRITICAL` and `FATAL` count as errors. `CRITICAL` and `FATAL` count as critical. Service statistics expose `service`, `total_logs`, `error_logs`, `anomaly_count`, `error_rate`, and nullable `last_seen_at`. Timeline points expose `timestamp`, `total_logs`, `error_logs`, `anomalies`.
- Investigations return `selected_log`, `trace_logs`, `nearby_logs`, `anomalies`, `evidence`, `explanations` and `hypotheses`. For evidence, use the returned `log_id` and `relationship` (`selected`, `same_trace` or `nearby_same_service`). At most 25 trace and 25 nearby events are returned. Nearby is ±15 minutes for the same service. Explanations have `log_id`, `text`, `state` (`available` or `unavailable`). Hypotheses have `text` and `evidence_log_ids`. Present hypotheses as tentative and maintain their evidence links.
- Empty lists are `[]`, zero-count summaries have zero ratios, and `last_seen_at` is null when unavailable. Service comparison uses observed log activity and error rates. Latency, request throughput, service availability and resource usage metrics are unavailable. The unscoped `/api/logs` returns 410.

## WebMorph

| Method and suffix | Input | Response |
| --- | --- | --- |
| GET `/webmorph/components` | — | `{components: Component[]}` |
| POST `/webmorph/intent` | `{objective, context}` | `Intent` |
| POST `/webmorph/compose` | `{mode, context, filters?, objective}` | `Layout` |
| POST `/webmorph/recompose` | `{mode, context, filters?, intent}` | `Layout` |
| GET `/webmorph/preferences` | — | `Preferences` |
| PATCH `/webmorph/preferences` | `PreferencePatch` | Updated `Preferences` |
| POST `/webmorph/feedback` | `{intent, component_id, signal}` | 204 |
| POST `/webmorph/reset` | — | Default values at the next revision |

The first four routes require `webmorph:use`. The others require
`preferences:manage`. Feedback also requires `webmorph:use`, permission for
the intent and component, and a component relevant to that intent.

- `objective` is a string up to 500 characters. Context contains integer `viewport_width` (240–10000), `viewport_height` (200–10000), `device` (desktop, tablet, mobile), `current_view` (overview, services, logs, anomalies, investigation, reports, compose), optional nullable `active_service` and `selected_log_id`, `density` (compact, comfortable, detailed), and optional `accessibility` with boolean `reduced_motion` and `high_contrast`. Intent requires density. Compose and recompose use stored density when it is omitted. The server verifies selected log ownership and service scope. Missing and foreign logs both return 404.
- The intent embeds `organization_id`, `intent`, `objective`, nullable `service`, `from`, `to`, `levels`, `anomaly_only`, `confidence` (0–1), `source` (rules or llm), `requires_clarification`, and nullable `clarification`. Taxonomy is `SYSTEM_MONITORING`, `INCIDENT_INVESTIGATION`, `ANOMALY_ANALYSIS`, `PERFORMANCE_ANALYSIS`, `SERVICE_COMPARISON`, `LOG_EXPLORATION`, and `REPORT_GENERATION`. Render the returned intent and any clarification. Deterministic rules run without Ollama and are retained if it is disabled or unavailable.
- Compose returns the interpreted intent inside the layout. Recompose submits that intent with the updated context. Use the signed-in organization and a valid UTC interval up to 31 days. An explicit valid `active_service` overrides the intent service on recomposition. Filters contain optional nullable `q` (≤200) and `trace_id` (≤512). Send fresh composition for a new objective or to clear a previous service scope.
- Mode is adaptive or static. Adaptive uses registered eligibility, relevance, data and feedback. Static uses a fixed permission-filtered monitoring baseline with the interpreted scope. A disabled adaptive preference forces static. An adaptive fallback returns `fallback:true` and a warning such as `TELEMETRY_UNAVAILABLE`, `NO_ELIGIBLE_ADAPTIVE_COMPONENTS` or `ADAPTIVE_LAYOUT_INVALID`.
- Layout `schema_version` is 1. Fields are `layout_id`, `generated_at`, `intent`, `title`, `description`, `mode`, `density`, `accessibility`, `columns`, `components`, `navigation`, `controls`, `fallback` and `warnings`. Grid columns are 12 desktop, 4–8 tablet (default 6), and 1 mobile. Each placement has `instance_id`, `component_id`, `title`, zero-based `row` and `column`, `row_span`, `column_span`, `priority` (0–1), `data_source`, `reason_codes`, `config` and `actions`. Use the positions and spans as returned. The server validates bounds, eligibility and overlap.
- Config contains `from`, `to`, and nullable `service`. Query/export configs can carry repeated `level`, boolean `anomaly`, `q` and `trace_id`. Detail and investigation configs carry `log_id`. Send only parameters accepted by the mapped endpoint. Detail and investigation use only the ID. Log and anomaly data are refreshed by calling the scoped source routes.
- A navigation stage is `{id,label,component_ids}` with references to placement **instance IDs**. Render returned order and omit missing stages. Stage sets are monitoring/performance (`overview, services, recent_events`), incident (`scope, evidence, correlation, assessment`), anomaly (`overview, trends, anomalous_events, details`), comparison (`compare, inspect, details`), logs (`search, results, details, export`), and report (`scope, review, export`).
- Controls have `id`, `label`, `type`, nullable `value`, optional `options` and optional `action`. Control IDs are `time_range`, `service`, `severity`, `search`, `anomaly_only`, `trace`, `density`, `refresh`, `export`. The value can contain `range:{from,to}`, `text`, `selection` or `enabled`. Control types are time_range, select, multi_select, text, toggle and action. Use `/services` for service options. Known actions are `select_service`, `select_log`, `filter_trace`, and `export_csv`. Refresh reissues data requests. Render only registered components and actions through a fixed client registry.

| Data source | Component IDs | Scoped GET |
| --- | --- | --- |
| `analytics.summary` | `total_logs`, `error_rate`, `anomaly_count`, `service_count` | `/analytics/summary` |
| `analytics.timeline` | `log_volume_timeline`, `error_timeline`, `anomaly_timeline` | `/analytics/timeline` |
| `analytics.severity` | `severity_distribution` | `/analytics/severity` |
| `analytics.services` | `service_comparison`, `service_health` | `/analytics/services` |
| `logs.query` | `log_table` | `/logs/query` |
| `anomalies.list` | `anomaly_table` | `/anomalies` |
| `logs.detail` | `log_detail`, `ai_assessment` | `/logs/{log_id}` |
| `investigations.log` | `correlated_events`, `investigation_timeline`, `root_cause_hypotheses` | `/investigations/logs/{log_id}` |
| `reports.summary` | `report_preview` | `/reports/summary` |
| `logs.export` | `export_controls` | `/logs/export` |

Registry entries include the component ID, title, category,
`required_permissions`, `intent_relevance` map, `minimum_width`,
`preferred_width`, `devices`, `data_source`, `required_context`,
`empty_useful`, `actions` and `dependencies`. Only entries eligible for the
caller's permissions are returned. Selected-log components additionally
require the active scoped log selection before placement.

Preferences contain `adaptive_enabled`, `density`, `reduced_motion`,
`high_contrast`, `pinned_components`, `hidden_components`, `revision` and
nullable `updated_at`. Default revision is 0 with no saved timestamp. PATCH
requires the current revision and at least one changed field. Pass an empty
array to clear a list. A component can occur only once across both lists.
A stale revision gives 409 and requires fetching preferences again. Reset
clears the caller's feedback and persists preferences at the next revision.
Feedback signals are `HELPFUL`, `NOT_HELPFUL`, `OPENED` and `DISMISSED`.
Counters are bounded to 1,000. Repeated feedback for the same user,
organization, intent and component within one second can return 429 with
`Retry-After: 1`.

## Error handling

Versioned dashboard errors have `{error:{code:string,message:string}}`.
Use `code` for flow control. Treat 401 `UNAUTHENTICATED` as a session loss.
401 `INVALID_CREDENTIALS` covers login failure. Handle 403 `FORBIDDEN`,
`CSRF_VALIDATION_FAILED`, `REGISTRATION_DISABLED`, and
`ORGANIZATION_INACTIVE` separately. Handle 404 `NOT_FOUND`,
`ORGANIZATION_NOT_FOUND`, `MEMBERSHIP_NOT_FOUND`, `ACCOUNT_UNAVAILABLE` and
`API_KEY_NOT_FOUND`. Conflict codes include `PREFERENCE_REVISION_CONFLICT`,
`API_KEY_INACTIVE`, `EMAIL_ALREADY_EXISTS`, `ORGANIZATION_SLUG_EXISTS`,
`MEMBERSHIP_ALREADY_EXISTS`, `OWNER_TRANSFER_REQUIRED` and `OWNER_PROTECTED`.
400 covers `VALIDATION_ERROR`. Honor `Retry-After` on `RATE_LIMITED`. Show a
retryable unavailable state for 503 `SERVICE_UNAVAILABLE`, distinct from an
empty 200 response. Use `INTERNAL_ERROR` for an unexpected 500.
