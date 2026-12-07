# Organizations and memberships

Use the Oracle-backed session cookie described in the [authentication guide](authentication.md). All routes below start at `/api/v1/organizations`. Every request requires a valid session. POST, PATCH and DELETE also require a trusted `Origin` or `Referer`. Permission grants and assignment restrictions are documented in [RBAC](rbac.md).

## HTTP contracts

| Method and suffix | Required permission | JSON request fields | Success |
| --- | --- | --- | --- |
| GET collection | Valid session | — | 200 `{"organizations":[…]}` |
| POST collection | Valid session | `name`, `slug` | 201 organization with caller role `OWNER` |
| GET `/{organization_id}` | `organization:read` | — | 200 organization |
| PATCH `/{organization_id}` | `organization:update` | `name` and/or `slug` | 200 organization |
| DELETE `/{organization_id}` | `organization:delete` and OWNER | — | 204 |
| GET `/{organization_id}/permissions` | `organization:read` | — | 200 effective permissions |
| GET `/{organization_id}/members` | `members:read` | — | 200 `{"members":[…]}` |
| POST `/{organization_id}/members` | `members:manage`, `roles:assign` | `email`, `role` | 201 new or reactivated membership |
| PATCH `/{organization_id}/members/{membership_id}` | `members:manage`, `roles:assign` | `role` | 200 membership |
| DELETE `/{organization_id}/members/{membership_id}` | `members:manage` | — | 204 |
| POST `/{organization_id}/leave` | Active non-owner membership | — | 204 |
| POST `/{organization_id}/transfer-ownership` | `ownership:transfer` and OWNER | `membership_id` | 200 ownership transfer |
| GET `/{organization_id}/logs` | `logs:read` | — | 200 bare log array |
| GET `/{organization_id}/audit-events` | `audit:read` | — | 200 `{"events":[…]}` |

The collection accepts either form with or without a trailing slash. A 204 has an empty body. Identifiers in organization DTOs are UUID strings. Timestamps are UTC RFC 3339 strings. Empty collections contain JSON arrays.

| DTO | Fields |
| --- | --- |
| Organization | `organization_id`, `name`, `slug`, `status`, `created_by` (user UUID), `created_at`, `updated_at`, `role` (caller's role) |
| Membership | `membership_id`, `organization_id`, `user_id`, `email`, `display_name`, `role`, `status`, `created_at`, `updated_at` |
| Effective permissions | `organization_id`, `membership_id`, `role`, `permissions` (sorted permission codes, including reserved grants) |
| Ownership transfer | `organization_id`, `previous_owner_membership_id`, `new_owner_membership_id` |
| Audit event | `event_id`, `organization_id`, `actor_user_id`, `action`, `resource_type`, `resource_id`, `outcome`, `metadata` (object or null), `created_at` |

Organization lists contain the caller's active memberships in active organizations, ordered by creation time and organization ID descending. Member lists contain active memberships, ordered by creation time and membership ID ascending. Account disablement and membership removal are distinct. A listed membership can belong to a disabled account.

## Validation and errors

JSON routes accept a single UTF-8 `application/json` object up to 8 KiB. String fields are case-sensitive by key. Unknown, duplicate, missing required, non-string and null fields, invalid Unicode and trailing content fail validation. PATCH requires at least one recognized field. Names are trimmed and must contain 1–100 Unicode characters, with control characters rejected. Slugs have 3–63 ASCII letters, digits and single hyphen separators, with no leading or trailing hyphen and no whitespace. The API lowercases slugs before checking uniqueness. Member email follows authentication normalization. Roles use fixed uppercase codes. Path and body identifiers must use the hyphenated UUID form.

Errors use `{"error":{"code":"…","message":"…"}}`.

| Status | Codes and conditions |
| --- | --- |
| 400 | `VALIDATION_ERROR` for invalid IDs, bodies, roles or audit sizes |
| 401 | `UNAUTHENTICATED` |
| 403 | `CSRF_VALIDATION_FAILED`, `FORBIDDEN`, `ORGANIZATION_INACTIVE` for a suspended organization visible to an active member |
| 404 | `ORGANIZATION_NOT_FOUND` for unknown, deleted or inaccessible organizations, `MEMBERSHIP_NOT_FOUND` for unknown or foreign targets and removed targets in role change or transfer, `ACCOUNT_UNAVAILABLE` for missing or inactive target accounts |
| 409 | `ORGANIZATION_SLUG_EXISTS`, `MEMBERSHIP_ALREADY_EXISTS`, `OWNER_TRANSFER_REQUIRED`, `OWNER_PROTECTED` |
| 410 | `LEGACY_ENDPOINT_REMOVED` on the former log endpoint |
| 500 | `INTERNAL_ERROR` |
| 502 | `VALIDATION_ERROR` for the scoped log size parser's special `size[toString]` coercion failure |
| 503 | `SERVICE_UNAVAILABLE` for storage failures, timeouts or inconsistent authorization data |

## Lifecycle and storage

Oracle stores IDs in `RAW(16)` and times in `TIMESTAMP(6) WITH TIME ZONE`.

- `ORGANIZATIONS` holds the primary key `ORGANIZATION_ID`, `NAME` (`VARCHAR2(100 CHAR)`), globally unique `SLUG` (`VARCHAR2(63 CHAR)`), `STATUS`, `CREATED_BY` (user FK), `CREATED_AT`, `UPDATED_AT` and nullable `DELETED_AT`. Status accepts `ACTIVE`, `SUSPENDED` and `DELETED`. Checks enforce the ID length, slug format and timestamp ordering, with `DELETED_AT` required only on deletion.
- `MEMBERSHIPS` holds primary key `MEMBERSHIP_ID`, FKs `ORGANIZATION_ID`, `USER_ID` and `ROLE_ID`, `STATUS`, `CREATED_AT`, `UPDATED_AT` and nullable `REMOVED_AT`. Status accepts `ACTIVE` and `REMOVED`. The organization/user pair is unique. Checks enforce the ID length and timestamp ordering, with `REMOVED_AT` required only on removal. Indexes support lookup by user/status/organization, listing by organization/status/creation/ID and owner lookup by organization/status/role.
- `MEMBERSHIPS_ACTIVE_OWNER_UK` is a function-based unique index on the organization ID for active role ID 1 memberships. It enforces at most one active owner. Creation and transfer also check for exactly one before committing. Scoped authorization requires exactly one.

Creation inserts an active organization and the caller's active OWNER membership together. An unchanged PATCH succeeds without changing timestamps or writing an audit event. The OWNER can soft-delete the organization. Deletion sets status and timestamps, hides the organization from subsequent API access and retains memberships, audit events, logs and the slug reservation. The schema supports suspension. The API exposes no suspend, restore or undelete operation.

An authorized manager adds an existing active account directly by email. A duplicate active membership gives 409. Adding a removed member reuses the membership ID and original creation timestamp, clears the removal timestamp and applies the requested authorized role. The account can use its new membership after the transaction commits. A non-owner may leave, which soft-removes their membership. An authorized manager repeating removal on a manageable removed member receives 204 without a second success event.

Ownership transfer promotes a different active member with an active account to OWNER and demotes the outgoing OWNER to ADMIN in the same transaction. The OWNER cannot leave until transfer succeeds. Generic role change and removal protect the owner membership. See [role restrictions and lock order](rbac.md).

## Tenant-scoped logs

Oracle binds the authorized organization UUID to `LOGS.ORGANIZATION_ID`. The response contains only matching rows, newest `timestamp_log` first with nulls last, then `log_id` descending for ties. `size` defaults to 50 for missing or ordinarily invalid values, clamps integer values to 1–200 and maps a blank value to 1.

A log provides `_id` (uppercase hexadecimal), `message`, `service`, `level`, `trace_id`, `host`, `timestamp_log`, `is_anomaly`, `ai_explanation`, `cluster_id` and `timestamp_processed`. Timestamps are numeric epoch seconds. The event timestamp and cluster ID may be null. Missing service and level default to `unknown`, missing explanation to `Normal`, and missing message, trace ID and host to empty strings.

Historical and recognized legacy logs remain unassigned. Authenticated ingestion assigns new events to the API key's organization. Rows with null `ORGANIZATION_ID` cannot be retrieved through the organization API. `/api/logs` has been permanently removed. GET, HEAD and OPTIONS receive 410, with code `LEGACY_ENDPOINT_REMOVED` on responses with a body. `GET /api/health` remains public and returns 200 `{"status":"ok"}` or 503 `{"status":"unhealthy","error":"Database unavailable"}`.

For scoped API keys, log detail and cursor pagination, analytics, investigations,
reports, and WebMorph, use the [frontend contract](../development/frontend-contract.md)
and [OpenAPI specification](openapi.yaml).

## Audit events

The audit list is newest first by creation timestamp, then event ID descending. `size` defaults to 50 and accepts a single integer from 1–200. The table `AUDIT_EVENTS` has a checked 16-byte event ID primary key, organization and actor-user FKs, action, resource type and textual resource ID, outcome (`SUCCESS` or `DENIED`), optional strict JSON CLOB metadata and creation timestamp. Indexes support organization/time/ID ordering and denial lookup by organization/action/outcome/time.

| Successful action | Resource type | Metadata keys |
| --- | --- | --- |
| `organization.created` | `organization` | `owner_membership_id` |
| `organization.updated` | `organization` | `previous_name` and `new_name`, `previous_slug` and `new_slug`, as applicable |
| `organization.deleted` | `organization` | null |
| `membership.added` | `membership` | `new_role` |
| `membership.reactivated`, `membership.role_changed` | `membership` | `previous_role`, `new_role` |
| `membership.removed`, `membership.left` | `membership` | `previous_role` |
| `ownership.transferred` | `organization` | `previous_owner_membership_id`, `new_owner_membership_id` |
| `api_key.created`, `api_key.revoked` | `api_key` | null |
| `api_key.rotated` | `api_key` | `replacement_api_key_id` |

Success uses the named resource's UUID as `resource_id`. Mutating state and writing its success audit record share one transaction. Audit insertion failure rolls back the mutation. No-op updates, same-role changes and repeat removals produce no success event.

Eligible denials are best-effort events for recognized organization mutations rejected for permissions, suspended status or owner protections. They use the attempted action, the organization as the resource and null metadata. The actor must still be authenticated and have a visible membership in the organization. Read, validation, CSRF, missing-resource and unauthenticated failures fall outside this policy. Denials record no foreign target IDs or credentials. Oracle coalesces denials across API instances to one per organization and action per rolling hour. A separate transaction uses at most the smaller of the query timeout and one second, and its failure does not change the client error. Audit rows have no automatic retention or cleanup. Soft-deleted organizations' audit history remains in Oracle and is inaccessible through the API.
