# Organization RBAC

The four fixed roles are OWNER (ID 1), ADMIN (2), ANALYST (3) and VIEWER (4). They apply per membership. Oracle stores the role code, name and description in `ROLES` and the code and description in `PERMISSIONS`. Both tables have numeric primary keys and unique codes. `ROLE_PERMISSIONS` uses a composite role/permission primary key with FKs to both catalogs. The seed in migration `000006` defines the grants below.

| Permission | OWNER | ADMIN | ANALYST | VIEWER | Use |
| --- | --- | --- | --- | --- | --- |
| `organization:read` | Yes | Yes | Yes | Yes | Organization and permissions retrieval |
| `organization:update` | Yes | Yes | — | — | Update organization |
| `organization:delete` | Yes | — | — | — | Soft-delete organization |
| `members:read` | Yes | Yes | — | — | List members |
| `members:manage` | Yes | Yes | — | — | Add, change or remove members |
| `roles:assign` | Yes | Yes | — | — | Also required to add or change roles |
| `ownership:transfer` | Yes | — | — | — | Transfer ownership |
| `logs:read` | Yes | Yes | Yes | Yes | Read scoped logs |
| `logs:export` | Yes | Yes | Yes | — | Reserved |
| `anomalies:read` | Yes | Yes | Yes | Yes | Reserved |
| `incidents:investigate` | Yes | Yes | Yes | — | Reserved |
| `reports:generate` | Yes | Yes | Yes | — | Reserved |
| `reports:export` | Yes | Yes | Yes | — | Reserved |
| `webmorph:use` | Yes | Yes | Yes | Yes | Reserved |
| `preferences:manage` | Yes | Yes | Yes | Yes | Reserved |
| `api_keys:read` | Yes | Yes | — | — | Reserved |
| `api_keys:manage` | Yes | Yes | — | — | Reserved |
| `audit:read` | Yes | Yes | — | — | Read audit events |
| `billing:manage` | Yes | — | — | — | Reserved |

Reserved permissions appear in the effective permission list. They have no corresponding operations. API-key authentication, tenant-aware ingestion, custom roles, invitations, payments and Webmorph features are outside this implementation. See the [organization endpoints and DTOs](organizations.md).

## Assignment and ownership

OWNER may assign or manage ADMIN, ANALYST and VIEWER. ADMIN may assign or manage ANALYST and VIEWER. Both the existing active target role and the requested role must be manageable for a role change. A reactivation may assign any role the actor is allowed to grant, regardless of the removed membership's former role. An actor cannot change or remove their own membership via management endpoints. An active non-owner uses the leave endpoint to remove their own membership. OWNER is assigned by creation and ownership transfer alone.

## Transaction and revocation boundaries

For a scoped mutation, Oracle locks the organization row first. Under that lock, the API resolves the current organization status, active membership, role, permissions and owner count again. It then locks the actor's user row, checks current account status and locks the actor's session row. A separate read after session lock acquisition checks expiration and revocation again. The service checks current grants and action-specific restrictions before writing. Organization creation starts with the actor account and session locks before inserting the new organization.

Adding or reactivating a member and transferring ownership also lock the target's user row after the actor account and session locks, then read the target's current account status again. Target locking uses `FOR UPDATE NOWAIT` to avoid a wait cycle when requests in different organizations acquire actor and target accounts in opposite order. Contention can yield a retryable 503. Scoped membership writes serialize on the organization row. Ownership transfer demotes the old owner before promoting the new one to satisfy the unique index, checks the owner count and commits the audit event with both changes.

A committed membership change is visible to subsequent authorization across API instances. The scoped writer that acquires the organization lock first may finish before a competing membership change. Login and logout-all share the account lock, and targeted session revocation competes on the session row. If the account change or revocation wins its lock and commits first, a writer revalidates and rejects the stale identity. If the writer holds the relevant locks first, it may commit before the competing revocation. Natural session expiration is checked during writer revalidation. A mutation can finish after that check.

Read authorization is evaluated per request without transactional locks spanning authorization and retrieval. A read already authorized can finish after a concurrent suspension, removal, downgrade or session revocation. Removing a membership revokes that organization's access on future checks and leaves the account's other organization access and sessions available. A disabled sole owner's membership can still satisfy the database count, but the account cannot authenticate or transfer ownership while disabled. The application exposes no recovery or reassignment endpoint for that case.

## Verify against Oracle

Use an isolated writable Oracle PDB with the bootstrap grants applied. Export `ORACLE_CONNECT_STRING` and `MIGRATION_TEST_SYS_PASSWORD`. The suite creates and cleans up randomly named schemas.

```bash
cd backend
RUN_ORACLE_ORGANIZATIONS_INTEGRATION=1 go test -count=1 -v \
  -run '^TestOracleOrganizations$' ./internal/database/migration
```
