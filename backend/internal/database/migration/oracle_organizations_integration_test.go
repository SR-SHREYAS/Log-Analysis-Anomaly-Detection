package migration

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/database"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/dto"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/repository"
)

const liveOrganizationsPath = "/api/v1/organizations"

func TestOracleOrganizations(t *testing.T) {
	if os.Getenv("RUN_ORACLE_ORGANIZATIONS_INTEGRATION") != "1" {
		t.Skip("set RUN_ORACLE_ORGANIZATIONS_INTEGRATION=1 to test isolated Oracle organization schemas")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	admin := oracleTestAdmin(t, ctx)

	t.Run("upgrade from 000003 preserves accounts sessions logs and constraints", func(t *testing.T) {
		db, _ := createOracleTestSchema(t, ctx, admin)
		dir := t.TempDir()
		for _, name := range []string{"000001_initial_logs.sql", "000002_create_users.sql", "000003_create_sessions.sql"} {
			data, err := os.ReadFile(filepath.Join(productionMigrations, name))
			if err != nil {
				t.Fatal(err)
			}
			writeFixture(t, dir, name, string(data))
		}
		t.Setenv("MIGRATIONS_DIR", dir)
		requireCLI(t, ctx, "up", 0, "000003 create_sessions APPLIED")
		api := liveAuthRouter(t, db, repository.NewAuth(db), true)
		cookie, user := registerOrganizationAccount(t, api, "upgrade@example.test")
		seedAuthLog(t, ctx, db)
		logsID := logsObject(t, ctx, db)
		sessionID := liveSessions(t, api, cookie)[0].SessionID

		t.Setenv("MIGRATIONS_DIR", productionMigrations)
		requireCLI(t, ctx, "up", 0, "000010 enforce_single_owner APPLIED")
		requireCLI(t, ctx, "validate", 0, "is valid")
		requireCLI(t, ctx, "version", 0, "000015")
		if logsID != logsObject(t, ctx, db) || oracleInt(t, ctx, db, `SELECT COUNT(*) FROM logs
			WHERE kafka_topic = 'auth-fixture' AND kafka_partition = 0 AND kafka_offset = 7 AND organization_id IS NULL`) != 1 {
			t.Fatal("historical log row or object changed on upgrade")
		}
		if count := oracleInt(t, ctx, db, `SELECT COUNT(*) FROM user_indexes
			WHERE index_name IN ('LOGS_NEWEST_FIRST_IX', 'LOGS_KAFKA_COORDINATE_UK', 'LOGS_ORG_NEWEST_IX')`); count != 3 {
			t.Fatalf("expected both existing log indexes and new tenant index, got %d", count)
		}
		if count := oracleInt(t, ctx, db, `SELECT COUNT(*) FROM user_ind_columns
			WHERE index_name = 'LOGS_ORG_NEWEST_IX' AND column_position = 1 AND column_name = 'ORGANIZATION_ID'`); count != 1 {
			t.Fatal("tenant log index is missing the leading organization identifier")
		}
		res := liveAuthRequest(api, "GET", liveAuthPath+"/me", "", cookie)
		requireLiveStatus(t, res, 200, "")
		var me dto.PublicUser
		parseLiveJSON(t, res, &me)
		if me.UserID != user.UserID || liveSessions(t, api, cookie)[0].SessionID != sessionID {
			t.Fatal("upgrade changed account or session identity")
		}
		if out := liveAuthRequest(api, "GET", liveOrganizationsPath, "", cookie); out.Code != 200 || out.Body.String() != `{"organizations":[]}` {
			t.Fatalf("unexpected automatically assigned organization: %d %s", out.Code, out.Body)
		}
	})

	t.Run("fresh migration and exact RBAC seed", func(t *testing.T) {
		db, _ := createOracleTestSchema(t, ctx, admin)
		t.Setenv("MIGRATIONS_DIR", productionMigrations)
		requireCLI(t, ctx, "up", 0, "000010 enforce_single_owner APPLIED")
		verifyOraclePermissionMatrix(t, ctx, db)
	})

	t.Run("organization membership and tenant isolation across API instances", func(t *testing.T) {
		db, cfg := createOracleTestSchema(t, ctx, admin)
		t.Setenv("MIGRATIONS_DIR", productionMigrations)
		requireCLI(t, ctx, "up", 0, "000010 enforce_single_owner APPLIED")
		secondDB, err := database.OpenOracle(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { secondDB.Close() })
		first := liveAuthRouter(t, db, repository.NewAuth(db), true)
		second := liveAuthRouter(t, secondDB, repository.NewAuth(secondDB), false)
		owner, ownerUser := registerOrganizationAccount(t, first, "owner@example.test")
		adminCookie, _ := registerOrganizationAccount(t, first, "admin@example.test")
		registerOrganizationAccount(t, first, "admin2@example.test")
		viewer, viewerUser := registerOrganizationAccount(t, first, "viewer@example.test")
		analyst, _ := registerOrganizationAccount(t, first, "analyst@example.test")
		outsider, _ := registerOrganizationAccount(t, first, "outsider@example.test")
		inactive, inactiveUser := registerOrganizationAccount(t, first, "inactive@example.test")
		execOracle(t, ctx, db, "UPDATE users SET status = 'SUSPENDED' WHERE user_id = :id", inactiveUser.UserID[:])

		orgA := createLiveOrganization(t, first, owner, "TENANT-A")
		orgB := createLiveOrganization(t, second, outsider, "tenant-b")
		if orgA.Slug != "tenant-a" || orgA.Name != "Tenant" || orgA.Role != rbac.Owner ||
			orgA.CreatedBy != ownerUser.UserID.String() || orgA.Status != "ACTIVE" || orgA.CreatedAt.Location() != time.UTC {
			t.Fatalf("unexpected organization DTO: %+v", orgA)
		}
		a, b := liveOrganizationsPath+"/"+orgA.ID, liveOrganizationsPath+"/"+orgB.ID
		api := func(r http.Handler, cookie *http.Cookie, status int, code, method, path, body string) *httptest.ResponseRecorder {
			t.Helper()
			res := liveAuthRequest(r, method, path, body, cookie)
			requireLiveStatus(t, res, status, code)
			if status == 204 && res.Body.Len() != 0 {
				t.Fatalf("unexpected response body: %s", res.Body)
			}
			return res
		}

		permissions := func(r http.Handler, path string, cookie *http.Cookie, role rbac.Role) dto.Permissions {
			var data dto.Permissions
			parseLiveJSON(t, api(r, cookie, 200, "", "GET", path+"/permissions", ""), &data)
			if data.Role != role || !slices.IsSorted(data.Permissions) || len(slices.Compact(slices.Clone(data.Permissions))) != len(data.Permissions) {
				t.Fatalf("unexpected permissions %+v", data)
			}
			return data
		}
		ownerA := permissions(first, a, owner, rbac.Owner)
		ownerB := permissions(second, b, outsider, rbac.Owner)
		api(first, nil, 401, "UNAUTHENTICATED", "GET", a, "")
		api(first, inactive, 401, "UNAUTHENTICATED", "GET", a, "")
		api(first, owner, 400, "VALIDATION_ERROR", "GET", liveOrganizationsPath+"/malformed", "")
		api(first, owner, 404, "ORGANIZATION_NOT_FOUND", "GET", b, "")
		api(second, outsider, 404, "ORGANIZATION_NOT_FOUND", "GET", a+"/audit-events", "")
		api(first, owner, 409, "OWNER_TRANSFER_REQUIRED", "POST", a+"/leave", "")
		api(first, owner, 409, "ORGANIZATION_SLUG_EXISTS", "POST", liveOrganizationsPath, `{"name":"Duplicate","slug":"tenant-a"}`)
		list := api(first, owner, 200, "", "GET", liveOrganizationsPath, "")
		if !strings.Contains(list.Body.String(), orgA.ID) || strings.Contains(list.Body.String(), orgB.ID) {
			t.Fatalf("listing exposed a foreign organization: %s", list.Body)
		}
		for _, target := range []string{"unknown@example.test", "inactive@example.test"} {
			api(first, owner, 404, "ACCOUNT_UNAVAILABLE", "POST", a+"/members", memberBody(target, rbac.Viewer))
		}
		add := func(r http.Handler, cookie *http.Cookie, path, email string, role rbac.Role) dto.Membership {
			var member dto.Membership
			parseLiveJSON(t, api(r, cookie, 201, "", "POST", path+"/members", memberBody(email, role)), &member)
			if member.Email != strings.ToLower(strings.TrimSpace(email)) || member.Role != role || member.Status != "ACTIVE" {
				t.Fatalf("unexpected membership: %+v", member)
			}
			return member
		}
		mAdmin := add(first, owner, a, " admin@example.test ", rbac.Admin)
		mAdmin2 := add(first, owner, a, "admin2@example.test", rbac.Admin)
		mViewer := add(second, adminCookie, a, "viewer@example.test", rbac.Viewer)
		mAnalyst := add(second, adminCookie, a, "analyst@example.test", rbac.Analyst)
		add(second, outsider, b, "viewer@example.test", rbac.Analyst)
		members := api(second, adminCookie, 200, "", "GET", a+"/members", "")
		var memberList struct{ Members []dto.Membership }
		parseLiveJSON(t, members, &memberList)
		if len(memberList.Members) != 5 || memberList.Members[0].ID != ownerA.MembershipID {
			t.Fatalf("membership ordering or scoping changed: %s", members.Body)
		}
		permissions(first, a, viewer, rbac.Viewer)
		permissions(second, b, viewer, rbac.Analyst)
		api(first, adminCookie, 409, "MEMBERSHIP_ALREADY_EXISTS", "POST", a+"/members", memberBody("viewer@example.test", rbac.Viewer))
		api(first, adminCookie, 403, "FORBIDDEN", "POST", a+"/members", memberBody("outsider@example.test", rbac.Admin))
		api(second, adminCookie, 403, "FORBIDDEN", "POST", a+"/members", memberBody("outsider@example.test", rbac.Admin))
		api(second, adminCookie, 403, "FORBIDDEN", "POST", a+"/members", memberBody("outsider@example.test", rbac.Owner))
		api(first, owner, 403, "FORBIDDEN", "POST", a+"/members", memberBody("outsider@example.test", rbac.Owner))
		api(first, owner, 400, "VALIDATION_ERROR", "POST", a+"/members", memberBody("outsider@example.test", "CUSTOM"))
		api(first, adminCookie, 403, "FORBIDDEN", "PATCH", a+"/members/"+mAdmin2.ID, `{"role":"ANALYST"}`)
		api(first, adminCookie, 403, "FORBIDDEN", "PATCH", a+"/members/"+mViewer.ID, `{"role":"ADMIN"}`)
		api(first, adminCookie, 403, "FORBIDDEN", "PATCH", a+"/members/"+mViewer.ID, `{"role":"OWNER"}`)
		api(first, adminCookie, 403, "FORBIDDEN", "PATCH", a+"/members/"+mAdmin.ID, `{"role":"VIEWER"}`)
		api(second, adminCookie, 403, "FORBIDDEN", "DELETE", a+"/members/"+mAdmin2.ID, "")
		api(second, adminCookie, 409, "OWNER_PROTECTED", "DELETE", a+"/members/"+ownerA.MembershipID, "")
		api(first, owner, 404, "MEMBERSHIP_NOT_FOUND", "PATCH", a+"/members/"+ownerB.MembershipID, `{"role":"VIEWER"}`)
		api(first, owner, 404, "MEMBERSHIP_NOT_FOUND", "DELETE", a+"/members/"+ownerB.MembershipID, "")
		api(first, adminCookie, 400, "VALIDATION_ERROR", "DELETE", a+"/members/no-id", "")
		api(first, viewer, 403, "FORBIDDEN", "PATCH", a, `{"name":"Denied"}`)
		api(first, adminCookie, 403, "FORBIDDEN", "DELETE", a, "")
		api(first, adminCookie, 200, "", "PATCH", a, `{"name":"  Renamed  ","slug":"TENANT-AA"}`)
		api(second, owner, 200, "", "PATCH", a, `{"slug":"tenant-aa"}`)
		for _, body := range []string{`{}`, `{"name":null}`, `{"status":"ACTIVE"}`, `{"name":"one","name":"two"}`, `{"name":"one"} {}`, `{"name":"\ud800"}`, `{"name":"` + strings.Repeat("x", 8192) + `"}`} {
			api(first, owner, 400, "VALIDATION_ERROR", "PATCH", a, body)
		}
		api(first, owner, 200, "", "PATCH", a+"/members/"+mViewer.ID, `{"role":"ANALYST"}`)
		api(first, owner, 200, "", "PATCH", a+"/members/"+mViewer.ID, `{"role":"ANALYST"}`)
		permissions(second, a, viewer, rbac.Analyst)
		permissions(second, b, viewer, rbac.Analyst)

		aID, bID := uuid.MustParse(orgA.ID), uuid.MustParse(orgB.ID)
		t.Run("Oracle identifiers and constraints", func(t *testing.T) {
			if count := oracleInt(t, ctx, db, `SELECT COUNT(*) FROM user_tab_columns WHERE data_type = 'RAW' AND data_length = 16
				AND ((table_name IN ('ORGANIZATIONS', 'LOGS') AND column_name = 'ORGANIZATION_ID')
				OR (table_name = 'MEMBERSHIPS' AND column_name IN ('MEMBERSHIP_ID', 'ORGANIZATION_ID', 'USER_ID')))`); count != 5 {
				t.Fatalf("expected five RAW(16) identifier columns, got %d", count)
			}
			viewerID := uuid.MustParse(mViewer.ID)
			for _, check := range []struct {
				name, query string
				id          uuid.UUID
				code        int
			}{
				{"slug normalization", "UPDATE organizations SET slug = UPPER(slug) WHERE organization_id = :id", aID, 2290},
				{"deleted timestamp required", "UPDATE organizations SET status = 'DELETED' WHERE organization_id = :id", aID, 2290},
				{"active organization timestamp", "UPDATE organizations SET deleted_at = updated_at WHERE organization_id = :id", aID, 2290},
				{"removed timestamp required", "UPDATE memberships SET status = 'REMOVED' WHERE membership_id = :id", viewerID, 2290},
				{"active member timestamp", "UPDATE memberships SET removed_at = updated_at WHERE membership_id = :id", viewerID, 2290},
				{"unique organization user", `INSERT INTO memberships (membership_id, organization_id, user_id, role_id, status, created_at, updated_at)
					SELECT SYS_GUID(), organization_id, user_id, role_id, status, created_at, updated_at FROM memberships WHERE membership_id = :id`, viewerID, 1},
				{"audit JSON validity", `UPDATE audit_events SET metadata = TO_CLOB('invalid') WHERE organization_id = :id
					AND action = 'organization.created'`, aID, 2290},
			} {
				_, err := db.ExecContext(ctx, check.query, check.id[:])
				requireOracleConstraintError(t, err, check.code, check.name)
			}
		})
		for _, fixture := range []struct {
			id      uuid.UUID
			offset  int
			message string
		}{{aID, 1, "only tenant A"}, {bID, 2, "only tenant B"}} {
			execOracle(t, ctx, db, `INSERT INTO logs (organization_id, kafka_topic, kafka_partition, kafka_offset, message, service,
				timestamp_log, is_anomaly, timestamp_processed) VALUES (:id, 'isolation-fixture', 0, :offset, :message, 'same-service', 12, 'N', 1.125)`,
				fixture.id[:], fixture.offset, fixture.message)
		}
		seedAuthLog(t, ctx, db)
		api(first, nil, 401, "UNAUTHENTICATED", "GET", a+"/logs", "")
		for _, fixture := range []struct{ path, foreign, message string }{{a, orgB.ID, "only tenant A"}, {b, orgA.ID, "only tenant B"}} {
			req := httptest.NewRequest("GET", "https://sentinel.test"+fixture.path+"/logs?organization_id="+fixture.foreign+"&size=100",
				strings.NewReader(fmt.Sprintf(`{"organization_id":%q}`, fixture.foreign)))
			req.AddCookie(viewer)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Organization-ID", fixture.foreign)
			res := httptest.NewRecorder()
			second.ServeHTTP(res, req)
			requireLiveStatus(t, res, 200, "")
			var logs []dto.DashboardLog
			parseLiveJSON(t, res, &logs)
			if len(logs) != 1 || logs[0].Message != fixture.message || logs[0].Service != "same-service" ||
				logs[0].TimestampProcessed != 1.125 || len(logs[0].ID) != 32 {
				t.Fatalf("wrong tenant or log serialization: %s", res.Body)
			}
		}
		api(second, outsider, 404, "ORGANIZATION_NOT_FOUND", "GET", a+"/logs?organization_id="+orgB.ID, "")
		api(first, nil, 410, "LEGACY_ENDPOINT_REMOVED", "GET", "/api/logs", "")
		api(second, nil, 200, "", "GET", "/api/health", "")

		api(first, adminCookie, 204, "", "DELETE", a+"/members/"+mViewer.ID, "")
		api(first, adminCookie, 204, "", "DELETE", a+"/members/"+mViewer.ID, "")
		api(second, viewer, 404, "ORGANIZATION_NOT_FOUND", "GET", a+"/logs", "")
		api(second, viewer, 200, "", "GET", liveAuthPath+"/me", "")
		api(second, viewer, 200, "", "GET", b+"/logs", "")
		api(first, owner, 404, "MEMBERSHIP_NOT_FOUND", "POST", a+"/transfer-ownership", transferBody(mViewer.ID))
		reactivated := add(second, adminCookie, a, "viewer@example.test", rbac.Viewer)
		if reactivated.ID != mViewer.ID || !reactivated.CreatedAt.Equal(mViewer.CreatedAt) {
			t.Fatalf("reactivation lost original membership: %+v vs %+v", reactivated, mViewer)
		}
		execOracle(t, ctx, db, "UPDATE users SET status = 'DISABLED' WHERE user_id = :id", viewerUser.UserID[:])
		api(first, owner, 404, "ACCOUNT_UNAVAILABLE", "POST", a+"/transfer-ownership", transferBody(reactivated.ID))
		execOracle(t, ctx, db, "UPDATE users SET status = 'ACTIVE' WHERE user_id = :id", viewerUser.UserID[:])
		api(first, owner, 403, "FORBIDDEN", "POST", a+"/transfer-ownership", transferBody(ownerA.MembershipID))
		api(first, owner, 404, "MEMBERSHIP_NOT_FOUND", "POST", a+"/transfer-ownership", transferBody(ownerB.MembershipID))
		api(first, adminCookie, 403, "FORBIDDEN", "POST", a+"/transfer-ownership", transferBody(mViewer.ID))
		var transfer dto.OwnershipTransfer
		parseLiveJSON(t, api(first, owner, 200, "", "POST", a+"/transfer-ownership", transferBody(mAdmin.ID)), &transfer)
		if transfer.PreviousOwnerMembershipID != ownerA.MembershipID || transfer.NewOwnerMembershipID != mAdmin.ID || transfer.OrganizationID != orgA.ID {
			t.Fatalf("unexpected ownership response: %+v", transfer)
		}
		permissions(second, a, owner, rbac.Admin)
		permissions(second, a, adminCookie, rbac.Owner)
		api(second, owner, 403, "FORBIDDEN", "DELETE", a, "")
		api(second, owner, 403, "FORBIDDEN", "POST", a+"/transfer-ownership", transferBody(mViewer.ID))
		api(first, analyst, 204, "", "POST", a+"/leave", "")
		api(second, analyst, 404, "ORGANIZATION_NOT_FOUND", "GET", a, "")
		api(first, owner, 404, "MEMBERSHIP_NOT_FOUND", "PATCH", a+"/members/"+mAnalyst.ID, `{"role":"VIEWER"}`)

		t.Run("audit scoping ordering size and metadata", func(t *testing.T) {
			api(second, viewer, 403, "FORBIDDEN", "GET", a+"/audit-events", "")
			for _, size := range []string{"0", "201", "1.5", "x", "1&size=2", ""} {
				api(second, owner, 400, "VALIDATION_ERROR", "GET", a+"/audit-events?size="+size, "")
			}
			var payload struct{ Events []dto.AuditEvent }
			res := api(second, owner, 200, "", "GET", a+"/audit-events", "")
			parseLiveJSON(t, res, &payload)
			metadataFields := map[string][]string{
				"organization.created":    {"owner_membership_id"},
				"organization.updated":    {"previous_name", "new_name", "previous_slug", "new_slug"},
				"membership.added":        {"new_role"},
				"membership.role_changed": {"previous_role", "new_role"},
				"membership.removed":      {"previous_role"},
				"membership.reactivated":  {"previous_role", "new_role"},
				"membership.left":         {"previous_role"},
				"ownership.transferred":   {"previous_owner_membership_id", "new_owner_membership_id"},
			}
			actions := map[string]int{}
			for i, event := range payload.Events {
				if event.OrganizationID != orgA.ID || (i > 0 &&
					(event.CreatedAt.After(payload.Events[i-1].CreatedAt) ||
						(event.CreatedAt.Equal(payload.Events[i-1].CreatedAt) && event.ID > payload.Events[i-1].ID))) {
					t.Fatalf("incorrect audit scope or order: %+v", event)
				}
				actions[event.Outcome+":"+event.Action]++
				var object map[string]string
				if json.Unmarshal(event.Metadata, &object) != nil {
					t.Fatalf("audit metadata is not an object or null: %s", event.Metadata)
				}
				if event.Outcome == "DENIED" {
					if object != nil || event.ResourceID != orgA.ID || event.ResourceType != "organization" {
						t.Fatalf("denial audit includes unexpected details: %+v", event)
					}
					continue
				}
				want, known := metadataFields[event.Action]
				if !known || len(object) != len(want) {
					t.Fatalf("unexpected metadata fields for %s: %s", event.Action, event.Metadata)
				}
				for _, field := range want {
					if object[field] == "" {
						t.Errorf("missing audit metadata field %q for %s", field, event.Action)
					}
				}
			}
			if actions["SUCCESS:organization.created"] != 1 || actions["SUCCESS:organization.updated"] != 1 ||
				actions["SUCCESS:membership.added"] != 4 || actions["SUCCESS:membership.role_changed"] != 1 ||
				actions["SUCCESS:membership.removed"] != 1 || actions["SUCCESS:membership.reactivated"] != 1 ||
				actions["SUCCESS:membership.left"] != 1 || actions["SUCCESS:ownership.transferred"] != 1 ||
				actions["DENIED:membership.added"] != 1 || actions["DENIED:organization.updated"] != 1 {
				t.Fatalf("unexpected audit counts: %v", actions)
			}
			for _, secret := range []string{livePassword, owner.Value, adminCookie.Value, "password_hash", "token_hash", "session_id"} {
				if strings.Contains(res.Body.String(), secret) {
					t.Fatal("audit disclosed authentication data")
				}
			}
			parseLiveJSON(t, api(first, owner, 200, "", "GET", a+"/audit-events?size=1", ""), &payload)
			if len(payload.Events) != 1 {
				t.Fatalf("audit size ignored: %+v", payload)
			}
		})

		t.Run("unknown and missing Oracle permission data fails closed", func(t *testing.T) {
			execOracle(t, ctx, db, "UPDATE roles SET code = 'UNRECOGNIZED' WHERE role_id = 4")
			api(second, viewer, 503, "SERVICE_UNAVAILABLE", "GET", a+"/logs", "")
			execOracle(t, ctx, db, "UPDATE roles SET code = 'VIEWER' WHERE role_id = 4")
			execOracle(t, ctx, db, "UPDATE permissions SET code = 'unrecognized:read' WHERE permission_id = 8")
			api(second, viewer, 503, "SERVICE_UNAVAILABLE", "GET", a+"/logs", "")
			execOracle(t, ctx, db, "UPDATE permissions SET code = 'logs:read' WHERE permission_id = 8")
			execOracle(t, ctx, db, "DELETE FROM role_permissions WHERE role_id = 4 AND permission_id = 8")
			api(second, viewer, 403, "FORBIDDEN", "GET", a+"/logs", "")
			execOracle(t, ctx, db, "INSERT INTO role_permissions (role_id, permission_id) VALUES (4, 8)")
			api(second, viewer, 200, "", "GET", a+"/logs", "")
		})

		t.Run("authorization data outage and recovery", func(t *testing.T) {
			execOracle(t, ctx, db, "ALTER TABLE role_permissions RENAME TO role_permissions_test_outage")
			api(second, adminCookie, 200, "", "GET", liveAuthPath+"/me", "")
			api(second, adminCookie, 503, "SERVICE_UNAVAILABLE", "GET", a+"/logs", "")
			execOracle(t, ctx, db, "ALTER TABLE role_permissions_test_outage RENAME TO role_permissions")
			api(second, adminCookie, 200, "", "GET", a+"/logs", "")

			execOracle(t, ctx, db, "ALTER TABLE logs RENAME TO logs_test_outage")
			api(second, adminCookie, 200, "", "GET", a+"/permissions", "")
			api(second, adminCookie, 503, "SERVICE_UNAVAILABLE", "GET", a+"/logs", "")
			api(second, adminCookie, 410, "LEGACY_ENDPOINT_REMOVED", "GET", "/api/logs", "")
			execOracle(t, ctx, db, "ALTER TABLE logs_test_outage RENAME TO logs")
			api(second, adminCookie, 200, "", "GET", a+"/logs", "")

			secondDB.SetMaxIdleConns(0)
			execOracle(t, ctx, admin, "ALTER USER "+cfg.User+" ACCOUNT LOCK")
			api(second, adminCookie, 503, "SERVICE_UNAVAILABLE", "GET", a+"/logs", "")
			execOracle(t, ctx, admin, "ALTER USER "+cfg.User+" ACCOUNT UNLOCK")
			api(second, adminCookie, 200, "", "GET", a+"/logs", "")
		})

		execOracle(t, ctx, db, "UPDATE organizations SET status = 'SUSPENDED' WHERE organization_id = :id", aID[:])
		api(first, owner, 403, "ORGANIZATION_INACTIVE", "GET", a+"/logs", "")
		api(second, outsider, 404, "ORGANIZATION_NOT_FOUND", "GET", a, "")
		api(second, adminCookie, 403, "ORGANIZATION_INACTIVE", "PATCH", a, `{"name":"Suspended"}`)
		execOracle(t, ctx, db, "UPDATE organizations SET status = 'ACTIVE' WHERE organization_id = :id", aID[:])
		api(first, adminCookie, 204, "", "DELETE", a, "")
		api(second, adminCookie, 404, "ORGANIZATION_NOT_FOUND", "GET", a+"/logs", "")
		api(second, adminCookie, 200, "", "GET", liveAuthPath+"/me", "")
		api(first, owner, 409, "ORGANIZATION_SLUG_EXISTS", "POST", liveOrganizationsPath, `{"name":"Reserved","slug":"tenant-aa"}`)
		if oracleInt(t, ctx, db, "SELECT COUNT(*) FROM organizations WHERE status = 'DELETED' AND deleted_at = updated_at") != 1 ||
			oracleInt(t, ctx, db, "SELECT COUNT(*) FROM audit_events WHERE action = 'organization.deleted' AND outcome = 'SUCCESS' AND metadata IS NULL") != 1 ||
			oracleInt(t, ctx, db, "SELECT COUNT(*) FROM logs WHERE organization_id IS NOT NULL") != 2 {
			t.Fatal("soft deletion failed to preserve associated data and audit the deletion")
		}
	})
	t.Run("transaction rollback and concurrent operations", func(t *testing.T) {
		testOrganizationTransactions(t, ctx, admin)
	})
}

func createLiveOrganization(t *testing.T, api http.Handler, cookie *http.Cookie, slug string) dto.Organization {
	t.Helper()
	res := liveAuthRequest(api, "POST", liveOrganizationsPath, fmt.Sprintf(`{"name":"  Tenant  ","slug":%q}`, slug), cookie)
	requireLiveStatus(t, res, 201, "")
	var org dto.Organization
	parseLiveJSON(t, res, &org)
	return org
}

func registerOrganizationAccount(t *testing.T, api http.Handler, email string) (*http.Cookie, dto.PublicUser) {
	t.Helper()
	requireLiveStatus(t, liveAuthRequest(api, "POST", liveAuthPath+"/register", liveRegisterBody(email), nil), 201, "")
	return liveLogin(t, api, email, nil)
}

func memberBody(email string, role rbac.Role) string {
	return fmt.Sprintf(`{"email":%q,"role":%q}`, email, role)
}

func transferBody(memberID string) string {
	return fmt.Sprintf(`{"membership_id":%q}`, memberID)
}

func verifyOraclePermissionMatrix(t *testing.T, ctx context.Context, db *sql.DB) {
	t.Helper()
	roles := []rbac.Role{rbac.Owner, rbac.Admin, rbac.Analyst, rbac.Viewer}
	permissions := []rbac.Permission{rbac.OrganizationRead, rbac.OrganizationUpdate, rbac.OrganizationDelete, rbac.MembersRead,
		rbac.MembersManage, rbac.RolesAssign, rbac.OwnershipTransfer, rbac.LogsRead, rbac.LogsExport, rbac.AnomaliesRead,
		rbac.IncidentsInvestigate, rbac.ReportsGenerate, rbac.ReportsExport, rbac.WebmorphUse, rbac.PreferencesManage,
		rbac.APIKeysRead, rbac.APIKeysManage, rbac.AuditRead, rbac.BillingManage}
	matrix := [][]int{
		{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19},
		{1, 2, 4, 5, 6, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18},
		{1, 8, 9, 10, 11, 12, 13, 14, 15},
		{1, 8, 10, 14, 15},
	}
	rows, err := db.QueryContext(ctx, `SELECT r.role_id, r.code, p.permission_id, p.code,
		CASE WHEN rp.role_id IS NULL THEN 0 ELSE 1 END FROM roles r CROSS JOIN permissions p
		LEFT JOIN role_permissions rp ON rp.role_id = r.role_id AND rp.permission_id = p.permission_id
		ORDER BY r.role_id, p.permission_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for i, role := range roles {
		var granted []rbac.Permission
		for j, perm := range permissions {
			var roleID, permID, assigned int
			var roleCode rbac.Role
			var permCode rbac.Permission
			if !rows.Next() {
				t.Fatalf("missing Oracle grant for %s/%s: %v", role, perm, rows.Err())
			}
			if err := rows.Scan(&roleID, &roleCode, &permID, &permCode, &assigned); err != nil {
				t.Fatal(err)
			}
			want := slices.Contains(matrix[i], j+1)
			if roleID != i+1 || roleID != role.ID() || roleCode != role || permID != j+1 ||
				permID != perm.ID() || permCode != perm || want != (assigned == 1) {
				t.Fatalf("unexpected Oracle grant: %d/%s %d/%s = %d", roleID, roleCode, permID, permCode, assigned)
			}
			if assigned == 1 {
				granted = append(granted, permCode)
			}
		}
		for j, perm := range permissions {
			if (rbac.Principal{Role: role, Permissions: granted}).Allows(perm) != slices.Contains(matrix[i], j+1) {
				t.Errorf("unexpected Go permission evaluation for %s/%s", role, perm)
			}
		}
	}
	if rows.Next() || rows.Err() != nil {
		t.Fatal("unexpected extra Oracle grant or iteration error")
	}
}
