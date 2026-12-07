package migration

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/sijms/go-ora/v3/network"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/database"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/dto"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/handler"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/model"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/rbac"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/repository"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/service"
)

func testOrganizationTransactions(t *testing.T, ctx context.Context, adminDB *sql.DB) {
	db, cfg := createOracleTestSchema(t, ctx, adminDB)
	t.Setenv("MIGRATIONS_DIR", productionMigrations)
	requireCLI(t, ctx, "up", 0, "000010 enforce_single_owner APPLIED")
	secondDB, err := database.OpenOracle(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { secondDB.Close() })
	first := liveAuthRouter(t, db, repository.NewAuth(db), true)
	second := liveAuthRouter(t, secondDB, repository.NewAuth(secondDB), false)
	alice, _ := registerOrganizationAccount(t, first, "alice@example.test")
	bob, bobUser := registerOrganizationAccount(t, first, "bob@example.test")
	chris, _ := registerOrganizationAccount(t, first, "chris@example.test")

	check := func(t *testing.T, api http.Handler, cookie *http.Cookie, method, path, body string, status int, code string) *httptest.ResponseRecorder {
		t.Helper()
		res := liveAuthRequest(api, method, path, body, cookie)
		requireLiveStatus(t, res, status, code)
		return res
	}
	member := func(t *testing.T, api http.Handler, cookie *http.Cookie, path, email string, role rbac.Role) dto.Membership {
		t.Helper()
		var found dto.Membership
		parseLiveJSON(t, check(t, api, cookie, "POST", path+"/members", memberBody(email, role), 201, ""), &found)
		return found
	}
	role := func(t *testing.T, cookie *http.Cookie, path string) dto.Permissions {
		t.Helper()
		var p dto.Permissions
		parseLiveJSON(t, check(t, second, cookie, "GET", path+"/permissions", "", 200, ""), &p)
		return p
	}
	contendingRouters := func(t *testing.T, requests int) (*organizationRaceGate, http.Handler, http.Handler) {
		t.Helper()
		gate := &organizationRaceGate{ready: make(chan struct{}, requests), release: make(chan struct{})}
		build := func(pool *sql.DB) http.Handler {
			wrapped := &organizationMutationGate{
				OrganizationService: service.NewOrganizations(repository.NewOrganizations(pool), 5*time.Second),
				beforeMutation:      gate.pause,
			}
			return liveRouterWithOrganizations(t, pool, repository.NewAuth(pool), false, wrapped)
		}
		return gate, build(db), build(secondDB)
	}
	t.Run("create rolls back on membership and audit failure", func(t *testing.T) {
		for _, failure := range []struct{ table, condition string }{
			{"memberships", "role_id <> 1"},
			{"audit_events", "action <> 'organization.created'"},
		} {
			execOracle(t, ctx, db, "ALTER TABLE "+failure.table+" ADD CONSTRAINT test_reject_create CHECK ("+failure.condition+")")
			check(t, first, alice, "POST", liveOrganizationsPath, `{"name":"Atomic","slug":"atomic"}`, 503, "SERVICE_UNAVAILABLE")
			execOracle(t, ctx, db, "ALTER TABLE "+failure.table+" DROP CONSTRAINT test_reject_create")
			for _, table := range []string{"organizations", "memberships", "audit_events"} {
				if count := oracleInt(t, ctx, db, "SELECT COUNT(*) FROM "+table); count != 0 {
					t.Errorf("%s retained %d rows after rollback", table, count)
				}
			}
		}
	})

	t.Run("concurrent slug conflict across separate accounts and pools", func(t *testing.T) {
		var body = `{"name":"Slug race","slug":"slug-race"}`
		results := raceOrganizationRequests(t, nil,
			func() *httptest.ResponseRecorder {
				return liveAuthRequest(first, "POST", liveOrganizationsPath, body, alice)
			},
			func() *httptest.ResponseRecorder {
				return liveAuthRequest(second, "POST", liveOrganizationsPath, body, bob)
			},
		)
		counts := map[int]int{}
		for _, res := range results {
			counts[res.Code]++
			if res.Code == 409 {
				requireLiveStatus(t, res, 409, "ORGANIZATION_SLUG_EXISTS")
			}
		}
		if counts[201] != 1 || counts[409] != 1 || oracleInt(t, ctx, db, `SELECT COUNT(*) FROM memberships m JOIN organizations o
			ON o.organization_id = m.organization_id WHERE o.slug = 'slug-race' AND m.status = 'ACTIVE' AND m.role_id = 1`) != 1 {
			t.Fatalf("unexpected simultaneous organization creation results: %v", counts)
		}
	})

	t.Run("conditional uniqueness and transfer rollback", func(t *testing.T) {
		org := createLiveOrganization(t, first, alice, "transfer-rollback")
		path := liveOrganizationsPath + "/" + org.ID
		bobMember := member(t, first, alice, path, "bob@example.test", rbac.Viewer)
		id := uuid.MustParse(bobMember.ID)
		_, err := db.ExecContext(ctx, "UPDATE memberships SET role_id = 1 WHERE membership_id = :id", id[:])
		requireOracleConstraintError(t, err, 1, "conditional unique owner index")

		execOracle(t, ctx, db, `ALTER TABLE audit_events ADD CONSTRAINT test_reject_transfer
			CHECK (action <> 'ownership.transferred')`)
		check(t, first, alice, "POST", path+"/transfer-ownership", transferBody(bobMember.ID), 503, "SERVICE_UNAVAILABLE")
		execOracle(t, ctx, db, "ALTER TABLE audit_events DROP CONSTRAINT test_reject_transfer")
		if role(t, alice, path).Role != rbac.Owner || role(t, bob, path).Role != rbac.Viewer ||
			oracleInt(t, ctx, db, "SELECT COUNT(*) FROM audit_events WHERE action = 'ownership.transferred'") != 0 {
			t.Fatal("failed audit left an ownership transfer or a success event")
		}
	})

	t.Run("other audited mutations roll back on audit failure", func(t *testing.T) {
		org := createLiveOrganization(t, first, alice, "audit-rollback")
		path := liveOrganizationsPath + "/" + org.ID
		failAudit := func(t *testing.T, action string, cookie *http.Cookie, method, path, body string) {
			t.Helper()
			countQuery := "SELECT COUNT(*) FROM audit_events WHERE outcome = 'SUCCESS' AND action = '" + action + "'"
			before := oracleInt(t, ctx, db, countQuery)
			execOracle(t, ctx, db, `ALTER TABLE audit_events ADD CONSTRAINT test_reject_audit
				CHECK (action <> '`+action+`' OR outcome <> 'SUCCESS') ENABLE NOVALIDATE`)
			defer execOracle(t, ctx, db, "ALTER TABLE audit_events DROP CONSTRAINT test_reject_audit")
			check(t, second, cookie, method, path, body, 503, "SERVICE_UNAVAILABLE")
			if oracleInt(t, ctx, db, countQuery) != before {
				t.Fatalf("failed %s left a success event", action)
			}
		}
		failAudit(t, model.OrganizationUpdated, alice, "PATCH", path, `{"name":"Disallowed"}`)
		failAudit(t, model.OrganizationDeletedAction, alice, "DELETE", path, "")
		var current dto.Organization
		parseLiveJSON(t, check(t, first, alice, "GET", path, "", 200, ""), &current)
		if current.Name != org.Name || current.Status != org.Status || !current.UpdatedAt.Equal(org.UpdatedAt) {
			t.Fatalf("failed organization mutations changed state: %+v", current)
		}
		body := memberBody("bob@example.test", rbac.Viewer)
		failAudit(t, model.MembershipAdded, alice, "POST", path+"/members", body)
		bobMember := member(t, first, alice, path, "bob@example.test", rbac.Viewer)
		memberPath := path + "/members/" + bobMember.ID
		failAudit(t, model.MembershipRoleChanged, alice, "PATCH", memberPath, `{"role":"ANALYST"}`)
		failAudit(t, model.MembershipRemovedAction, alice, "DELETE", memberPath, "")
		failAudit(t, model.MembershipLeft, bob, "POST", path+"/leave", "")
		if actual := role(t, bob, path); actual.Role != rbac.Viewer || actual.MembershipID != bobMember.ID {
			t.Fatalf("failed membership mutations changed state: %+v", actual)
		}
		t.Run("denial stays forbidden when its audit fails", func(t *testing.T) {
			execOracle(t, ctx, db, `ALTER TABLE audit_events ADD CONSTRAINT test_reject_denial
				CHECK (outcome <> 'DENIED') ENABLE NOVALIDATE`)
			defer execOracle(t, ctx, db, "ALTER TABLE audit_events DROP CONSTRAINT test_reject_denial")
			check(t, second, bob, "PATCH", path, `{"name":"Disallowed"}`, 403, "FORBIDDEN")
			parseLiveJSON(t, check(t, first, alice, "GET", path, "", 200, ""), &current)
			if current.Name != org.Name || !current.UpdatedAt.Equal(org.UpdatedAt) {
				t.Fatalf("a denied mutation changed state: %+v", current)
			}
		})
		check(t, first, alice, "DELETE", memberPath, "", 204, "")
		failAudit(t, model.MembershipReactivated, alice, "POST", path+"/members", body)
		check(t, first, bob, "GET", path, "", 404, "ORGANIZATION_NOT_FOUND")
	})

	t.Run("concurrent transfers and owner removal", func(t *testing.T) {
		org := createLiveOrganization(t, first, alice, "transfer-race")
		path := liveOrganizationsPath + "/" + org.ID
		pAlice := role(t, alice, path)
		pBob := member(t, first, alice, path, "bob@example.test", rbac.Admin)
		pChris := member(t, first, alice, path, "chris@example.test", rbac.Admin)
		gate, firstGated, secondGated := contendingRouters(t, 3)
		res := raceOrganizationRequests(t, gate,
			func() *httptest.ResponseRecorder {
				return liveAuthRequest(firstGated, "POST", path+"/transfer-ownership", transferBody(pBob.ID), alice)
			},
			func() *httptest.ResponseRecorder {
				return liveAuthRequest(secondGated, "POST", path+"/transfer-ownership", transferBody(pChris.ID), alice)
			},
			func() *httptest.ResponseRecorder {
				return liveAuthRequest(secondGated, "DELETE", path+"/members/"+pAlice.MembershipID, "", bob)
			},
		)
		denied := func(status int) bool { return status == 403 || status == 404 }
		if !((res[0].Code == 200 && denied(res[1].Code)) || (res[1].Code == 200 && denied(res[0].Code))) {
			t.Fatalf("expected one committed transfer and one denied, got %d %s and %d %s", res[0].Code, res[0].Body, res[1].Code, res[1].Body)
		}
		// Bob may win ownership and then validly remove the demoted Alice.
		if res[2].Code != 409 && res[2].Code != 403 && (res[2].Code != 204 || res[0].Code != 200) {
			t.Fatalf("invalid concurrent removal result: %d %s", res[2].Code, res[2].Body)
		}
		bobOwns, chrisOwns := role(t, bob, path).Role == rbac.Owner, role(t, chris, path).Role == rbac.Owner
		if bobOwns == chrisOwns || bobOwns != (res[0].Code == 200) {
			t.Fatal("concurrent transfers broke the active owner invariant")
		}
	})

	t.Run("concurrent role change and transfer", func(t *testing.T) {
		org := createLiveOrganization(t, first, alice, "role-transfer-race")
		path := liveOrganizationsPath + "/" + org.ID
		bobMember := member(t, first, alice, path, "bob@example.test", rbac.Admin)
		chrisMember := member(t, first, alice, path, "chris@example.test", rbac.Viewer)
		gate, firstGated, secondGated := contendingRouters(t, 2)
		res := raceOrganizationRequests(t, gate,
			func() *httptest.ResponseRecorder {
				return liveAuthRequest(firstGated, "POST", path+"/transfer-ownership", transferBody(chrisMember.ID), alice)
			},
			func() *httptest.ResponseRecorder {
				return liveAuthRequest(secondGated, "PATCH", path+"/members/"+chrisMember.ID, `{"role":"ANALYST"}`, bob)
			},
		)
		requireLiveStatus(t, res[0], 200, "")
		if res[1].Code != 200 && res[1].Code != 409 {
			t.Fatalf("unexpected role change result: %d %s", res[1].Code, res[1].Body)
		}
		if role(t, chris, path).Role != rbac.Owner || role(t, alice, path).Role != rbac.Admin || role(t, bob, path).MembershipID != bobMember.ID {
			t.Fatal("role change and transfer left incorrect ownership")
		}
	})

	t.Run("ownership transfer serializes with target account suspension", func(t *testing.T) {
		org := createLiveOrganization(t, first, alice, "target-suspension")
		path := liveOrganizationsPath + "/" + org.ID
		bobMember := member(t, first, alice, path, "bob@example.test", rbac.Viewer)
		suspension, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer suspension.Rollback()
		var sid int
		if err := suspension.QueryRowContext(ctx, "SELECT SYS_CONTEXT('USERENV', 'SID') FROM dual").Scan(&sid); err != nil {
			t.Fatal(err)
		}
		execOracle(t, ctx, suspension, "UPDATE users SET status = 'SUSPENDED' WHERE user_id = :id", bobUser.UserID[:])
		// If the transfer reads the pre-suspension snapshot, hold it at the audit
		// insert so that suspension commits before the transfer can commit.
		execOracle(t, ctx, suspension, "LOCK TABLE audit_events IN EXCLUSIVE MODE")
		response := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			response <- liveAuthRequest(second, "POST", path+"/transfer-ownership", transferBody(bobMember.ID), alice)
		}()
		wait, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		var result *httptest.ResponseRecorder
		for blocked := 0; result == nil && blocked == 0; {
			select {
			case result = <-response:
			case <-tick.C:
				if err := adminDB.QueryRowContext(wait, `SELECT COUNT(*) FROM v$session
					WHERE username = :username AND blocking_session = :sid`, cfg.User, sid).Scan(&blocked); err != nil {
					t.Fatal(err)
				}
			case <-wait.Done():
				t.Fatal("transfer neither completed nor reached the Oracle lock")
			}
		}
		if err := suspension.Commit(); err != nil {
			t.Fatal(err)
		}
		defer execOracle(t, ctx, db, "UPDATE users SET status = 'ACTIVE' WHERE user_id = :id", bobUser.UserID[:])
		if result == nil {
			result = <-response
		}
		requireLiveStatus(t, result, 503, "SERVICE_UNAVAILABLE")
		check(t, first, alice, "POST", path+"/transfer-ownership", transferBody(bobMember.ID), 404, "ACCOUNT_UNAVAILABLE")
		if owners := oracleInt(t, ctx, db, `SELECT COUNT(*) FROM memberships m JOIN organizations o
			ON o.organization_id = m.organization_id WHERE o.slug = 'target-suspension' AND m.status = 'ACTIVE' AND m.role_id = 1
			AND m.user_id = o.created_by`); owners != 1 {
			t.Fatal("ownership changed despite the target account suspension")
		}
	})

	t.Run("membership addition serializes with target account suspension", func(t *testing.T) {
		org := createLiveOrganization(t, first, alice, "add-target-suspension")
		path := liveOrganizationsPath + "/" + org.ID
		suspension, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer suspension.Rollback()
		execOracle(t, ctx, suspension, "UPDATE users SET status = 'SUSPENDED' WHERE user_id = :id", bobUser.UserID[:])
		body := memberBody("bob@example.test", rbac.Viewer)
		check(t, second, alice, "POST", path+"/members", body, 503, "SERVICE_UNAVAILABLE")
		if err := suspension.Commit(); err != nil {
			t.Fatal(err)
		}
		defer execOracle(t, ctx, db, "UPDATE users SET status = 'ACTIVE' WHERE user_id = :id", bobUser.UserID[:])
		check(t, second, alice, "POST", path+"/members", body, 404, "ACCOUNT_UNAVAILABLE")
		if count := oracleInt(t, ctx, db, `SELECT COUNT(*) FROM memberships m JOIN organizations o
			ON o.organization_id = m.organization_id WHERE o.slug = 'add-target-suspension'`); count != 1 {
			t.Fatal("membership addition committed despite the target account suspension")
		}
	})

	t.Run("pending HTTP updates reauthorize after middleware", func(t *testing.T) {
		for _, scenario := range []struct {
			name   string
			status int
			code   string
			change func(*testing.T, string, string, *http.Cookie)
		}{
			{"demoted", 403, "FORBIDDEN", func(t *testing.T, path, membershipID string, _ *http.Cookie) {
				check(t, first, alice, "PATCH", path+"/members/"+membershipID, `{"role":"VIEWER"}`, 200, "")
			}},
			{"removed", 404, "ORGANIZATION_NOT_FOUND", func(t *testing.T, path, membershipID string, _ *http.Cookie) {
				check(t, first, alice, "DELETE", path+"/members/"+membershipID, "", 204, "")
			}},
			{"suspended", 401, "UNAUTHENTICATED", func(t *testing.T, _, _ string, _ *http.Cookie) {
				execOracle(t, ctx, db, "UPDATE users SET status = 'SUSPENDED' WHERE user_id = :id", bobUser.UserID[:])
				t.Cleanup(func() {
					execOracle(t, ctx, db, "UPDATE users SET status = 'ACTIVE' WHERE user_id = :id", bobUser.UserID[:])
				})
			}},
			{"revoked", 401, "UNAUTHENTICATED", func(t *testing.T, _, _ string, cookie *http.Cookie) {
				check(t, first, cookie, "POST", liveAuthPath+"/logout", "", 204, "")
			}},
			{"deleted", 404, "ORGANIZATION_NOT_FOUND", func(t *testing.T, path, _ string, _ *http.Cookie) {
				check(t, first, alice, "DELETE", path, "", 204, "")
			}},
		} {
			t.Run(scenario.name, func(t *testing.T) {
				org := createLiveOrganization(t, first, alice, "stale-"+scenario.name)
				path := liveOrganizationsPath + "/" + org.ID
				bobMember := member(t, first, alice, path, "bob@example.test", rbac.Admin)
				actor, _ := liveLogin(t, first, "bob@example.test", nil)
				reachedMutation := false
				wrapped := &organizationMutationGate{
					OrganizationService: service.NewOrganizations(repository.NewOrganizations(secondDB), 5*time.Second),
					beforeMutation: func(context.Context) {
						reachedMutation = true
						scenario.change(t, path, bobMember.ID, actor)
					},
				}
				api := liveRouterWithOrganizations(t, secondDB, repository.NewAuth(secondDB), false, wrapped)
				check(t, api, actor, "PATCH", path, `{"name":"stale change"}`, scenario.status, scenario.code)
				if !reachedMutation {
					t.Fatal("request did not reach the service after middleware authorization")
				}
			})
		}
		if oracleInt(t, ctx, db, "SELECT COUNT(*) FROM organizations WHERE name = 'stale change'") != 0 ||
			oracleInt(t, ctx, db, "SELECT COUNT(*) FROM audit_events WHERE action = 'organization.updated' AND outcome = 'SUCCESS'") != 0 {
			t.Fatal("a stale update or success event reached Oracle")
		}
	})

	if count := oracleInt(t, ctx, db, `SELECT COUNT(*) FROM organizations o WHERE o.status <> 'DELETED' AND
		(SELECT COUNT(*) FROM memberships m WHERE m.organization_id = o.organization_id AND m.status = 'ACTIVE' AND m.role_id = 1) <> 1`); count != 0 {
		t.Fatalf("%d non-deleted organizations lack exactly one active owner", count)
	}
}

func requireOracleConstraintError(t *testing.T, err error, code int, constraint string) {
	t.Helper()
	var oracle *network.OracleError
	if !errors.As(err, &oracle) || oracle.ErrCode != code {
		t.Fatalf("%s: expected Oracle error %d, got %v", constraint, code, err)
	}
}

type organizationMutationGate struct {
	handler.OrganizationService
	beforeMutation func(context.Context)
}

func (g *organizationMutationGate) Update(ctx context.Context, actor rbac.Principal, update service.OrganizationUpdate) (model.Organization, error) {
	g.beforeMutation(ctx)
	return g.OrganizationService.Update(ctx, actor, update)
}

func (g *organizationMutationGate) Transfer(ctx context.Context, actor rbac.Principal, memberID uuid.UUID) (model.OwnershipTransfer, error) {
	g.beforeMutation(ctx)
	return g.OrganizationService.Transfer(ctx, actor, memberID)
}

func (g *organizationMutationGate) ChangeRole(ctx context.Context, actor rbac.Principal, memberID uuid.UUID, role rbac.Role) (model.Membership, error) {
	g.beforeMutation(ctx)
	return g.OrganizationService.ChangeRole(ctx, actor, memberID, role)
}

func (g *organizationMutationGate) RemoveMember(ctx context.Context, actor rbac.Principal, memberID uuid.UUID) error {
	g.beforeMutation(ctx)
	return g.OrganizationService.RemoveMember(ctx, actor, memberID)
}

type organizationRaceGate struct {
	ready   chan struct{}
	release chan struct{}
}

func (g *organizationRaceGate) pause(ctx context.Context) {
	g.ready <- struct{}{}
	select {
	case <-g.release:
	case <-ctx.Done():
	}
}

func raceOrganizationRequests(t *testing.T, gate *organizationRaceGate, requests ...func() *httptest.ResponseRecorder) []*httptest.ResponseRecorder {
	t.Helper()
	start := make(chan struct{})
	results := make([]chan *httptest.ResponseRecorder, len(requests))
	for i, request := range requests {
		results[i] = make(chan *httptest.ResponseRecorder, 1)
		go func(out chan *httptest.ResponseRecorder) {
			<-start
			out <- request()
		}(results[i])
	}
	close(start)
	if gate != nil {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		for range requests {
			select {
			case <-gate.ready:
			case <-ctx.Done():
				close(gate.release)
				for _, result := range results {
					<-result
				}
				t.Fatal("concurrent requests did not all reach the service after middleware authorization")
			}
		}
		close(gate.release)
	}
	responses := make([]*httptest.ResponseRecorder, len(results))
	for i, result := range results {
		responses[i] = <-result
	}
	return responses
}
