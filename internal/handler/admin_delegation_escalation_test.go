package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/clavex-eu/clavex/internal/config"
	"github.com/golang-jwt/jwt/v5"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// createRoleCtx builds an echo context for POST /organizations/:org_id/admin-roles.
func createRoleCtx(t *testing.T, orgID string, claims *middleware.Claims, body map[string]any) (echo.Context, *httptest.ResponseRecorder) {
	t.Helper()
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	e := echo.New()
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string(raw)))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	c.SetParamNames("org_id")
	c.SetParamValues(orgID)
	if claims != nil {
		c.Set("claims", claims)
	}
	return c, rec
}

// updateRoleCtx builds an echo context for PATCH .../admin-roles/:role_id.
func updateRoleCtx(t *testing.T, orgID, roleID string, claims *middleware.Claims, body map[string]any) (echo.Context, *httptest.ResponseRecorder) {
	t.Helper()
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	e := echo.New()
	req := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(string(raw)))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	c.SetParamNames("org_id", "role_id")
	c.SetParamValues(orgID, roleID)
	if claims != nil {
		c.Set("claims", claims)
	}
	return c, rec
}

// ── Non-escalation on role creation/update (no DB required) ────────────────────

func TestRoleCreate_RejectsEscalation(t *testing.T) {
	// A delegated admin holding only clients:write cannot create a role that also
	// carries security:write.
	h := NewAdminDelegationHandler(nil)
	claims := &middleware.Claims{OrgID: "org-A", Permissions: []string{middleware.PermClientsWrite}}
	c, _ := createRoleCtx(t, uuid.NewString(), claims, map[string]any{
		"name":        "over-broad",
		"permissions": []string{middleware.PermClientsWrite, middleware.PermSecurityWrite},
	})
	he := httpErr(t, h.Create(c))
	assert.Equal(t, http.StatusForbidden, he.Code)
	assert.Contains(t, he.Message, middleware.PermSecurityWrite,
		"the 403 must name the permission that was refused")
}

func TestRoleUpdate_RejectsEscalation(t *testing.T) {
	h := NewAdminDelegationHandler(nil)
	claims := &middleware.Claims{OrgID: "org-A", Permissions: []string{middleware.PermClientsWrite}}
	c, _ := updateRoleCtx(t, uuid.NewString(), uuid.NewString(), claims, map[string]any{
		"name":        "over-broad",
		"permissions": []string{middleware.PermClientsWrite, middleware.PermUsersWrite},
	})
	he := httpErr(t, h.Update(c))
	assert.Equal(t, http.StatusForbidden, he.Code)
	assert.Contains(t, he.Message, middleware.PermUsersWrite)
}

func TestRoleCreate_RejectsUnknownTokenBeforeEscalation(t *testing.T) {
	// Token-catalogue validation (400) runs before the non-escalation check.
	h := NewAdminDelegationHandler(nil)
	claims := &middleware.Claims{OrgID: "org-A", Permissions: nil}
	c, _ := createRoleCtx(t, uuid.NewString(), claims, map[string]any{
		"name":        "bad-token",
		"permissions": []string{"superpower:delete"},
	})
	he := httpErr(t, h.Create(c))
	assert.Equal(t, http.StatusBadRequest, he.Code)
	assert.Contains(t, he.Message, "superpower:delete")
}

func TestRoleCreate_WriteImpliesReadIsAllowed(t *testing.T) {
	// Holding clients:write must let the caller grant clients:read in a role.
	// With a nil pool the authz checks pass and the flow reaches repo.Create,
	// which panics on a nil pool — so assert via the middleware primitive that the
	// request is NOT an escalation (the handler-level success path is covered by
	// the DB-backed test below).
	claims := &middleware.Claims{Permissions: []string{middleware.PermClientsWrite}}
	missing := middleware.PermissionsNotHeld(claims, []string{middleware.PermClientsRead})
	assert.Empty(t, missing)
}

// ── DB-backed integration ─────────────────────────────────────────────────────

func roleTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping DB-backed role escalation tests")
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	// Mirror the app pool: migration 000017 moves tables into the identity /
	// sessions / audit schemas, so without this search_path queries against a
	// raw DSN see only `public` and fail with "relation does not exist".
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, `SET search_path = identity, sessions, audit, public`)
		return err
	}
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	return pool
}

func TestRoleCreate_LegacyAdminUnrestricted(t *testing.T) {
	// A legacy/full admin (Permissions == nil) may still create a role with any
	// valid permission — the non-escalation rule does not constrain them.
	pool := roleTestPool(t)
	ctx := context.Background()
	org, err := repository.NewOrgRepository(pool).Create(ctx, "role-"+uuid.NewString(), "role-"+uuid.NewString(), nil)
	require.NoError(t, err)

	h := NewAdminDelegationHandler(pool)
	legacy := &middleware.Claims{OrgID: org.ID.String(), Permissions: nil}
	c, rec := createRoleCtx(t, org.ID.String(), legacy, map[string]any{
		"name":        "full-" + uuid.NewString(),
		"permissions": []string{middleware.PermSecurityWrite, middleware.PermUsersWrite},
	})
	require.NoError(t, h.Create(c))
	assert.Equal(t, http.StatusCreated, rec.Code)
}

func TestRoleCreate_DelegatedAdminSubsetSucceeds(t *testing.T) {
	pool := roleTestPool(t)
	ctx := context.Background()
	org, err := repository.NewOrgRepository(pool).Create(ctx, "role2-"+uuid.NewString(), "role2-"+uuid.NewString(), nil)
	require.NoError(t, err)

	h := NewAdminDelegationHandler(pool)
	delegated := &middleware.Claims{
		OrgID:       org.ID.String(),
		Permissions: []string{middleware.PermClientsWrite, middleware.PermRolesWrite},
	}
	c, rec := createRoleCtx(t, org.ID.String(), delegated, map[string]any{
		"name":        "subset-" + uuid.NewString(),
		"permissions": []string{middleware.PermClientsWrite, middleware.PermClientsRead},
	})
	require.NoError(t, h.Create(c))
	require.Equal(t, http.StatusCreated, rec.Code)

	var role models.AdminRole
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &role))
	assert.ElementsMatch(t, []string{middleware.PermClientsWrite, middleware.PermClientsRead}, role.Permissions)
}

func TestRoleCreate_PopulatesCreatedBy(t *testing.T) {
	// A role minted via the handler records the authoring admin (claims.Subject).
	pool := roleTestPool(t)
	ctx := context.Background()
	org, err := repository.NewOrgRepository(pool).Create(ctx, "roleCB-"+uuid.NewString(), "roleCB-"+uuid.NewString(), nil)
	require.NoError(t, err)
	// created_by is an FK to identity.users — the author must be a real user.
	author, err := repository.NewUserRepository(pool).Create(ctx, org.ID, "author-"+uuid.NewString()+"@example.com", nil, nil)
	require.NoError(t, err)

	h := NewAdminDelegationHandler(pool)
	claims := &middleware.Claims{OrgID: org.ID.String(), Permissions: nil}
	claims.Subject = author.ID.String()

	c, rec := createRoleCtx(t, org.ID.String(), claims, map[string]any{
		"name":        "authored-" + uuid.NewString(),
		"permissions": []string{middleware.PermClientsWrite},
	})
	require.NoError(t, h.Create(c))
	require.Equal(t, http.StatusCreated, rec.Code)

	var role models.AdminRole
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &role))
	require.NotNil(t, role.CreatedBy, "created_by must be populated on new roles")
	assert.Equal(t, author.ID, *role.CreatedBy)
}

func TestRoleCreate_NonUUIDSubjectLeavesCreatedByNull(t *testing.T) {
	// If the caller's subject is not a user UUID (e.g. an API-key principal),
	// created_by is left NULL rather than failing the create.
	pool := roleTestPool(t)
	ctx := context.Background()
	org, err := repository.NewOrgRepository(pool).Create(ctx, "roleCB2-"+uuid.NewString(), "roleCB2-"+uuid.NewString(), nil)
	require.NoError(t, err)

	h := NewAdminDelegationHandler(pool)
	claims := &middleware.Claims{OrgID: org.ID.String(), Permissions: nil}
	claims.Subject = "not-a-uuid"

	c, rec := createRoleCtx(t, org.ID.String(), claims, map[string]any{
		"name":        "no-author-" + uuid.NewString(),
		"permissions": []string{middleware.PermClientsWrite},
	})
	require.NoError(t, h.Create(c))
	require.Equal(t, http.StatusCreated, rec.Code)

	var role models.AdminRole
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &role))
	assert.Nil(t, role.CreatedBy)
}

func TestEnsureSystemRoles_LeaveCreatedByNull(t *testing.T) {
	// System roles are seeded by Clavex, not authored by a human — created_by NULL.
	pool := roleTestPool(t)
	ctx := context.Background()
	org, err := repository.NewOrgRepository(pool).Create(ctx, "roleSys-"+uuid.NewString(), "roleSys-"+uuid.NewString(), nil)
	require.NoError(t, err)

	repo := repository.NewAdminRoleRepository(pool)
	require.NoError(t, repo.EnsureSystemRoles(ctx, org.ID))

	roles, err := repo.List(ctx, org.ID)
	require.NoError(t, err)
	require.NotEmpty(t, roles)
	for _, r := range roles {
		if r.IsSystem {
			assert.Nil(t, r.CreatedBy, "system role %s must have NULL created_by", r.Name)
		}
	}
}

func TestRoleUpdate_DelegatedAdminCannotBroadenLegacyRole(t *testing.T) {
	// A role created (legacy) with broad permissions can still be edited, but a
	// delegated admin editing it may not retain permissions they lack: future
	// updates must respect the subset constraint even for pre-existing roles.
	pool := roleTestPool(t)
	ctx := context.Background()
	org, err := repository.NewOrgRepository(pool).Create(ctx, "role3-"+uuid.NewString(), "role3-"+uuid.NewString(), nil)
	require.NoError(t, err)

	// Pre-existing broad role (as if created before the constraint existed).
	role, err := repository.NewAdminRoleRepository(pool).Create(ctx, org.ID, "broad-"+uuid.NewString(), nil,
		[]string{middleware.PermSecurityWrite, middleware.PermClientsWrite}, nil)
	require.NoError(t, err)

	h := NewAdminDelegationHandler(pool)
	delegated := &middleware.Claims{OrgID: org.ID.String(), Permissions: []string{middleware.PermClientsWrite}}

	// Attempt to keep security:write (not held) → 403.
	c, _ := updateRoleCtx(t, org.ID.String(), role.ID.String(), delegated, map[string]any{
		"name":        role.Name,
		"permissions": []string{middleware.PermClientsWrite, middleware.PermSecurityWrite},
	})
	he := httpErr(t, h.Update(c))
	assert.Equal(t, http.StatusForbidden, he.Code)
	assert.Contains(t, he.Message, middleware.PermSecurityWrite)

	// Narrowing to held-only permissions succeeds.
	c2, rec2 := updateRoleCtx(t, org.ID.String(), role.ID.String(), delegated, map[string]any{
		"name":        role.Name,
		"permissions": []string{middleware.PermClientsWrite},
	})
	require.NoError(t, h.Update(c2))
	assert.Equal(t, http.StatusOK, rec2.Code)
}
func TestSEC12AuthorityMatrix(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		perms                     []string
		super, adminGrant, stream bool
	}{
		{"delegated", []string{middleware.PermUsersWrite}, false, false, false},
		{"no grants", []string{}, false, false, false},
		{"reader", []string{middleware.PermAuditRead}, false, false, true},
		{"writer", []string{middleware.PermAuditWrite}, false, false, true},
		{"legacy", nil, false, true, true},
		{"installation", nil, true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := createRoleCtx(t, uuid.NewString(), nil, nil)
			admit122(t, c, c.Param("org_id"), tc.super, tc.perms)
			require.True(t, mayManageRole(c, "reader"))
			require.Equal(t, tc.super, mayManageRole(c, "super_admin"))
			require.Equal(t, tc.adminGrant, mayManageRole(c, "admin"))
			require.Equal(t, tc.stream, canReadAuditStream(tc.perms))
		})
	}
}

func TestSEC12TenantFlowAndAssignment(t *testing.T) {
	pool := roleTestPool(t)
	ctx := t.Context()
	orgs := repository.NewOrgRepository(pool)
	a, err := orgs.Create(ctx, "flowA", uuid.NewString(), nil)
	require.NoError(t, err)
	b, err := orgs.Create(ctx, "flowB", uuid.NewString(), nil)
	require.NoError(t, err)
	flows := repository.NewLoginFlowRepository(pool)
	flow, err := flows.Create(ctx, repository.CreateFlowParams{OrgID: a.ID, Name: "test"})
	require.NoError(t, err)
	steps := repository.UpsertStepsParams{FlowID: flow.ID, OrgID: a.ID, Steps: []repository.StepInput{{StepType: "require_mfa", IsActive: true, Config: json.RawMessage("{}")}}}
	_, err = flows.ReplaceSteps(ctx, steps)
	require.NoError(t, err)
	_, err = flows.ReplaceSteps(ctx, repository.UpsertStepsParams{FlowID: flow.ID, OrgID: b.ID})
	require.ErrorIs(t, err, pgx.ErrNoRows)
	current, err := flows.GetByID(ctx, a.ID, flow.ID)
	require.NoError(t, err)
	require.Len(t, current.Steps, 1)
	require.Equal(t, "require_mfa", current.Steps[0].StepType)
	user, err := repository.NewUserRepository(pool).Create(ctx, a.ID, uuid.NewString()+"@example.invalid", nil, nil)
	require.NoError(t, err)
	roles := repository.NewAdminRoleRepository(pool)
	role, err := roles.Create(ctx, a.ID, "auditor", nil, []string{middleware.PermAuditRead}, nil)
	require.NoError(t, err)
	assign := func(perms []string) error {
		c, _ := createRoleCtx(t, a.ID.String(), &middleware.Claims{IsAdmin: true, OrgID: a.ID.String(), Permissions: perms}, nil)
		c.SetParamNames("org_id", "user_id", "role_id")
		c.SetParamValues(a.ID.String(), user.ID.String(), role.ID.String())
		return NewAdminDelegationHandler(pool).AssignUserRole(c)
	}
	require.ErrorIs(t, assign([]string{middleware.PermDelegatedWrite}), echo.ErrForbidden)
	require.ErrorIs(t, roles.AssignChecked(ctx, a.ID, user.ID, role.ID, nil, []string{middleware.PermUsersRead}), pgx.ErrNoRows)
	list, err := roles.ListByUser(ctx, a.ID, user.ID)
	require.NoError(t, err)
	require.Empty(t, list)
	require.NoError(t, assign([]string{middleware.PermDelegatedWrite, middleware.PermAuditWrite}))
	list, err = roles.ListByUser(ctx, a.ID, user.ID)
	require.NoError(t, err)
	require.Len(t, list, 1)
}

func TestSEC122Management(t *testing.T) {
	pool := roleTestPool(t)
	ctx := t.Context()
	org, err := repository.NewOrgRepository(pool).Create(ctx, "Tenant", uuid.NewString(), nil)
	require.NoError(t, err)
	users := repository.NewUserRepository(pool)
	for _, n := range []string{"admin", "super_admin", "reader"} {
		_, err := users.CreateRole(ctx, org.ID, n, nil)
		require.NoError(t, err)
	}
	for _, tc := range []struct {
		name, role      string
		global, machine bool
		perms           []string
		success         bool
	}{
		{"system", "super_admin", true, false, nil, true},
		{"tenant", "admin", false, false, nil, true},
		{"local", "super_admin", false, false, nil, false},
		{"limited", "admin", false, false, []string{"users:write"}, false},
		{"machine", "admin", false, true, nil, false},
		{"installkey", "super_admin", true, true, nil, false},
		{"ordinary", "reader", false, true, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			email := tc.name + "@example.invalid"
			var b bytes.Buffer
			w := multipart.NewWriter(&b)
			f, err := w.CreateFormFile("file", "users.csv")
			require.NoError(t, err)
			_, err = fmt.Fprintf(f, "email,roles\n%s,%s\n", email, tc.role)
			require.NoError(t, err)
			require.NoError(t, w.Close())
			c, rec := createRoleCtx(t, org.ID.String(), nil, nil)
			req := httptest.NewRequest("POST", "/", &b)
			req.Header.Set("Content-Type", w.FormDataContentType())
			c.SetRequest(req)
			if tc.machine {
				id := &org.ID
				if tc.global {
					id = nil
				}
				c.Set("claims", middleware.APIKeyClaims(uuid.New(), id, nil, "read-write"))
			} else {
				admit122(t, c, org.ID.String(), tc.global, tc.perms)
			}
			err = NewImportHandler(pool).ImportUsers(c)
			if !tc.success {
				require.ErrorIs(t, err, echo.ErrForbidden)
				_, e := users.GetByEmail(ctx, org.ID, email)
				require.ErrorIs(t, e, pgx.ErrNoRows)
				return
			}
			require.NoError(t, err)
			require.Equal(t, 200, rec.Code)
			user, e := users.GetByEmail(ctx, org.ID, email)
			require.NoError(t, e)
			assigned, e := users.ListRolesByUser(ctx, user.ID)
			require.NoError(t, e)
			require.Len(t, assigned, 1)
			require.Equal(t, tc.role, assigned[0].Name)
		})
	}
}

func admit122(t *testing.T, c echo.Context, org string, super bool, perms []string) {
	t.Helper()
	cfg := &config.Config{}
	cfg.Auth.AdminSecret = uuid.NewString()
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": uuid.NewString(), "org_id": org, "is_admin": true, "is_super_admin": super, "permissions": perms, "exp": time.Now().Add(time.Minute).Unix()})
	raw, err := token.SignedString([]byte(cfg.Auth.AdminSecret))
	require.NoError(t, err)
	c.Request().Header.Set("Authorization", "Bearer "+raw)
	require.NoError(t, middleware.RequireAdminJWT(cfg)(func(echo.Context) error { return nil })(c))
	require.True(t, middleware.IsHumanManagement(c))
}

func TestSEC122Scope(t *testing.T) {
	for _, tc := range []struct {
		name, method string
		global       bool
		perms        []string
		allow        bool
	}{
		{"legacy", "DELETE", false, nil, true}, {"installation", "GET", true, nil, true},
		{"only_user", "GET", false, []string{"users:read"}, false},
		{"both", "GET", false, []string{"users:read", "sessions:read"}, true},
		{"no_revoke", "DELETE", false, []string{"users:write", "sessions:read"}, false},
		{"write", "DELETE", false, []string{"users:write", "sessions:write"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := uuid.NewString()
			c, _ := createRoleCtx(t, id, nil, nil)
			c.Request().Method = tc.method
			admit122(t, c, id, tc.global, tc.perms)
			done := func(echo.Context) error { return nil }
			require.Equal(t, tc.global, middleware.RequireSuperAdmin()(done)(c) == nil)
			guard := middleware.RequireResourcePermission("users")(middleware.RequireResourcePermission("sessions")(done))
			require.Equal(t, tc.allow, guard(c) == nil)
		})
	}
}

func TestSEC122AutoEnroll(t *testing.T) {
	pool := roleTestPool(t)
	ctx := t.Context()
	users := repository.NewUserRepository(pool)
	orgs := repository.NewOrgRepository(pool)
	org, err := orgs.Create(ctx, "enrollment", uuid.NewString(), nil)
	require.NoError(t, err)
	for _, name := range []string{"admin", "super_admin", "reader"} {
		role, e := users.CreateRole(ctx, org.ID, name, nil)
		require.NoError(t, e)
		u, e := users.Create(ctx, org.ID, uuid.NewString()+"@example.invalid", nil, nil)
		require.NoError(t, e)
		require.NoError(t, orgs.SetAutoEnrollConfig(ctx, org.ID, []string{"example.invalid"}, &role.ID))
		applyAutoEnrollRole(ctx, orgs, users, org.ID, u)
		roles, e := users.ListRolesByUser(ctx, u.ID)
		require.NoError(t, e)
		if name == "reader" {
			require.Len(t, roles, 1)
			require.Equal(t, role.ID, roles[0].ID)
		} else {
			require.Empty(t, roles)
		}
	}
}
func TestSEC122Provisioning(t *testing.T) {
	pool := roleTestPool(t)
	ctx := t.Context()
	h := NewOrgHandler(pool)
	users := repository.NewUserRepository(pool)
	orgs := repository.NewOrgRepository(pool)
	slug := "tenant-" + uuid.NewString()[:10]
	body := map[string]any{"slug": slug, "name": "Qualification", "admin_email": "owner@example.invalid", "plan": "community"}
	for _, global := range []bool{false, true} {
		c, rec := createRoleCtx(t, uuid.NewString(), nil, body)
		admit122(t, c, c.Param("org_id"), global, nil)
		err := middleware.RequireSuperAdmin()(h.Provision)(c)
		if !global {
			require.Error(t, err)
			_, e := orgs.GetBySlug(ctx, slug)
			require.ErrorIs(t, e, pgx.ErrNoRows)
			continue
		}
		require.NoError(t, err)
		require.Equal(t, 201, rec.Code)
	}
	org, err := orgs.GetBySlug(ctx, slug)
	require.NoError(t, err)
	admin, err := users.GetByEmail(ctx, org.ID, "owner@example.invalid")
	require.NoError(t, err)
	roles, err := users.ListRolesByUser(ctx, admin.ID)
	require.NoError(t, err)
	for _, r := range roles {
		require.NotEqual(t, "super_admin", r.Name)
	}
	require.True(t, hasTenantRole122(roles), "expected tenant admin assignment for provisioned administrator")
}
func hasTenantRole122(roles []*models.Role) bool {
	for _, r := range roles {
		if r.Name == "admin" {
			return true
		}
	}
	return false
}

func TestSEC123Appointment(t *testing.T) {
	pool := roleTestPool(t)
	ctx := t.Context()
	h := NewOrgHandler(pool)
	users := repository.NewUserRepository(pool)
	orgs := repository.NewOrgRepository(pool)
	email := uuid.NewString() + "@example.invalid"
	oldOrg, err := orgs.Create(ctx, "Other", uuid.NewString(), nil)
	require.NoError(t, err)
	previous, err := users.Create(ctx, oldOrg.ID, email, nil, nil)
	require.NoError(t, err)
	password := uuid.NewString()
	for _, machine := range []bool{false, true} {
		slug := "org-" + uuid.NewString()[:10]
		body := map[string]any{"slug": slug, "name": "Qualification", "admin_email": email, "plan": "community", "temp_password": password}
		invoke := func() (string, error) {
			c, _ := createRoleCtx(t, oldOrg.ID.String(), nil, body)
			if machine {
				c.Set("claims", middleware.APIKeyClaims(uuid.New(), nil, nil, "read-write"))
			} else {
				admit122(t, c, oldOrg.ID.String(), true, nil)
			}
			return middleware.ManagementActor(c), middleware.RequireSuperAdmin()(h.Provision)(c)
		}
		actor, err := invoke()
		require.NoError(t, err)
		org, err := orgs.GetBySlug(ctx, slug)
		require.NoError(t, err)
		user, err := users.GetByEmail(ctx, org.ID, email)
		require.NoError(t, err)
		require.NotEqual(t, previous.ID, user.ID)
		roles, err := users.ListRolesByUser(ctx, user.ID)
		require.NoError(t, err)
		if machine {
			require.Empty(t, roles)
			continue
		}
		require.Len(t, roles, 1)
		require.Equal(t, "admin", roles[0].Name)
		require.Equal(t, org.ID, roles[0].OrgID)
		if os.Getenv("SEC123_AUDIT_FIXTURE") == "1" {
			var count int
			require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM audit.audit_logs WHERE org_id=$1 AND resource_id=$2 AND action='organization.initial_admin_assigned' AND status='success' AND metadata->>'actor'=$3 AND metadata->>'role_id'=$4 AND metadata->>'role'='admin' AND position($5 in metadata::text)=0`, org.ID, user.ID.String(), actor, roles[0].ID.String(), password).Scan(&count))
			require.Equal(t, 1, count)
		}
		login := func() error {
			c, rec := createRoleCtx(t, org.ID.String(), nil, map[string]any{"org_slug": slug, "email": email, "password": password})
			cfg := &config.Config{}
			cfg.Auth.AdminSecret = uuid.NewString()
			e := NewAuthHandler(cfg, pool).Login(c)
			if e == nil {
				var meta adminLoginResponse
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &meta))
				require.False(t, meta.IsSuperAdmin)
				require.Equal(t, org.ID.String(), meta.OrgID)
				cookies := rec.Result().Cookies()
				require.NotEmpty(t, cookies)
				c.Request().AddCookie(cookies[0])
				require.NoError(t, middleware.RequireAdminJWT(cfg)(func(c echo.Context) error {
					require.True(t, middleware.IsHumanManagement(c))
					require.Error(t, middleware.RequireSuperAdmin()(func(echo.Context) error { return nil })(c))
					return nil
				})(c))
			}
			return e
		}
		require.NoError(t, login())
		require.NoError(t, users.UnassignRole(ctx, user.ID, roles[0].ID))
		_, err = invoke()
		var conflict *echo.HTTPError
		require.ErrorAs(t, err, &conflict)
		require.Equal(t, 409, conflict.Code)
		roles, err = users.ListRolesByUser(ctx, user.ID)
		require.NoError(t, err)
		require.Empty(t, roles)
		require.Error(t, login())
	}
	roles, err := users.ListRolesByUser(ctx, previous.ID)
	require.NoError(t, err)
	require.Empty(t, roles)
}
