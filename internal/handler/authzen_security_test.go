package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Inject only the revocation read failure. All other operations use the fixture.
type azFailedRead struct {
	redis.UniversalClient
	err error
}

func (r azFailedRead) Exists(context.Context, ...string) *redis.IntCmd {
	return redis.NewIntResult(0, r.err)
}

func TestAuthZenSubjectAndRevocation(t *testing.T) {
	f := vciFixture(t)
	ctx := context.Background()
	cfg := &config.Config{}
	cfg.Auth.IssuerBase = "https://issuer.example"
	store := session.NewStore(f.h.rdb)
	h := NewAuthZenHandler(cfg, f.pool, store, f.h.keys)
	cache := oidc.NewOrgSignerCacheFromKEK(f.pool, [32]byte{71}, f.h.keys).DisableAutoProvision()
	resolver := oidc.NewTenantKeyResolver(f.pool, f.h.keys, cache)
	h.SetTenantKeys(resolver)
	_, err := cache.GenerateForOrg(ctx, f.org.ID)
	require.NoError(t, err)
	signer, err := resolver.ForOrg(ctx, f.org.ID)
	require.NoError(t, err)
	other, err := f.h.orgs.Create(ctx, "Other", "az-"+uuid.NewString(), nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := f.pool.Exec(ctx, "DELETE FROM organizations WHERE id=$1", other.ID)
		require.NoError(t, err)
	})
	email := uuid.NewString() + "@example.test"
	local, err := h.users.Create(ctx, f.org.ID, email, nil, nil)
	require.NoError(t, err)
	foreign, err := h.users.Create(ctx, other.ID, email, nil, nil)
	require.NoError(t, err)
	inactive, err := h.users.Create(ctx, f.org.ID, "disabled-"+email, nil, nil)
	require.NoError(t, err)
	_, err = f.pool.Exec(ctx, "UPDATE users SET is_active=false WHERE id=$1", inactive.ID)
	require.NoError(t, err)
	role, err := h.users.CreateRole(ctx, f.org.ID, "reviewer", nil)
	require.NoError(t, err)
	require.NoError(t, h.users.AssignRole(ctx, local.ID, role.ID))
	group, err := h.groups.CreateWithMembers(ctx, f.org.ID, "operators", "", []uuid.UUID{local.ID})
	require.NoError(t, err)
	tc := &oidc.TokenConfig{Keys: signer, Issuer: cfg.Auth.IssuerBase + "/" + f.org.Slug, AccessTokenTTL: time.Minute}
	token, _, err := tc.IssueAccessToken("client", "openid", &oidc.UserClaims{UserID: local.ID.String(), OrgID: f.org.ID.String()}, nil, nil)
	require.NoError(t, err)
	_, jti, _, err := tc.VerifyAccessToken(token)
	require.NoError(t, err)
	require.NotEmpty(t, jti)
	attrs := func(id string) *httptest.ResponseRecorder {
		e := echo.New()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set(echo.HeaderAuthorization, "Bearer "+token)
		c := e.NewContext(req, rec)
		c.SetParamNames("org_slug", "sub")
		c.SetParamValues(f.org.Slug, id)
		if err := h.SubjectAttributes(c); err != nil {
			e.HTTPErrorHandler(err, c)
		}
		return rec
	}
	input := func(id, kind, res string) string {
		return fmt.Sprintf(`{"subject":{"type":"user","id":%q},"action":{"name":"member"},"resource":{"type":%q,"id":%q}}`, id, kind, res)
	}
	evaluate := func(body string) *httptest.ResponseRecorder { return tenantKeysHTTP(h.Evaluate, f.org, body, token) }
	doc := func(id string) string { return input(id, "document", "test") }
	missing := uuid.NewString()
	for _, resource := range []struct{ kind, id string }{{"document", "test"}, {"role", role.ID.String()}, {"group", group.ID.String()}} {
		t.Run(resource.kind, func(t *testing.T) {
			check := func(id string, allow bool) string {
				rec := evaluate(input(id, resource.kind, resource.id))
				require.Equal(t, 200, rec.Code)
				var res azEvalResponse
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &res))
				require.Equal(t, allow, res.Decision)
				return rec.Body.String()
			}
			check(local.ID.String(), true)
			check(email, true)
			check(inactive.ID.String(), false)
			require.JSONEq(t, check(missing, false), check(foreign.ID.String(), false))
		})
	}
	t.Run("attributes", func(t *testing.T) {
		for _, id := range []string{email, local.ID.String()} {
			r := attrs(id)
			require.Equal(t, 200, r.Code)
			var a azSubjectAttributes
			require.NoError(t, json.Unmarshal(r.Body.Bytes(), &a))
			require.Equal(t, local.ID.String(), a.SubjectID)
		}
		a, b := attrs(missing), attrs(foreign.ID.String())
		require.Equal(t, 404, a.Code)
		require.Equal(t, a.Code, b.Code)
		require.JSONEq(t, a.Body.String(), b.Body.String())
	})
	batch := func() *httptest.ResponseRecorder {
		body := `{"evaluations":[` + doc(email) + "," + doc(foreign.ID.String()) + "," + doc(missing) + "," + doc(inactive.ID.String()) + "," + doc(local.ID.String()) + "]}"
		return tenantKeysHTTP(h.EvaluateBatch, f.org, body, token)
	}
	t.Run("ordered", func(t *testing.T) {
		r := batch()
		require.Equal(t, 200, r.Code)
		var v azBatchEvalResponse
		require.NoError(t, json.Unmarshal(r.Body.Bytes(), &v))
		require.Len(t, v.Evaluations, 5)
		for i, want := range []bool{true, false, false, false, true} {
			require.Equal(t, want, v.Evaluations[i].Decision)
		}
		require.Equal(t, v.Evaluations[1], v.Evaluations[2])
	})
	t.Run("disabled_foreign", func(t *testing.T) {
		_, err := f.pool.Exec(ctx, "UPDATE users SET is_active=false WHERE id=$1", foreign.ID)
		require.NoError(t, err)
		require.JSONEq(t, evaluate(doc(missing)).Body.String(), evaluate(doc(foreign.ID.String())).Body.String())
	})
	checkStatus := func(t *testing.T, status int) {
		t.Helper()
		for _, r := range []*httptest.ResponseRecorder{evaluate(doc(email)), batch(), attrs(email)} {
			assert.Equal(t, status, r.Code)
			if status != 200 {
				assert.NotContains(t, r.Body.String(), email)
				assert.NotContains(t, r.Body.String(), "decision")
				assert.NotContains(t, r.Body.String(), "subject_id")
			}
		}
	}
	t.Run("dedicated_profile", func(t *testing.T) {
		original := token
		defer func() { token = original }()
		wag, err := oidc.IssueWAGAccessToken(signer, tc.Issuer, "https://resource.example", "wag:subject", "read", f.org.ID, uuid.New(), time.Now().Add(45*time.Second))
		require.NoError(t, err)
		token = wag
		checkStatus(t, 401)
	})
	for _, failure := range []struct {
		name string
		err  error
	}{{"unavailable", redis.ErrClosed}, {"timeout", context.DeadlineExceeded}} {
		t.Run(failure.name, func(t *testing.T) {
			h.store = session.NewStore(azFailedRead{f.h.rdb, failure.err})
			defer func() { h.store = store }()
			checkStatus(t, 503)
		})
	}
	t.Run("recovery", func(t *testing.T) { checkStatus(t, 200) })
	require.NoError(t, store.RevokeToken(ctx, jti, time.Minute))
	t.Run("revoked", func(t *testing.T) { checkStatus(t, 401) })
}
