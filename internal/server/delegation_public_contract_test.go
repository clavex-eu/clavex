package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/delegation"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestPublicMountedDelegationApprovals(t *testing.T) {
	adminDSN, runtimeDSN, redisURL := os.Getenv("TEST_DATABASE_URL"), os.Getenv("TEST_DATABASE_URL_RUNTIME"), os.Getenv("TEST_REDIS_URL")
	if adminDSN == "" || runtimeDSN == "" || redisURL == "" {
		t.Skip("requires isolated public PostgreSQL and Redis and the restricted runtime role")
	}
	ctx := t.Context()
	pools := make([]*pgxpool.Pool, 0, 2)
	for _, dsn := range []string{adminDSN, runtimeDSN} {
		db, err := pgxpool.ParseConfig(dsn)
		require.NoError(t, err)
		require.Equal(t, "127.0.0.1", db.ConnConfig.Host)
		require.Equal(t, "clavex_rel03_delegation", db.ConnConfig.Database)
		db.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
		pool, err := pgxpool.NewWithConfig(ctx, db)
		require.NoError(t, err)
		t.Cleanup(pool.Close)
		pools = append(pools, pool)
	}
	lab, runtime := pools[0], pools[1]
	options, err := redis.ParseURL(redisURL)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(options.Addr, "127.0.0.1:"))
	cache := redis.NewClient(options)
	t.Cleanup(func() { _ = cache.Close() })

	orgs, clients := repository.NewOrgRepository(lab), repository.NewClientRepository(lab)
	src, err := orgs.Create(ctx, "Fixture source", "rel03-source-"+uuid.NewString(), nil)
	require.NoError(t, err)
	target, err := orgs.Create(ctx, "Fixture target", "rel03-target-"+uuid.NewString(), nil)
	require.NoError(t, err)
	newClient := func(org uuid.UUID) string {
		row, _, err := clients.RegisterClient(ctx, repository.RegisterClientParams{
			OrgID: org, TokenEndpointAuthMethod: "private_key_jwt",
			GrantTypes:   []string{"authorization_code", "urn:ietf:params:oauth:grant-type:token-exchange"},
			RedirectURIs: []string{"https://rp.example.invalid/callback"}, Scopes: []string{"openid"},
		})
		require.NoError(t, err)
		return row.ClientID
	}
	sourceApp, targetApp := newClient(src.ID), newClient(target.ID)
	trust, err := repository.NewCrossOrgTrustRepository(lab).Create(ctx, src.ID, target.ID, []string{"openid"}, []string{targetApp}, nil, false, "fixture")
	require.NoError(t, err)
	info, err := cache.Info(ctx, "server").Result()
	require.NoError(t, err)
	var run string
	for _, line := range strings.Split(info, "\n") {
		if value, ok := strings.CutPrefix(line, "run_id:"); ok {
			run = strings.TrimSpace(value)
		}
	}
	require.NotEmpty(t, run)

	pin := delegation.Gate{Enabled: true, InstallationID: uuid.New(), Lineage: uuid.New(), Epoch: uuid.NewString(), NotBefore: time.Now().Add(-time.Minute)}
	marker := run + ":" + pin.InstallationID.String()
	require.NoError(t, cache.Set(ctx, "delegation:continuity:"+pin.InstallationID.String(), marker, time.Hour).Err())
	_, err = lab.Exec(ctx, `INSERT INTO identity.delegation_fences
		(installation_id, security_domain, lineage, epoch, state, not_before, redis_marker)
		VALUES ($1,'cross-org-delegation',$2,$3,'ACTIVE',$4,$5)`, pin.InstallationID, pin.Lineage, pin.Epoch, pin.NotBefore, marker)
	require.NoError(t, err)
	pinPath := filepath.Join(t.TempDir(), "pin.json")
	body, err := json.Marshal(pin)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(pinPath, body, 0600))
	testKey := newSwedenTestKey(t, t.TempDir(), "issuer", 0, false)
	keys, err := oidc.LoadKeySet(testKey.keyPath)
	require.NoError(t, err)
	cfg := &config.Config{}
	cfg.Auth.AdminSecret = uuid.NewString() + uuid.NewString()
	cfg.Auth.IssuerBase = "https://issuer.example.invalid"
	cfg.HTTP.BaseDomain = "issuer.example.invalid"
	cfg.Auth.DelegationGateFile = pinPath
	srv := New(cfg, runtime, cache, keys)
	t.Cleanup(func() { repository.SetDispatcher(nil) })

	bearer := func(org uuid.UUID) string {
		user, err := repository.NewUserRepository(lab).Create(ctx, org, "fixture-admin@example.invalid", nil, nil)
		require.NoError(t, err)
		raw, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
			"sub": user.ID.String(), "org_id": org.String(), "is_admin": true, "exp": time.Now().Add(time.Hour).Unix(),
		}).SignedString([]byte(cfg.Auth.AdminSecret))
		require.NoError(t, err)
		return raw
	}
	a, b := bearer(src.ID), bearer(target.ID)
	call := func(org uuid.UUID, suffix, token, match string, input any, want int) *httptest.ResponseRecorder {
		t.Helper()
		raw, err := json.Marshal(input)
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/organizations/"+org.String()+"/delegation-bindings"+suffix, bytes.NewReader(raw))
		req.Host = cfg.HTTP.BaseDomain
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if match != "" {
			req.Header.Set("If-Match", match)
		}
		res := httptest.NewRecorder()
		srv.echo.ServeHTTP(res, req)
		require.Equal(t, want, res.Code, "%s", res.Body)
		return res
	}
	policy := delegation.Spec{AuthorityMode: delegation.FreshParent, AuthorizationBasis: delegation.UserConsent,
		SourceClient: sourceApp, ActorClient: targetApp, Resource: targetApp, Scopes: []string{"openid"},
		MaxTokenTTL: 10, ProofTTL: 20, MaxGrantTTL: 120, ExpiresAt: time.Now().Add(time.Hour)}
	input := map[string]any{"trust_id": trust.ID, "spec": policy}
	call(src.ID, "", "", "", input, http.StatusUnauthorized)
	call(src.ID, "", b, "", input, http.StatusForbidden)
	created := call(src.ID, "", a, "", input, http.StatusCreated)
	var binding delegation.Binding
	require.NoError(t, json.Unmarshal(created.Body.Bytes(), &binding))
	require.False(t, binding.ApprovedA)
	require.False(t, binding.ApprovedB)
	approval := "/" + binding.ID.String() + "/approve"
	first := call(src.ID, approval, a, created.Header().Get("ETag"), nil, http.StatusOK)
	require.NoError(t, json.Unmarshal(first.Body.Bytes(), &binding))
	require.True(t, binding.ApprovedA)
	require.False(t, binding.ApprovedB)
	second := call(target.ID, approval, b, first.Header().Get("ETag"), nil, http.StatusOK)
	require.NoError(t, json.Unmarshal(second.Body.Bytes(), &binding))
	require.True(t, binding.ApprovedA)
	require.True(t, binding.ApprovedB)
	revoked := call(target.ID, "/"+binding.ID.String()+"/revoke", b, second.Header().Get("ETag"), nil, http.StatusOK)
	require.NoError(t, json.Unmarshal(revoked.Body.Bytes(), &binding))
	require.True(t, binding.Revoked)
}
