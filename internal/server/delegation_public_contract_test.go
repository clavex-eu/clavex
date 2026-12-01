package server

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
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
	newClient := func(org uuid.UUID) (string, *rsa.PrivateKey) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		public, err := jwk.FromRaw(&key.PublicKey)
		require.NoError(t, err)
		require.NoError(t, public.Set(jwk.AlgorithmKey, jwa.PS256))
		set := jwk.NewSet()
		require.NoError(t, set.AddKey(public))
		serialized, err := json.Marshal(set)
		require.NoError(t, err)
		raw := json.RawMessage(serialized)
		row, _, err := clients.RegisterClient(ctx, repository.RegisterClientParams{
			OrgID: org, TokenEndpointAuthMethod: "private_key_jwt", JWKS: &raw,
			GrantTypes:   []string{"authorization_code", "urn:ietf:params:oauth:grant-type:token-exchange"},
			RedirectURIs: []string{"https://rp.example.invalid/callback"}, Scopes: []string{"openid"},
		})
		require.NoError(t, err)
		return row.ClientID, key
	}
	sourceApp, sourceKey := newClient(src.ID)
	targetApp, targetKey := newClient(target.ID)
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
	cfg.Auth.AccessTokenTTL = 300
	cfg.Auth.RefreshTokenTTL = 3600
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
	userRepo := repository.NewUserRepository(lab)
	user, err := userRepo.Create(ctx, src.ID, "subscriber@example.invalid", nil, nil)
	require.NoError(t, err)
	password := uuid.NewString() + uuid.NewString()
	require.NoError(t, userRepo.SetPassword(ctx, user.ID, password))
	browser := func(method, path string, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "https://"+cfg.HTTP.BaseDomain+path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://"+cfg.HTTP.BaseDomain)
		for _, cookie := range cookies {
			req.AddCookie(cookie)
		}
		resp := httptest.NewRecorder()
		srv.echo.ServeHTTP(resp, req)
		return resp
	}
	assertion := func(slug, client string, key *rsa.PrivateKey, form url.Values) url.Values {
		t.Helper()
		now := time.Now()
		raw, err := jwt.NewWithClaims(jwt.SigningMethodPS256, jwt.RegisteredClaims{Issuer: client, Subject: client, Audience: jwt.ClaimStrings{cfg.Auth.IssuerBase + "/" + slug}, IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)), ID: uuid.NewString()}).SignedString(key)
		require.NoError(t, err)
		form.Set("client_id", client)
		form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		form.Set("client_assertion", raw)
		return form
	}
	source := func(path string, form url.Values) *httptest.ResponseRecorder {
		return browser(http.MethodPost, "/"+src.Slug+path, assertion(src.Slug, sourceApp, sourceKey, form))
	}
	verifier := strings.Repeat("v", 64)
	hash := sha256.Sum256([]byte(verifier))
	redirect := "https://rp.example.invalid/callback"
	authorize := "/" + src.Slug + "/authorize"
	start := browser(http.MethodGet, authorize+"?"+url.Values{"client_id": {sourceApp}, "response_type": {"code"}, "redirect_uri": {redirect}, "scope": {"openid"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(hash[:])}, "code_challenge_method": {"S256"}}.Encode(), nil)
	require.Equal(t, 200, start.Code)
	extract := func(body, name string) string {
		t.Helper()
		_, tail, seen := strings.Cut(body, `name="`+name+`" value="`)
		require.True(t, seen, "expected browser form field %s", name)
		value, _, _ := strings.Cut(tail, `"`)
		return value
	}
	login := browser(http.MethodPost, authorize, url.Values{"login_session_id": {extract(start.Body.String(), "login_session_id")}, "email": {user.Email}, "password": {password}})
	require.Equal(t, 302, login.Code, "browser login")
	loc, err := url.Parse(login.Header().Get("Location"))
	require.NoError(t, err)
	code := loc.Query().Get("code")
	require.NotEmpty(t, code, "authorization code")
	exchanged := source("/token", url.Values{"grant_type": {"authorization_code"}, "redirect_uri": {redirect}, "code": {code}, "code_verifier": {verifier}})
	require.Equal(t, 200, exchanged.Code, "authorization code exchange")
	var parent oidc.TokenSet
	require.NoError(t, json.Unmarshal(exchanged.Body.Bytes(), &parent))
	intent := source("/delegation/intents", url.Values{"binding_id": {binding.ID.String()}, "parent_token": {parent.AccessToken}, "duration_seconds": {"90"}, "scope": {"openid"}})
	require.Equal(t, 201, intent.Code, "create delegation intent: %s", intent.Body.String())
	var pending struct {
		ID uuid.UUID `json:"intent_id"`
	}
	require.NoError(t, json.Unmarshal(intent.Body.Bytes(), &pending))
	consentPath := "/" + src.Slug + "/delegation/consent/" + pending.ID.String()
	cookies := login.Result().Cookies()
	consent := browser(http.MethodGet, consentPath, nil, cookies...)
	require.Equal(t, 200, consent.Code)
	approved := browser(http.MethodPost, consentPath, url.Values{"csrf": {extract(consent.Body.String(), "csrf")}, "decision": {"approve"}}, cookies...)
	require.Equal(t, 200, approved.Code)
	observed := source("/delegation/intents/"+pending.ID.String()+"/status", url.Values{})
	require.Equal(t, 200, observed.Code)
	var grant struct {
		ID uuid.UUID `json:"grant_id"`
	}
	require.NoError(t, json.Unmarshal(observed.Body.Bytes(), &grant))
	require.NotEqual(t, uuid.Nil, grant.ID)
	proofForm := func() url.Values {
		return url.Values{"binding_id": {binding.ID.String()}, "grant_id": {grant.ID.String()}, "parent_token": {parent.AccessToken}, "scope": {"openid"}}
	}
	issued := source("/delegation/assertions", proofForm())
	require.Equal(t, 200, issued.Code, "issue proof")
	var proof struct {
		Assertion string `json:"delegation_assertion"`
	}
	require.NoError(t, json.Unmarshal(issued.Body.Bytes(), &proof))
	resourceToken := browser(http.MethodPost, "/"+target.Slug+"/token", assertion(target.Slug, targetApp, targetKey, url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "subject_token_type": {delegation.SubjectTokenType}, "subject_token": {proof.Assertion}, "audience": {targetApp}, "scope": {"openid"}}))
	require.Equal(t, 200, resourceToken.Code, "redeem issued proof")
	var result struct {
		AccessToken string `json:"access_token"`
	}
	require.NoError(t, json.Unmarshal(resourceToken.Body.Bytes(), &result))
	// Independently verify the resource token's application, tenant and signature.
	claims := jwt.MapClaims{}
	token, err := jwt.ParseWithClaims(result.AccessToken, claims, func(*jwt.Token) (any, error) { return keys.PublicKey(), nil }, jwt.WithValidMethods([]string{"PS256"}), jwt.WithIssuer(cfg.Auth.IssuerBase+"/"+target.Slug), jwt.WithAudience(targetApp), jwt.WithExpirationRequired())
	require.NoError(t, err)
	require.True(t, token.Valid)
	require.Equal(t, target.ID.String(), claims["org_id"])
	require.Equal(t, "openid", claims["scope"])
	revoked := call(target.ID, "/"+binding.ID.String()+"/revoke", b, second.Header().Get("ETag"), nil, http.StatusOK)
	require.NoError(t, json.Unmarshal(revoked.Body.Bytes(), &binding))
	require.True(t, binding.Revoked)
	require.NotEqual(t, 200, source("/delegation/assertions", proofForm()).Code)
}
