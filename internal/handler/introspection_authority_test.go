package handler

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

type lateIntrospectionFill struct {
	redis.UniversalClient
	key              string
	entered, release chan struct{}
	once             sync.Once
}

func (r *lateIntrospectionFill) SetEx(ctx context.Context, key string, value interface{}, ttl time.Duration) *redis.StatusCmd {
	if key == r.key {
		r.once.Do(func() { close(r.entered); <-r.release })
	}
	return r.UniversalClient.SetEx(ctx, key, value, ttl)
}

type failedIntrospectionAuthority struct{ redis.UniversalClient }

func (r failedIntrospectionAuthority) Exists(ctx context.Context, keys ...string) *redis.IntCmd {
	return redis.NewIntResult(0, errors.New("isolated authority unavailable"))
}

func TestIntrospectionLateFillAndUnavailableAuthority(t *testing.T) {
	ctx := context.Background()
	pool := hdlrPool(t)
	rd := vciTestRedis(t)
	cfg := &config.Config{}
	cfg.Auth.IssuerBase = "https://issuer.example"
	cfg.Auth.AccessTokenTTL = 300
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	file := filepath.Join(t.TempDir(), "key.pem")
	require.NoError(t, os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0600))
	signer, err := oidc.LoadKeySet(file)
	require.NoError(t, err)
	h := NewOIDCHandler(cfg, pool, rd, signer)
	org, err := h.orgs.Create(ctx, "Isolated authority regression", "authority-"+uuid.NewString(), nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := pool.Exec(ctx, "DELETE FROM identity.organizations WHERE id=$1", org.ID)
		require.NoError(t, err)
	})
	cl, secret, err := h.clients.Create(ctx, org.ID, "", "owner", []string{}, nil, nil, nil, nil, false)
	require.NoError(t, err)
	tc, err := h.verificationTC(ctx, cfg.Auth.IssuerBase+"/"+org.Slug, org.Slug)
	require.NoError(t, err)
	raw, _, err := tc.IssueAccessToken(cl.ClientID, "read", nil, nil, nil)
	require.NoError(t, err)
	e := echo.New()
	e.POST("/:org_slug/introspect", h.Introspect)
	e.POST("/:org_slug/revoke", h.Revoke)
	e.GET("/:org_slug/userinfo", h.UserInfo)
	request := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/"+org.Slug+path, strings.NewReader(url.Values{"token": {raw}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(cl.ClientID, secret)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		return rec
	}
	cache := introspectCacheKey(tc.Issuer, raw)
	late := &lateIntrospectionFill{UniversalClient: rd, key: cache, entered: make(chan struct{}), release: make(chan struct{})}
	h.rdb = late
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- request("/introspect") }()
	select {
	case <-late.entered:
	case <-time.After(10 * time.Second):
		close(late.release)
		t.Fatal("cache fill boundary not reached")
	}
	revoked := request("/revoke")
	close(late.release)
	require.Equal(t, 200, revoked.Code)
	select {
	case first := <-done:
		require.Equal(t, 200, first.Code)
	case <-time.After(10 * time.Second):
		t.Fatal("in-flight introspection did not finish")
	}
	cached, err := rd.Get(ctx, cache).Bytes()
	require.NoError(t, err)
	var stale oidc.IntrospectionResponse
	require.NoError(t, json.Unmarshal(cached, &stale))
	require.True(t, stale.Active, "exercise an actual late positive fill after revocation")
	next := request("/introspect")
	require.Equal(t, 200, next.Code)
	var denied oidc.IntrospectionResponse
	require.NoError(t, json.Unmarshal(next.Body.Bytes(), &denied))
	require.False(t, denied.Active)
	user, err := h.users.Create(ctx, org.ID, uuid.NewString()+"@example.invalid", nil, nil)
	require.NoError(t, err)
	userRaw, _, err := tc.IssueAccessToken(cl.ClientID, "openid profile", &oidc.UserClaims{UserID: user.ID.String(), OrgID: org.ID.String(), Email: user.Email}, nil, nil)
	require.NoError(t, err)
	userinfo := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/"+org.Slug+"/userinfo", nil)
		req.Header.Set("Authorization", "Bearer "+userRaw)
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		return rec
	}
	require.Equal(t, 200, userinfo().Code)
	h.store = session.NewStore(failedIntrospectionAuthority{rd})
	require.NoError(t, rd.Del(ctx, cache).Err())
	next = request("/introspect")
	require.Equal(t, 200, next.Code)
	require.NoError(t, json.Unmarshal(next.Body.Bytes(), &denied))
	require.False(t, denied.Active)
	require.Equal(t, 401, userinfo().Code)
}
