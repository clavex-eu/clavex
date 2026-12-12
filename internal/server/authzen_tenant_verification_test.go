package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

// Exercise the real composition/router: manually injecting keys into a standalone
// AuthZEN handler would miss the public-only wiring regression.
func TestAuthZENTenantVerificationComposition(t *testing.T) {
	dsn, redisURL := os.Getenv("TEST_DATABASE_URL"), os.Getenv("TEST_REDIS_URL")
	if dsn == "" || redisURL == "" {
		t.Skip("explicit PostgreSQL/Redis integration services required; skip is not verified")
	}
	ctx := context.Background()
	pc, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	pc.MaxConns = 4
	pc.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	require.NoError(t, err)
	defer pool.Close()
	ro, err := redis.ParseURL(redisURL)
	require.NoError(t, err)
	rdb := redis.NewClient(ro)
	defer rdb.Close()
	orgs := repository.NewOrgRepository(pool)
	a, err := orgs.Create(ctx, "AuthZEN A", "az-a-"+uuid.NewString(), nil)
	require.NoError(t, err)
	b, err := orgs.Create(ctx, "AuthZEN B", "az-b-"+uuid.NewString(), nil)
	require.NoError(t, err)
	defer func() {
		_, e := pool.Exec(ctx, "DELETE FROM identity.organizations WHERE id=$1 OR id=$2", a.ID, b.ID)
		require.NoError(t, e)
	}()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	file := filepath.Join(t.TempDir(), "key.pem")
	require.NoError(t, os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0600))
	global, err := oidc.LoadKeySet(file)
	require.NoError(t, err)
	cache := oidc.NewOrgSignerCacheFromKEK(pool, [32]byte{85}, global)
	_, err = cache.GenerateForOrg(ctx, a.ID)
	require.NoError(t, err)
	_, err = cache.GenerateForOrg(ctx, b.ID)
	require.NoError(t, err)
	sa, err := cache.Resolve(ctx, a.ID)
	require.NoError(t, err)
	sb, err := cache.Resolve(ctx, b.ID)
	require.NoError(t, err)
	cfg := &config.Config{}
	cfg.Auth.AdminSecret = strings.Repeat("x", 40)
	cfg.Auth.IssuerBase = "https://issuer.example"
	cfg.HTTP.BaseDomain = "issuer.example"
	srv := New(cfg, pool, rdb, global, cache)
	// Registered caller fixture; no new audience/scope policy is introduced.
	client, _, err := repository.NewClientRepository(pool).Create(ctx, a.ID, "", "AuthZEN PEP", []string{"https://rp.example/cb"}, nil, []string{"client_credentials"}, nil, nil, false)
	require.NoError(t, err)
	tc := &oidc.TokenConfig{Keys: sa, Issuer: cfg.Auth.IssuerBase + "/" + a.Slug, AccessTokenTTL: time.Minute}
	valid, jti, err := tc.IssueAccessToken(client.ClientID, "openid", nil, nil, nil)
	require.NoError(t, err)
	body := `{"subject":{"type":"user","id":"unassigned@example.test"},"resource":{"type":"document","id":"synthetic"},"action":{"name":"read"}}`
	call := func(raw string) int {
		req := httptest.NewRequest(http.MethodPost, "/"+a.Slug+"/access/v1/evaluation", strings.NewReader(body))
		req.Host = "issuer.example"
		req.Header.Set("Content-Type", "application/json")
		if raw != "" {
			req.Header.Set("Authorization", "Bearer "+raw)
		}
		rec := httptest.NewRecorder()
		srv.echo.ServeHTTP(rec, req)
		return rec.Code
	}
	require.Equal(t, 200, call(valid), "tenant-signed registered caller reaches evaluation")
	sign := func(signer oidc.Signer, issuer, kid string, expiry time.Time) string {
		tok, e := jwt.NewBuilder().Issuer(issuer).Subject(client.ClientID).Audience([]string{client.ClientID}).JwtID(uuid.NewString()).IssuedAt(time.Now().Add(-time.Minute)).Expiration(expiry).Claim("scope", "openid").Build()
		require.NoError(t, e)
		headers := jws.NewHeaders()
		require.NoError(t, headers.Set(jws.KeyIDKey, kid))
		require.NoError(t, headers.Set(jws.TypeKey, "at+jwt"))
		raw, e := jwt.Sign(tok, jwt.WithKey(jwa.PS256, signer.CryptoSigner(), jws.WithProtectedHeaders(headers)))
		require.NoError(t, e)
		return string(raw)
	}
	for _, entry := range []struct{ name, raw string }{
		{"no credential", ""}, {"malformed credential", "not-a-token"},
		{"other tenant", sign(sb, cfg.Auth.IssuerBase+"/"+b.Slug, sb.KID(), time.Now().Add(time.Minute))},
		{"other tenant forged issuer", sign(sb, tc.Issuer, sb.KID(), time.Now().Add(time.Minute))},
		{"wrong issuer", sign(sa, "https://wrong.example", sa.KID(), time.Now().Add(time.Minute))},
		{"unknown kid", sign(sa, tc.Issuer, uuid.NewString(), time.Now().Add(time.Minute))},
		{"invalid signature same kid", sign(sb, tc.Issuer, sa.KID(), time.Now().Add(time.Minute))},
		{"expired", sign(sa, tc.Issuer, sa.KID(), time.Now().Add(-time.Minute))},
		{"global fallback forbidden", sign(global, tc.Issuer, global.KID(), time.Now().Add(time.Minute))},
	} {
		t.Run(entry.name, func(t *testing.T) { require.Equal(t, 401, call(entry.raw)) })
	}
	require.NoError(t, session.NewStore(rdb).RevokeToken(ctx, jti, time.Minute))
	require.Equal(t, 401, call(valid))
	require.NoError(t, rdb.Del(ctx, "clavex:revoked:"+jti).Err())
	grace, _, err := tc.IssueAccessToken(client.ClientID, "openid", nil, nil, nil)
	require.NoError(t, err)
	old := sa.KID()
	_, err = cache.RotateForOrg(ctx, a.ID)
	require.NoError(t, err)
	require.Equal(t, 200, call(grace), "retired key remains valid during grace")
	_, err = pool.Exec(ctx, "UPDATE signing_keys SET expires_at=now()-interval '1 second' WHERE org_id=$1 AND kid=$2 AND status='retired'", a.ID, old)
	require.NoError(t, err)
	require.Equal(t, 401, call(grace), "expired grace key excluded")
	current, err := cache.Resolve(ctx, a.ID)
	require.NoError(t, err)
	tc.Keys = current
	fresh, _, err := tc.IssueAccessToken(client.ClientID, "openid", nil, nil, nil)
	require.NoError(t, err)
	require.Equal(t, 200, call(fresh))
	_, err = pool.Exec(ctx, "UPDATE signing_keys SET key_enc=$2 WHERE org_id=$1 AND status='active' AND key_use='sig' AND pqc_algorithm IS NULL", a.ID, []byte("invalid ciphertext"))
	require.NoError(t, err)
	require.Equal(t, 503, call(fresh), "corrupt tenant custody fails closed without global fallback")
}
