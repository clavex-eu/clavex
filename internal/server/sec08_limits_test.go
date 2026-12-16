package server

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/license"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

func TestSEC08MountedBudget(t *testing.T) {
	if os.Getenv("SEC08_LAB") != "1" {
		t.Skip("requires dedicated two-tenant schema 231 fixture")
	}
	ctx := t.Context()
	db, err := pgxpool.New(ctx, os.Getenv("SEC08_DSN"))
	if err != nil {
		t.Fatal("lab pool")
	}
	defer db.Close()
	r := redis.NewClient(&redis.Options{Addr: os.Getenv("SEC08_REDIS")})
	defer r.Close()
	cfg := new(config.Config)
	cfg.Auth.AdminSecret = uuid.NewString()
	cfg.Auth.IssuerBase = "https://issuer.example.invalid"
	cfg.HTTP.BaseDomain = "example.invalid"
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "signer.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0600))
	keys, err := oidc.LoadKeySet(path)
	require.NoError(t, err)

	srv := New(cfg, db, r, keys, oidc.NewOrgSignerCacheFromKEK(db, [32]byte{42}, keys)).WithLicense(license.NewChecker(nil, nil, false))
	addr := fmt.Sprintf("[2001:db8::%x:%x]:443", uuid.New().ID()&65535, uuid.New().ID()&65535)
	for i, path := range []string{"/sec08-1/.well-known/openid-configuration", "/.well-known/oauth-authorization-server/sec08-1", "/sec08-1/.well-known/openid-configuration", "/sec08-2/.well-known/openid-configuration", "/healthz"} {
		req := httptest.NewRequest("GET", "https://issuer.example.invalid"+path, nil)
		req.RemoteAddr = addr
		w := httptest.NewRecorder()
		srv.echo.ServeHTTP(w, req)
		if w.Code != []int{200, 200, 429, 200, 200}[i] {
			t.Fatalf("step %d status %d", i, w.Code)
		}
		if i < 2 || i == 3 {
			var meta struct{ Issuer string }
			if json.Unmarshal(w.Body.Bytes(), &meta) != nil || meta.Issuer != cfg.Auth.IssuerBase+[]string{"/sec08-1", "/sec08-1", "", "/sec08-2"}[i] {
				t.Fatal("issuer")
			}
		}
	}
}

// Exercise the same middleware on two independent Echo routers and Redis
// connections. Downstream handlers are counters, not protocol simulations.
func TestSEC081SharedNAT(t *testing.T) {
	if os.Getenv("SEC081_ANALYTICS") != "1" {
		t.Skip("requires SEC081 traffic fixture")
	}
	db, err := pgxpool.New(t.Context(), os.Getenv("SEC08_DSN"))
	require.NoError(t, err)
	defer db.Close()
	var replicas []*echo.Echo
	var caches []*redis.Client
	for range 2 {
		r := redis.NewClient(&redis.Options{Addr: os.Getenv("SEC08_REDIS")})
		defer r.Close()
		caches = append(caches, r)
		e := echo.New()
		replicas = append(replicas, e)
		e.IPExtractor = trustedProxyIPExtractor([]string{"192.0.2.0/24"})
		limiter := middleware.NewOrgRateLimiter(r, repository.NewLoginHistoryRepository(db))
		budget := limiter.OrgGlobalRateLimit("org_slug", repository.NewOrgRepository(db).GetIDBySlug)
		ok := func(c echo.Context) error { return c.NoContent(204) }
		e.GET("/:org_slug/.well-known/openid-configuration", ok, budget)
		e.POST("/:org_slug/token", ok, budget, limiter.OrgTokenRateLimit("org_slug", repository.NewOrgRepository(db).GetIDBySlug))
		e.GET("/api/v1/:org_slug/wallet/request/:id", ok, budget)
		e.GET("/api/v1/organizations/:org_id/users", ok, limiter.OrgEndpointRateLimit("class:admin", "org_id", nil))
		e.GET("/healthz", ok)
		e.GET("/readyz", ok)
	}
	ip := fmt.Sprintf("2001:db8::%x:%x", uuid.New().ID()&65535, uuid.New().ID()&65535)
	calls := 0
	check := func(path string, want int) {
		method := "GET"
		if strings.HasSuffix(path, "/token") {
			method = "POST"
		}
		req := httptest.NewRequest(method, path, strings.NewReader(fmt.Sprintf("client_id=lab-%d", calls%5)))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = fmt.Sprintf("192.0.2.%d:443", 1+calls%2)
		req.Header.Set("X-Forwarded-For", ip)
		w := httptest.NewRecorder()
		replicas[calls%2].ServeHTTP(w, req)
		calls++
		require.Equal(t, want, w.Code, "call %d", calls)
	}
	for range 120 {
		check("/nat-default/.well-known/openid-configuration", 204)
	}
	check("/nat-default/token", 429)
	t.Log("default shared IP 120 admitted, subsequent token request limited")
	for range 80 {
		check("/nat-tuned/.well-known/openid-configuration", 204)
	}
	for range 8 {
		check("/nat-tuned/.well-known/openid-configuration", 429)
	}
	for range 100 {
		check("/nat-tuned/token", 204)
	}
	check("/nat-tuned/token", 429)
	for range 90 {
		check("/api/v1/nat-tuned/wallet/request/fixture", 204)
	}
	check("/api/v1/nat-tuned/wallet/request/fixture", 429)
	const admin = "/api/v1/organizations/00000000-0000-4000-8000-000000000004/users"
	for range 35 {
		check(admin, 204)
	}
	check(admin, 429)
	t.Log("tuned shared IP admitted 80 discovery, 100 token, 90 wallet, 35 administrative requests with independent class limits")
	for _, r := range caches {
		require.NoError(t, r.Close())
	}
	check("/nat-default/.well-known/openid-configuration", 204)
	check("/healthz", 204)
	check("/readyz", 204)
}
