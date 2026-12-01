package server

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/oid4w"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestPublicVCTMetadataCatchAll(t *testing.T) {
	dsn, addr := os.Getenv("PUBLIC_VCT_TEST_DSN"), os.Getenv("PUBLIC_VCT_TEST_REDIS")
	if dsn == "" || addr == "" {
		t.Skip("isolated public schema and Redis required")
	}
	db, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	require.Equal(t, "127.0.0.1", db.ConnConfig.Host)
	require.Equal(t, "clavex_rel03_consumer", db.ConnConfig.Database)
	require.True(t, strings.HasPrefix(addr, "127.0.0.1:"))
	db.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	ctx := t.Context()
	pool, err := pgxpool.NewWithConfig(ctx, db)
	require.NoError(t, err)
	defer pool.Close()
	cache := redis.NewClient(&redis.Options{Addr: addr})
	defer cache.Close()

	cfg := &config.Config{}
	cfg.Auth.IssuerBase = "https://issuer.example"
	cfg.Auth.AdminSecret = rand.Text() + rand.Text()
	signer, err := oidc.LoadKeySet(newSwedenTestKey(t, t.TempDir(), "vct", x509.KeyUsageDigitalSignature, false).keyPath)
	require.NoError(t, err)
	srv := New(cfg, pool, cache, signer)
	org, err := repository.NewOrgRepository(pool).Create(ctx, "VCT fixture", "vct-"+strings.ToLower(rand.Text()[:8]), nil)
	require.NoError(t, err)

	path := "/vct/public/" + org.Slug
	vct := cfg.Auth.IssuerBase + path
	desc := "Public credential description"
	_, err = repository.NewOID4WRepository(pool).CreateCredentialConfig(ctx, org.ID, vct, "Public credential", &desc,
		map[string]any{"given_name": "profile.given_name"}, 600, "identity", nil)
	require.NoError(t, err)

	get := func(path string) *httptest.ResponseRecorder {
		t.Helper()
		response := httptest.NewRecorder()
		srv.echo.ServeHTTP(response, httptest.NewRequest(http.MethodGet, cfg.Auth.IssuerBase+path, nil))
		return response
	}
	response := get(path)
	require.Equal(t, http.StatusOK, response.Code)
	require.Equal(t, "application/json", strings.SplitN(response.Header().Get("Content-Type"), ";", 2)[0])
	var metadata oid4w.TypeMetadata
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &metadata))
	require.Equal(t, vct, metadata.VCT)
	require.Equal(t, "Public credential", metadata.Name)
	require.Equal(t, desc, metadata.Description)
	require.Len(t, metadata.Claims, 1)
	require.Equal(t, []string{"given_name"}, metadata.Claims[0].Path)
	require.NotContains(t, response.Body.String(), "profile.given_name")
	require.Equal(t, http.StatusNotFound, get(path+"/missing").Code)
}
