package server

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestMountedWalletPresentationContracts(t *testing.T) {
	dsn, address := os.Getenv("PUBLIC_VCT_TEST_DSN"), os.Getenv("PUBLIC_VCT_TEST_REDIS")
	if dsn == "" || address == "" {
		t.Skip("isolated public schema and Redis required")
	}
	db, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	require.Equal(t, "127.0.0.1", db.ConnConfig.Host)
	require.Equal(t, "clavex_rel03_consumer", db.ConnConfig.Database)
	require.True(t, strings.HasPrefix(address, "127.0.0.1:"))
	db.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	pool, err := pgxpool.NewWithConfig(t.Context(), db)
	require.NoError(t, err)
	defer pool.Close()
	cache := redis.NewClient(&redis.Options{Addr: address})
	defer cache.Close()

	cfg := &config.Config{}
	cfg.Auth.IssuerBase = "https://issuer.example"
	cfg.Auth.AdminSecret = rand.Text() + rand.Text()
	keys, err := oidc.LoadKeySet(newSwedenTestKey(t, t.TempDir(), "wallet", x509.KeyUsageDigitalSignature, false).keyPath)
	require.NoError(t, err)
	srv := New(cfg, pool, cache, keys)
	org, err := repository.NewOrgRepository(pool).Create(t.Context(), "Wallet fixture", "wallet-"+strings.ToLower(rand.Text()[:8]), nil)
	require.NoError(t, err)
	user, err := repository.NewUserRepository(pool).Create(t.Context(), org.ID, "wallet-operator@example.invalid", nil, nil)
	require.NoError(t, err)
	admin, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub": user.ID.String(), "org_id": org.ID.String(), "is_admin": true,
		"exp": time.Now().Add(time.Hour).Unix(),
	}).SignedString([]byte(cfg.Auth.AdminSecret))
	require.NoError(t, err)
	call := func(method, path, body, auth, contentType string, status int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, cfg.Auth.IssuerBase+path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if auth != "" {
			req.Header.Set("Authorization", "Bearer "+auth)
		}
		rec := httptest.NewRecorder()
		srv.echo.ServeHTTP(rec, req)
		require.Equal(t, status, rec.Code, "%s %s", method, path)
		require.True(t, strings.HasPrefix(rec.Header().Get("Content-Type"), contentType), "%s %s", method, path)
		return rec
	}
	const jsonType = "application/json"
	publicPath := "/" + org.Slug
	adminPath := "/api/v1/organizations/" + org.ID.String()
	vp := call("POST", publicPath+"/wallet/request", `{"response_mode":"direct_post","presentation_definition":{"id":"fixture","input_descriptors":[]}}`, "", jsonType, 201)
	var presentation struct {
		RequestID string `json:"request_id"`
	}
	require.NoError(t, json.Unmarshal(vp.Body.Bytes(), &presentation))
	require.NotEmpty(t, presentation.RequestID)
	reqPath := publicPath + "/wallet/request/" + presentation.RequestID
	call("GET", reqPath, "", "", "application/oauth-authz-req+jwt", 200)
	call("GET", reqPath+"/qr", "", "", "image/png", 200)
	state := call("GET", reqPath+"/status", "", "", jsonType, 200)
	require.JSONEq(t, `{"status":"pending"}`, state.Body.String())
	call("GET", adminPath+"/oid4vp/sessions/"+presentation.RequestID, "", admin, jsonType, 200)

	started := call("POST", publicPath+"/mdoc/proximity/start", `{}`, "", jsonType, 201)
	var proximity struct {
		ID        string `json:"session_id"`
		RequestID string `json:"request_id"`
		QRPage    string `json:"qr_page_url"`
		StatusURL string `json:"status_url"`
	}
	require.NoError(t, json.Unmarshal(started.Body.Bytes(), &proximity))
	require.NotEmpty(t, proximity.RequestID)
	call("GET", proximity.QRPage, "", "", "text/html", 200)
	call("GET", publicPath+"/mdoc/request/"+proximity.RequestID, "", "", jsonType, 200)
	state = call("GET", proximity.StatusURL, "", "", jsonType, 200)
	require.Contains(t, state.Body.String(), `"status":"scanned"`)
	call("GET", adminPath+"/mdoc/sessions/"+proximity.ID, "", admin, jsonType, 200)
}
