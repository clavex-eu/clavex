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
	"time"

	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestMountedManagementAndAccountContracts(t *testing.T) {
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
	ctx := t.Context()
	pool, err := pgxpool.NewWithConfig(ctx, db)
	require.NoError(t, err)
	defer pool.Close()

	cache := redis.NewClient(&redis.Options{Addr: address})
	defer cache.Close()
	cfg := &config.Config{}
	cfg.Auth.IssuerBase = "https://issuer.example"
	cfg.Auth.AdminSecret = rand.Text() + rand.Text()
	keys, err := oidc.LoadKeySet(newSwedenTestKey(t, t.TempDir(), "rel03-access", x509.KeyUsageDigitalSignature, false).keyPath)
	require.NoError(t, err)
	srv := New(cfg, pool, cache, keys)

	org, err := repository.NewOrgRepository(pool).Create(ctx, "Mount contract fixture", "rel03-"+strings.ToLower(rand.Text()[:8]), nil)
	require.NoError(t, err)
	operator, err := repository.NewUserRepository(pool).Create(ctx, org.ID, "operator@example.invalid", nil, nil)
	require.NoError(t, err)
	token := func(permissions ...string) string {
		t.Helper()
		claims := jwt.MapClaims{
			"sub": operator.ID.String(), "org_id": org.ID.String(), "is_admin": true,
			"exp": time.Now().Add(time.Hour).Unix(),
		}
		if permissions != nil {
			claims["permissions"] = permissions
		}
		signed, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(cfg.Auth.AdminSecret))
		require.NoError(t, err)
		return "Bearer " + signed
	}
	call := func(method, path, authorization, body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, cfg.Auth.IssuerBase+path, strings.NewReader(body))
		if authorization != "" {
			request.Header.Set("Authorization", authorization)
		}
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		srv.echo.ServeHTTP(response, request)
		require.Equal(t, status, response.Code, "%s %s", method, path)
		return response
	}

	account := "/" + org.Slug + "/account"
	login := call(http.MethodGet, account, "", "", http.StatusFound)
	require.Equal(t, account+"/login", login.Header().Get("Location"))
	form := call(http.MethodGet, account+"/login", "", "", http.StatusOK)
	require.True(t, strings.HasPrefix(form.Header().Get("Content-Type"), "text/html"))
	require.Equal(t, "no-store", form.Header().Get("Cache-Control"))

	management := "/api/v1/organizations/" + org.ID.String()
	pam := management + "/pam/access-requests"
	call(http.MethodGet, pam, "", "", http.StatusUnauthorized)
	request := `{"resource_type":"server","resource_id":"synthetic-fixture","resource_name":"Demo","justification":"Routine maintenance"}`
	call(http.MethodPost, pam, token("security:read"), request, http.StatusForbidden)
	created := call(http.MethodPost, pam, token("security:write"), request, http.StatusCreated)
	var access repository.PAMAccessRequest
	require.NoError(t, json.Unmarshal(created.Body.Bytes(), &access))
	require.Equal(t, org.ID, access.OrgID)
	require.Equal(t, operator.ID, access.RequesterID)
	require.Equal(t, "pending", access.Status)
	require.Equal(t, 60, access.RequestedDuration)

	listed := call(http.MethodGet, pam+"?status=pending", token("security:read"), "", http.StatusOK)
	var page struct {
		Data    []repository.PAMAccessRequest `json:"data"`
		Total   int                           `json:"total"`
		Page    int                           `json:"page"`
		PerPage int                           `json:"per_page"`
	}
	require.NoError(t, json.Unmarshal(listed.Body.Bytes(), &page))
	require.Len(t, page.Data, 1)
	require.Equal(t, access.ID, page.Data[0].ID)
	require.Equal(t, 1, page.Total)
	require.Equal(t, 1, page.Page)
	require.Equal(t, 20, page.PerPage)

	call(http.MethodGet, management+"/fga/stores", token("clients:read"), "", http.StatusNotImplemented)
}
