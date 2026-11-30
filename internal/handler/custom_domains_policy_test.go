package handler

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/capability"
	"github.com/clavex-eu/clavex/internal/config"
	cryptoutil "github.com/clavex-eu/clavex/internal/crypto"
	"github.com/clavex-eu/clavex/internal/license"
	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

func TestR5CDomainHTTPPolicy(t *testing.T) {
	dsn := os.Getenv("R5C_TEST_DSN")
	if dsn == "" {
		t.Skip("owned R5C schema195 PostgreSQL required")
	}
	ctx := context.Background()
	pc, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(pc.ConnConfig.Database, "clavex_r5c_"))
	pc.ConnConfig.RuntimeParams["search_path"] = "identity,sessions,audit,public"
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	orgs := repository.NewOrgRepository(pool)
	a, err := orgs.Create(ctx, "Owned HTTP R5C", "r5c-"+uuid.NewString(), nil)
	require.NoError(t, err)
	b, err := orgs.Create(ctx, "Foreign HTTP R5C", "r5c-"+uuid.NewString(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM organizations WHERE id=ANY($1)`, []uuid.UUID{a.ID, b.ID}) })
	var state atomic.Pointer[license.State]
	state.Store(&license.State{Tier: "community"})
	cfg := &config.Config{}
	cfg.Auth.AdminSecret = uuid.NewString() + uuid.NewString()
	cfg.Auth.IssuerBase = "https://canonical.example.invalid"
	h := NewCustomDomainHandler(pool, cryptoutil.NewEncryptor(cfg.Auth.AdminSecret), capability.New(func() license.State { return *state.Load() })).WithRuntime(cfg, nil)
	h.cnameTarget = "edge.example.invalid"
	h.resolver = fakeResolver{cname: "edge.example.invalid"}
	e := echo.New()
	g := e.Group("/api/v1/organizations/:org_id/custom-domains", middleware.RequireAdminJWT(cfg), middleware.CSRFProtect(cfg), middleware.RequireOrgAccess(), middleware.RequireResourcePermission("security"))
	g.GET("", h.List)
	g.POST("", h.Create)
	g.POST("/:domain_id/verify", h.Verify)
	g.PUT("/:domain_id/certificate", h.UploadCert)
	g.DELETE("/:domain_id/certificate", h.RevertCert)
	g.DELETE("/:domain_id", h.Delete)
	app := httptest.NewServer(e)
	t.Cleanup(app.Close)
	credential := func(org uuid.UUID) string {
		raw, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": uuid.NewString(), "org_id": org.String(), "is_admin": true, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}).SignedString([]byte(cfg.Auth.AdminSecret))
		require.NoError(t, err)
		return raw
	}
	admin, foreign := credential(a.ID), credential(b.ID)
	path := "/api/v1/organizations/" + a.ID.String() + "/custom-domains"
	call := func(method, url, body, bearer, ack string) (int, []byte) {
		t.Helper()
		req, err := http.NewRequest(method, app.URL+url, strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if ack != "" {
			req.Header.Set("X-Clavex-Confirm-Fallback", ack)
		}
		res, err := app.Client().Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		data, err := io.ReadAll(io.LimitReader(res.Body, 32768))
		require.NoError(t, err)
		return res.StatusCode, data
	}
	body := `{"domain":"http-` + uuid.NewString() + `.example.invalid","recovery":true,"maintenance":true}`
	for _, tc := range []struct {
		name, auth string
		want       int
	}{{"anonymous", "", 401}, {"foreign", foreign, 403}, {"Community", admin, 402}} {
		t.Run(tc.name, func(t *testing.T) {
			code, data := call("POST", path, body, tc.auth, "")
			require.Equal(t, tc.want, code)
			if code == 402 {
				var result map[string]string
				require.NoError(t, json.Unmarshal(data, &result))
				require.Equal(t, "business_entitlement_required", result["code"])
				require.Equal(t, "custom_domain", result["capability"])
			}
		})
	}
	code, _ := call("POST", path, `{"domain":"https://invalid.example.invalid"}`, admin, "")
	require.Equal(t, 400, code)
	paid := license.State{Tier: "business", Valid: true, LicenseExpiresAt: time.Now().Add(time.Hour)}
	state.Store(&paid)
	// Installation-wide paid eligibility cannot authorize another tenant.
	code, _ = call("POST", path, body, foreign, "")
	require.Equal(t, http.StatusForbidden, code)
	code, data := call("POST", path, body, admin, "")
	require.Equal(t, 201, code)
	var dom repository.CustomDomain
	require.NoError(t, json.Unmarshal(data, &dom))
	endpoint := path + "/" + dom.ID.String()
	code, _ = call("POST", endpoint+"/verify", "{}", admin, "")
	require.Equal(t, 200, code)
	state.Store(&license.State{Tier: "community", Authority: "cleared"})
	code, _ = call("GET", path, "", admin, "")
	require.Equal(t, 200, code)
	code, _ = call("POST", endpoint+"/verify", "{}", admin, "")
	require.Equal(t, 200, code)
	cert, key := genCert(t, dom.Domain, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
	payload, err := json.Marshal(uploadCertRequest{CertPEM: cert, KeyPEM: key})
	require.NoError(t, err)
	code, _ = call("PUT", endpoint+"/certificate", string(payload), foreign, "")
	require.Equal(t, 403, code)
	code, _ = call("PUT", path+"/"+uuid.NewString()+"/certificate", string(payload), admin, "")
	require.Equal(t, 404, code)
	code, _ = call("PUT", endpoint+"/certificate", `{"cert_pem":"invalid","key_pem":"invalid"}`, admin, "")
	require.Equal(t, 400, code)
	code, data = call("PUT", endpoint+"/certificate", string(payload), admin, "")
	require.Equal(t, 200, code)
	require.NotContains(t, string(data), "PRIVATE KEY")
	code, _ = call("DELETE", endpoint+"/certificate", "", admin, "")
	require.Equal(t, 204, code)
	code, _ = call("DELETE", endpoint, "", admin, "")
	require.Equal(t, 409, code)
	code, _ = call("DELETE", endpoint, "", admin, cfg.HTTP.IssuerURLFromBase(cfg.Auth.IssuerBase, a.Slug))
	require.Equal(t, 204, code)
	code, _ = call("GET", path, "", admin, "")
	require.Equal(t, 200, code)
}
