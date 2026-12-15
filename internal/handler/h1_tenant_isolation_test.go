package handler

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

type h1Fixture struct {
	h          *OIDCHandler
	org, other *models.Organization
	signerPath string
}

func newH1HTTPFixture(t *testing.T) h1Fixture {
	t.Helper()
	pool := hdlrPool(t)
	cfg := &config.Config{}
	cfg.Auth.AdminSecret = strings.Repeat("isolated-h1-", 4)
	cfg.Auth.IssuerBase = "https://issuer.example"
	cfg.Auth.AccessTokenTTL = 300
	cfg.Auth.RefreshTokenTTL = 3600
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	file := filepath.Join(t.TempDir(), "signer.pem")
	require.NoError(t, os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0600))
	signer, err := oidc.LoadKeySet(file)
	require.NoError(t, err)
	h := NewOIDCHandler(cfg, pool, vciTestRedis(t), signer)
	a, err := h.orgs.Create(context.Background(), "Public h1 A", "h1-"+uuid.NewString(), nil)
	require.NoError(t, err)
	b, err := h.orgs.Create(context.Background(), "Public h1 B", "h1-"+uuid.NewString(), nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := pool.Exec(context.Background(), `DELETE FROM identity.organizations WHERE id=$1 OR id=$2`, a.ID, b.ID)
		require.NoError(t, err)
	})
	return h1Fixture{h: h, org: a, other: b, signerPath: file}
}
func (f h1Fixture) authority(t *testing.T) string {
	t.Helper()
	var counts string
	require.NoError(t, f.h.pool.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM sessions.authorization_codes)::text||':'||(SELECT count(*) FROM sessions.refresh_tokens)::text||':'||(SELECT count(*) FROM identity.cross_org_trusts)::text||':'||(SELECT count(*) FROM identity.users)::text`).Scan(&counts))
	return counts
}
func h1Request(e *echo.Echo, method, path string, form url.Values, cookie string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: ssoCookie, Value: cookie})
	}
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	return rec
}

func TestH1RefreshTenantIsolation(t *testing.T) {
	f := newH1HTTPFixture(t)
	ctx := context.Background()
	cl, _, err := f.h.clients.Create(ctx, f.org.ID, "", "owned refresh", []string{"https://rp.invalid/cb"}, nil, nil, nil, nil, false)
	require.NoError(t, err)
	raw := uuid.NewString()
	hash := oidc.HashToken(raw)
	require.NoError(t, f.h.tokens.Create(ctx, repository.CreateRefreshTokenParams{OrgID: f.org.ID, ClientID: cl.ClientID, FamilyID: uuid.New(), TokenHash: hash, Scope: "openid", ExpiresAt: time.Now().Add(time.Hour)}))
	e := echo.New()
	e.POST("/:org_slug/revoke", f.h.Revoke)
	other, _, err := f.h.clients.Create(ctx, f.other.ID, "", "foreign public", []string{}, nil, nil, nil, nil, true)
	require.NoError(t, err)
	before := f.authority(t)
	r := h1Request(e, "POST", "/"+f.other.Slug+"/revoke", url.Values{"client_id": {other.ClientID}, "token": {raw}, "token_type_hint": {"refresh_token"}}, "")
	after, err := f.h.tokens.GetByHash(ctx, hash)
	require.NoError(t, err)
	t.Logf("H1 SEC-001 HTTP=%d foreign_refresh_revoked=%v", r.Code, after.RevokedAt != nil)
	require.Equal(t, 200, r.Code)
	require.Nil(t, after.RevokedAt)
	require.Equal(t, before, f.authority(t))
}

func TestH1DeviceConsentTenantIsolation(t *testing.T) {
	f := newH1HTTPFixture(t)
	ctx := context.Background()
	cl, _, err := f.h.clients.Create(ctx, f.org.ID, "", "device", []string{"https://rp.invalid/cb"}, nil, []string{"urn:ietf:params:oauth:grant-type:device_code"}, nil, nil, false)
	require.NoError(t, err)
	dc, _, err := f.h.deviceCodes.Create(ctx, f.org.ID, cl.ClientID, "openid", time.Minute)
	require.NoError(t, err)
	user, err := f.h.users.Create(ctx, f.other.ID, uuid.NewString()+"@example.invalid", nil, nil)
	require.NoError(t, err)
	pending, err := f.h.store.BeginBrowser(ctx, f.other.ID)
	require.NoError(t, err)
	lineage, err := f.h.store.CompleteBrowser(ctx, f.other.ID, user.ID, pending, session.SSOSessionTTL)
	require.NoError(t, err)
	sid := uuid.NewString()
	require.NoError(t, f.h.store.SaveSSOSession(ctx, &session.SSOSession{Lineage: lineage, ID: sid, UserID: user.ID.String(), OrgID: f.other.ID.String(), OrgSlug: f.other.Slug, CreatedAt: time.Now()}))
	t.Cleanup(func() { _ = f.h.store.DeleteSSOSession(ctx, sid) })
	e := echo.New()
	e.POST("/:org_slug/device/consent", f.h.DeviceConsentSubmit)
	r := h1Request(e, "POST", "/"+f.other.Slug+"/device/consent", url.Values{"dc_id": {dc.ID.String()}, "action": {"allow"}}, sid)
	after, err := f.h.deviceCodes.GetByID(ctx, dc.ID)
	require.NoError(t, err)
	t.Logf("H1 SEC-002 HTTP=%d foreign_device_authorized=%v foreign_user_persisted=%v", r.Code, after.IsAuthorized != nil, after.UserID != nil)
	require.Equal(t, 404, r.Code)
	require.Nil(t, after.IsAuthorized)
	require.Nil(t, after.UserID)
}

func TestH1ClientScopeTenantIsolation(t *testing.T) {
	f := newH1HTTPFixture(t)
	ctx := context.Background()
	cl, _, err := f.h.clients.Create(ctx, f.org.ID, "", "owned scopes", []string{"https://rp.invalid/cb"}, nil, nil, nil, nil, false)
	require.NoError(t, err)
	scopes := repository.NewClientScopeRepository(f.h.pool)
	scope, err := scopes.Create(ctx, f.org.ID, "public-owned-scope", nil, "openid-connect", false)
	require.NoError(t, err)
	require.NoError(t, scopes.AssignToClient(ctx, cl.ClientID, scope.ID))
	h := NewClientScopeHandler(f.h.pool)
	e := echo.New()
	admin := e.Group("/api/v1", middleware.RequireAdminJWT(f.h.cfg), middleware.CSRFProtect(f.h.cfg))
	org := admin.Group("/organizations/:org_id", middleware.RequireOrgAccess())
	cg := org.Group("/clients", middleware.RequireResourcePermission("clients"))
	cg.GET("/:client_id/scopes", h.ListByClient)
	for _, tc := range []struct {
		name, org string
		want      int
	}{{"foreign", f.other.ID.String(), 404}, {"owned", f.org.ID.String(), 200}} {
		t.Run(tc.name, func(t *testing.T) {
			token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"exp": time.Now().Add(time.Minute).Unix(), "org_id": tc.org, "is_admin": true, "permissions": []string{"clients:read"}}).SignedString([]byte(f.h.cfg.Auth.AdminSecret))
			require.NoError(t, err)
			req := httptest.NewRequest("GET", "/api/v1/organizations/"+tc.org+"/clients/"+cl.ClientID+"/scopes", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			t.Logf("H1 SEC-003 case=%s HTTP=%d foreign_scope_disclosed=%v", tc.name, rec.Code, tc.name == "foreign" && strings.Contains(rec.Body.String(), scope.Name))
			require.Equal(t, tc.want, rec.Code)
			if tc.want == 404 {
				require.NotContains(t, rec.Body.String(), scope.Name)
			} else {
				var body []map[string]any
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
				require.Len(t, body, 1)
				require.Equal(t, f.org.ID.String(), body[0]["org_id"])
			}
		})
	}
}

// This explicit characterization is not a green security gate for RFC7009.
// Client authentication was also left unresolved in the public reference.
func TestH11ConfidentialCredentialsRequired(t *testing.T) {
	f := newH1HTTPFixture(t)
	ctx := context.Background()
	cl, _, err := f.h.clients.Create(ctx, f.org.ID, "", "confidential revocation", []string{"https://rp.invalid/cb"}, nil, nil, nil, nil, false)
	require.NoError(t, err)
	raw := uuid.NewString()
	hash := oidc.HashToken(raw)
	require.NoError(t, f.h.tokens.Create(ctx, repository.CreateRefreshTokenParams{OrgID: f.org.ID, ClientID: cl.ClientID, FamilyID: uuid.New(), TokenHash: hash, Scope: "openid", ExpiresAt: time.Now().Add(time.Hour)}))
	e := echo.New()
	e.POST("/:org_slug/revoke", f.h.Revoke)
	r := h1Request(e, "POST", "/"+f.org.Slug+"/revoke", url.Values{"token": {raw}, "token_type_hint": {"refresh_token"}}, "")
	after, err := f.h.tokens.GetByHash(ctx, hash)
	require.NoError(t, err)
	t.Logf("H1 RFC7009 HTTP=%d confidential_client_auth_absent=true owned_refresh_revoked=%v; H1.1 confidential admission denial", r.Code, after.RevokedAt != nil)
	require.Equal(t, 401, r.Code)
	require.Nil(t, after.RevokedAt)
}
