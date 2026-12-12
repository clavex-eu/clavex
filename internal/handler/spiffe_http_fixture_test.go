package handler

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type spiffeHTTPFixture struct {
	h       *OIDCHandler
	org     *models.Organization
	other   *models.Organization
	server  *httptest.Server
	signing *rsa.PrivateKey
}

func newSPIFFEHTTPFixture(t *testing.T) spiffeHTTPFixture {
	t.Helper()
	pool := hdlrPool(t)
	cfg := &config.Config{}
	cfg.Auth.AdminSecret = strings.Repeat("isolated-test-", 4)
	cfg.Auth.IssuerBase = "https://issuer.example"
	cfg.Auth.AccessTokenTTL = 300
	cfg.Auth.RefreshTokenTTL = 3600
	cfg.HTTP.TLSCertFile = "enabled-in-real-test-listener"
	cfg.HTTP.TLSKeyFile = "enabled-in-real-test-listener"
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	file := filepath.Join(t.TempDir(), "signer.pem")
	require.NoError(t, os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0600))
	keys, err := oidc.LoadKeySet(file)
	require.NoError(t, err)
	h := NewOIDCHandler(cfg, pool, vciTestRedis(t), keys)
	org, err := h.orgs.Create(context.Background(), "R1 SPIFFE", "r1-"+uuid.NewString(), nil)
	require.NoError(t, err)
	other, err := h.orgs.Create(context.Background(), "R1 wrong tenant", "r1-"+uuid.NewString(), nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := pool.Exec(context.Background(), `DELETE FROM identity.organizations WHERE id=$1 OR id=$2`, org.ID, other.ID)
		require.NoError(t, err)
	})
	e := echo.New()
	e.POST("/:org_slug/register", h.Register)
	e.GET("/:org_slug/.well-known/openid-configuration", h.Discovery)
	e.POST("/:org_slug/token", func(c echo.Context) error {
		err := h.Token(c)
		if err == nil && c.Response().Status == 200 {
			client, lookup := h.clients.GetForOrg(c.Request().Context(), c.FormValue("client_id"), org.ID)
			if lookup == nil && spiffeMethod(client.TokenEndpointAuthMethod) {
				require.True(t, middleware.SPIFFEClientAdmitted(c, org.ID, client.ClientID))
				require.False(t, middleware.SPIFFEClientAdmitted(c, other.ID, client.ClientID))
				require.Nil(t, middleware.GetClaims(c))
			}
		}
		return err
	})
	e.GET("/management", func(c echo.Context) error { return c.NoContent(204) }, middleware.RequireAdminJWT(cfg))
	srv := httptest.NewUnstartedServer(e)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequestClientCert}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return spiffeHTTPFixture{h: h, org: org, other: other, server: srv, signing: key}
}

func spiffeJSON(t *testing.T, client *http.Client, method, path string, body any, headers map[string]string) (int, map[string]any) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		require.NoError(t, err)
		reader = strings.NewReader(string(raw))
	}
	req, err := http.NewRequest(method, path, reader)
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := client.Do(req)
	require.NoError(t, err)
	defer res.Body.Close()
	var value map[string]any
	require.NoError(t, json.NewDecoder(res.Body).Decode(&value))
	return res.StatusCode, value
}

func spiffeForm(t *testing.T, client *http.Client, path string, form url.Values, headers map[string]string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := client.Do(req)
	require.NoError(t, err)
	defer res.Body.Close()
	var data map[string]any
	require.NoError(t, json.NewDecoder(res.Body).Decode(&data))
	return res.StatusCode, data
}

func (f spiffeHTTPFixture) authority(t *testing.T) string {
	t.Helper()
	var counts string
	require.NoError(t, f.h.pool.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM sessions.authorization_codes)::text||':'||(SELECT count(*) FROM sessions.refresh_tokens)::text||':'||(SELECT count(*) FROM identity.cross_org_trusts)::text||':'||(SELECT count(*) FROM identity.users)::text`).Scan(&counts))
	return counts
}
