package server

import (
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
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestFederationAdministrationBoundaries(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "signer.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0600))
	keys, err := oidc.LoadKeySet(path)
	require.NoError(t, err)
	cfg := &config.Config{}
	cfg.Auth.AdminSecret = "isolated-federation-admin-secret-for-tests"
	srv := New(cfg, nil, nil, keys)
	org, other := uuid.NewString(), uuid.NewString()

	token := func(superadmin bool) string {
		raw, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
			"sub": uuid.NewString(), "org_id": org, "is_admin": true,
			"is_super_admin": superadmin, "exp": time.Now().Add(time.Hour).Unix(),
		}).SignedString([]byte(cfg.Auth.AdminSecret))
		require.NoError(t, err)
		return raw
	}
	check := func(method, path, raw string, want int) {
		t.Helper()
		req := httptest.NewRequest(method, "/api/v1"+path, strings.NewReader("invalid json"))
		req.Host = ""
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+raw)
		rec := httptest.NewRecorder()
		srv.echo.ServeHTTP(rec, req)
		require.Equal(t, want, rec.Code, "%s %s: %s", method, path, rec.Body.String())
	}
	orgAdmin := token(false)
	check(http.MethodGet, "/spid/instance-config", orgAdmin, http.StatusForbidden)
	check(http.MethodPut, "/spid/instance-config", orgAdmin, http.StatusForbidden)
	check(http.MethodGet, "/spid/metadata", orgAdmin, http.StatusForbidden)
	check(http.MethodPut, "/spid/instance-config", token(true), http.StatusBadRequest)
	for _, suffix := range []string{
		"/users", "/identity-providers", "/identity-providers/sweden-connect/enrollments",
		"/spid/config", "/eidas", "/bundid-saml/config",
	} {
		check(http.MethodGet, "/organizations/"+other+suffix, orgAdmin, http.StatusForbidden)
	}
}
