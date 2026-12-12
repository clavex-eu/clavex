package server

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func parityRouteFixture(t *testing.T) (*Server, *config.Config) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	file := filepath.Join(t.TempDir(), "key.pem")
	require.NoError(t, os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0600))
	signer, err := oidc.LoadKeySet(file)
	require.NoError(t, err)
	cfg := &config.Config{}
	cfg.Auth.AdminSecret = "isolated-route-evidence-secret-at-least-32"
	cache := oidc.NewOrgSignerCacheFromKEK(nil, [32]byte{42}, signer)
	srv := New(cfg, nil, nil, signer, cache)
	return srv, cfg
}

// Federation administration is denied before repository access for unauthorized callers.
func TestFederationAdministrationDenials(t *testing.T) {
	srv, cfg := parityRouteFixture(t)
	for _, route := range []struct{ method, path string }{
		{"POST", "/subordinates"}, {"GET", "/subordinates"}, {"GET", "/subordinates/detail"}, {"PUT", "/subordinates"}, {"DELETE", "/subordinates"}, {"POST", "/trust-mark-types"}, {"GET", "/trust-mark-types"}, {"DELETE", "/trust-marks"},
	} {
		t.Run(route.method+route.path, func(t *testing.T) {
			actual := "/api/v1/organizations/11111111-1111-4111-8111-111111111111/federation" + route.path
			for _, denial := range []struct {
				name, org string
				perms     []string
				status    int
			}{
				{"anonymous", "", nil, 401},
				{"foreign tenant", "22222222-2222-4222-8222-222222222222", []string{"federation:write"}, 403},
				{"missing permission", "11111111-1111-4111-8111-111111111111", []string{}, 403},
			} {
				t.Run(denial.name, func(t *testing.T) {
					req := httptest.NewRequest(route.method, actual, nil)
					if denial.org != "" {
						raw, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"exp": time.Now().Add(time.Minute).Unix(), "org_id": denial.org, "is_admin": true, "permissions": denial.perms}).SignedString([]byte(cfg.Auth.AdminSecret))
						require.NoError(t, err)
						req.Header.Set("Authorization", "Bearer "+raw)
					}
					rec := httptest.NewRecorder()
					ctx := srv.echo.NewContext(req, rec)
					srv.echo.Router().Find(route.method, actual, ctx)
					err := ctx.Handler()(ctx)
					require.Error(t, err)
					srv.echo.HTTPErrorHandler(err, ctx)
					require.Equal(t, denial.status, rec.Code)
				})
			}
		})
	}
}
