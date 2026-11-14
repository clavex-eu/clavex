package server

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/stretchr/testify/require"
)

// Export the real Echo router for independent semantic coverage comparisons.
// No handlers are called and no database or license substitution is involved.
func TestPublicEchoRouteInventory(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "key.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0600))
	signer, err := oidc.LoadKeySet(path)
	require.NoError(t, err)
	cfg := &config.Config{}
	cfg.Auth.AdminSecret = "isolated-route-inventory-secret-at-least-32"
	srv := New(cfg, nil, nil, signer)
	routes := srv.echo.Routes()
	require.NotEmpty(t, routes)
	if output := os.Getenv("CLAVEX_ROUTE_INVENTORY"); output != "" {
		raw, err := json.MarshalIndent(routes, "", "  ")
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(output, append(raw, '\n'), 0644))
	}
}
