package server

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"github.com/clavex-eu/clavex/internal/handler"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/license"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/stretchr/testify/require"
)

// Check the actual Echo router as well as the static AST inventory. Echo's
// internal not-found middleware sentinels are not HTTP API operations.
func TestCanonicalOpenAPICoversActualRouter(t *testing.T) {
	srv := canonicalRouterFixture(t)
	raw, err := handler.OpenAPISpecification()
	require.NoError(t, err)
	var spec struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	require.NoError(t, json.Unmarshal(raw, &spec))
	params := regexp.MustCompile(`:[A-Za-z_][A-Za-z0-9_]*|\{[^}]+\}`)
	normalise := func(p string) string {
		if strings.HasSuffix(p, "/*") {
			p = strings.TrimSuffix(p, "/*") + "/{wildcard}"
		}
		return params.ReplaceAllString(p, "{}")
	}
	documented := map[string]bool{}
	for path, item := range spec.Paths {
		for method := range item {
			documented[strings.ToUpper(method)+" "+normalise(path)] = true
		}
	}
	httpMethods := map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "OPTIONS": true, "TRACE": true}
	sentinel, applicable := 0, 0
	var inventory []map[string]string
	for _, route := range srv.echo.Routes() {
		inventory = append(inventory, map[string]string{"method": route.Method, "path": route.Path, "handler": route.Name})
		if route.Method == "echo_route_not_found" {
			sentinel++
			continue
		}
		require.True(t, httpMethods[route.Method], "unclassified router method %s %s", route.Method, route.Path)
		applicable++
		require.True(t, documented[route.Method+" "+normalise(route.Path)], "undocumented actual router operation: %s %s (%s)", route.Method, route.Path, route.Name)
	}
	if output := os.Getenv("CLAVEX_TEST_ROUTE_INVENTORY"); output != "" {
		raw, err := json.MarshalIndent(inventory, "", "  ")
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(output, append(raw, '\n'), 0600))
	}
	require.NotZero(t, applicable)
	t.Logf("actual router: %d applicable HTTP registrations, %d Echo not-found sentinels; all applicable operations documented", applicable, sentinel)
}

// Shared in-memory router fixture; no database, Redis or network listener.
func canonicalRouterFixture(t *testing.T) *Server {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "signer.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0600))
	keys, err := oidc.LoadKeySet(path)
	require.NoError(t, err)
	cfg := &config.Config{}
	cfg.HTTP.BaseDomain = "example.com"
	cfg.Auth.AdminSecret = "disposable-canonical-router-test-secret"
	tenantKeys := oidc.NewOrgSignerCacheFromKEK(nil, [32]byte{42}, keys)
	srv := New(cfg, nil, nil, keys, tenantKeys).WithLicense(license.NewChecker(nil, nil, false))
	srv.addLicenseRoutes() // Normally attached by Start, include them in the gate.
	return srv
}
