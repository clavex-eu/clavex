package handler

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestRevocationRegistrationIncarnation(t *testing.T) {
	ctx := context.Background()
	pool := hdlrPool(t)
	rd := vciTestRedis(t)
	cfg := &config.Config{}
	cfg.Auth.IssuerBase = "https://issuer.example"
	cfg.Auth.AccessTokenTTL = 300
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	file := filepath.Join(t.TempDir(), "issuer.pem")
	require.NoError(t, os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0600))
	signer, err := oidc.LoadKeySet(file)
	require.NoError(t, err)
	h := NewOIDCHandler(cfg, pool, rd, signer)
	org, err := h.orgs.Create(ctx, "Isolated sender contract", "sender-"+uuid.NewString(), nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := pool.Exec(ctx, "DELETE FROM identity.organizations WHERE id=$1", org.ID)
		require.NoError(t, err)
	})
	tc, err := h.verificationTC(ctx, cfg.Auth.IssuerBase+"/"+org.Slug, org.Slug)
	require.NoError(t, err)

	old, _, err := h.clients.Create(ctx, org.ID, "", "old registration", []string{}, nil, nil, nil, nil, false)
	require.NoError(t, err)
	raw, jti, err := tc.IssueAccessToken(old.ClientID, "openid", nil, nil, nil)
	require.NoError(t, err)
	require.NoError(t, h.clients.Delete(ctx, old.ClientID, org.ID))
	current, secret, err := h.clients.Create(ctx, org.ID, old.ClientID, "replacement registration", []string{}, nil, nil, nil, nil, false)
	require.NoError(t, err)
	require.False(t, old.CreatedAt.Equal(current.CreatedAt))
	e := echo.New()
	e.POST("/:org_slug/revoke", h.Revoke)
	require.Equal(t, 200, revokeRequest(e, org.Slug, url.Values{"token": {raw}}, current.ClientID, secret).Code)
	revoked, err := h.store.IsRevoked(ctx, jti)
	require.NoError(t, err)
	require.False(t, revoked)
	fresh, freshID, err := tc.IssueAccessToken(current.ClientID, "openid", nil, nil, nil)
	require.NoError(t, err)
	require.Equal(t, 200, revokeRequest(e, org.Slug, url.Values{"token": {fresh}}, current.ClientID, secret).Code)
	revoked, err = h.store.IsRevoked(ctx, freshID)
	require.NoError(t, err)
	require.True(t, revoked)
	// The old credential cannot authenticate the new registration either.
	// A missing registration stamp is a legacy no-effect profile, never a fallback.
	legacy := *tc
	legacy.ClientRegistration = nil
	oldProfile, legacyID, err := legacy.IssueAccessToken(current.ClientID, "openid", nil, nil, nil)
	require.NoError(t, err)
	require.Equal(t, 200, revokeRequest(e, org.Slug, url.Values{"token": {oldProfile}}, current.ClientID, secret).Code)
	revoked, err = h.store.IsRevoked(ctx, legacyID)
	require.NoError(t, err)
	require.False(t, revoked)
}
