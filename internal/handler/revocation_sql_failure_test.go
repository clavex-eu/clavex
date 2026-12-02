package handler

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRevocationRefreshSQLMutationFailureAndScopedRetry(t *testing.T) {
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

	owner, secret, err := h.clients.Create(ctx, org.ID, "", "SQL fault owner", []string{}, nil, nil, nil, nil, false)
	require.NoError(t, err)
	other, otherSecret, err := h.clients.Create(ctx, org.ID, "", "SQL fault nonowner", []string{}, nil, nil, nil, nil, false)
	require.NoError(t, err)
	raw := uuid.NewString()
	hash := oidc.HashToken(raw)
	require.NoError(t, h.tokens.Create(ctx, repository.CreateRefreshTokenParams{OrgID: org.ID, ClientID: owner.ClientID, FamilyID: uuid.New(), TokenHash: hash, Scope: "openid", ExpiresAt: time.Now().Add(time.Hour)}))
	name := "rel04_fault_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	_, err = pool.Exec(ctx, "CREATE FUNCTION sessions."+name+"() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF OLD.token_hash = '"+hash+"' THEN RAISE EXCEPTION 'owned isolated update unavailable'; END IF; RETURN NEW; END $$")
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := pool.Exec(context.Background(), "DROP TRIGGER IF EXISTS "+name+" ON refresh_tokens; DROP FUNCTION IF EXISTS sessions."+name+"()")
		require.NoError(t, err)
	})
	_, err = pool.Exec(ctx, "CREATE TRIGGER "+name+" BEFORE UPDATE ON refresh_tokens FOR EACH ROW EXECUTE FUNCTION sessions."+name+"()")
	require.NoError(t, err)
	e := echo.New()
	e.POST("/:org_slug/revoke", h.Revoke)
	require.Equal(t, 200, revokeRequest(e, org.Slug, url.Values{"token": {raw}}, other.ClientID, otherSecret).Code)
	require.Equal(t, 503, revokeRequest(e, org.Slug, url.Values{"token": {raw}}, owner.ClientID, secret).Code)
	row, err := h.tokens.GetByHash(ctx, hash)
	require.NoError(t, err)
	require.Nil(t, row.RevokedAt)
	_, err = pool.Exec(ctx, "DROP TRIGGER "+name+" ON refresh_tokens")
	require.NoError(t, err)
	require.Equal(t, 200, revokeRequest(e, org.Slug, url.Values{"token": {raw}}, owner.ClientID, secret).Code)
	row, err = h.tokens.GetByHash(ctx, hash)
	require.NoError(t, err)
	require.NotNil(t, row.RevokedAt)
}
