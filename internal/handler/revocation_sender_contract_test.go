package handler

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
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
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	managementjwt "github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/require"
)

func TestRevocationAuthenticatedOwnerSenderContract(t *testing.T) {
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
	clientKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pub, err := jwk.FromRaw(&clientKey.PublicKey)
	require.NoError(t, err)
	set := jwk.NewSet()
	require.NoError(t, set.AddKey(pub))
	jwks, err := json.Marshal(set)
	require.NoError(t, err)
	e := echo.New()
	e.POST("/:org_slug/revoke", h.Revoke)
	for _, tt := range []struct {
		method string
		bound  bool
	}{
		{"client_secret_basic", true}, {"client_secret_post", true}, {"private_key_jwt", true}, {"tls_client_auth", true}, {"none", false},
	} {
		t.Run(tt.method, func(t *testing.T) {
			cl, secret, err := h.clients.Create(ctx, org.ID, "", "registered owner", []string{}, nil, nil, nil, nil, false)
			require.NoError(t, err)
			_, err = pool.Exec(ctx, `UPDATE identity.oidc_clients SET token_endpoint_auth_method=$2,jwks=$3,tls_client_auth_subject_dn='CN=registered-owner' WHERE client_id=$1`, cl.ClientID, tt.method, jwks)
			require.NoError(t, err)
			request := func(raw string, valid bool) int {
				form := url.Values{"token": {raw}, "client_id": {cl.ClientID}}
				if tt.method == "client_secret_post" {
					s := secret
					if !valid {
						s = "invalid"
					}
					form.Set("client_secret", s)
				}
				if tt.method == "private_key_jwt" {
					assertion := managementjwt.NewWithClaims(managementjwt.SigningMethodPS256, managementjwt.RegisteredClaims{Issuer: cl.ClientID, Subject: cl.ClientID, Audience: []string{tc.Issuer + "/revoke"}, IssuedAt: managementjwt.NewNumericDate(time.Now()), ExpiresAt: managementjwt.NewNumericDate(time.Now().Add(time.Minute)), ID: uuid.NewString()})
					signed, err := assertion.SignedString(clientKey)
					require.NoError(t, err)
					if !valid {
						signed = "invalid"
					}
					form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
					form.Set("client_assertion", signed)
				}
				req := httptest.NewRequest(http.MethodPost, "/"+org.Slug+"/revoke", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				if tt.method == "client_secret_basic" {
					s := secret
					if !valid {
						s = "invalid"
					}
					req.SetBasicAuth(cl.ClientID, s)
				}
				if tt.method == "tls_client_auth" {
					cert := &x509.Certificate{Subject: pkix.Name{CommonName: "registered-owner"}}
					req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
					if valid {
						req.TLS.VerifiedChains = [][]*x509.Certificate{{cert}}
					}
				}
				rec := httptest.NewRecorder()
				e.ServeHTTP(rec, req)
				return rec.Code
			}
			for _, kind := range []string{"bearer", "dpop", "mtls"} {
				t.Run(kind, func(t *testing.T) {
					var dpop *oidc.DPoPKey
					var mtls *oidc.MTLSCert
					if kind == "dpop" {
						dpop = &oidc.DPoPKey{JKT: "verified-fixture-key-thumbprint"}
					}
					if kind == "mtls" {
						mtls = &oidc.MTLSCert{X5TS256: "verified-fixture-certificate-thumbprint"}
					}
					raw, jti, err := tc.IssueAccessToken(cl.ClientID, "read", nil, dpop, mtls)
					require.NoError(t, err)
					if tt.method != "none" {
						require.Equal(t, 401, request(raw, false))
						denied, err := h.store.IsRevoked(ctx, jti)
						require.NoError(t, err)
						require.False(t, denied)
					}
					require.Equal(t, 200, request(raw, true))
					revoked, err := h.store.IsRevoked(ctx, jti)
					require.NoError(t, err)
					want := kind == "bearer" || tt.bound
					require.Equal(t, want, revoked)
					refresh := uuid.NewString()
					params := repository.CreateRefreshTokenParams{OrgID: org.ID, ClientID: cl.ClientID, FamilyID: uuid.New(), TokenHash: oidc.HashToken(refresh), Scope: "read", ExpiresAt: time.Now().Add(time.Hour)}
					if dpop != nil {
						params.DpopJKT = dpop.JKT
					}
					if mtls != nil {
						params.MTLSX5TS256 = mtls.X5TS256
					}
					require.NoError(t, h.tokens.Create(ctx, params))
					require.Equal(t, 200, request(refresh, true))
					row, err := h.tokens.GetByHash(ctx, params.TokenHash)
					require.NoError(t, err)
					require.Equal(t, want, row.RevokedAt != nil)
				})
			}
		})
	}
}
