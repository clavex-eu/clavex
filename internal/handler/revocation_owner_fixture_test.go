package handler

import (
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/stretchr/testify/require"
	"testing"
)

func signAdversarialAccessClaims(t *testing.T, tc *oidc.TokenConfig, raw string, claims map[string]any) string {
	t.Helper()
	tok, err := jwt.Parse([]byte(raw), jwt.WithVerify(false), jwt.WithValidate(false))
	require.NoError(t, err)
	for name, value := range claims {
		require.NoError(t, tok.Set(name, value))
	}
	headers := jws.NewHeaders()
	require.NoError(t, headers.Set(jws.KeyIDKey, tc.Keys.KID()))
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.PS256, tc.Keys.CryptoSigner(), jws.WithProtectedHeaders(headers)))
	require.NoError(t, err)
	return string(signed)
}
