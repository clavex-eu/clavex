package oidc_test

import (
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/oidc"
	independent "github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/require"
)

func TestDelegationDPoPStrictProfile(t *testing.T) {
	priv, pub := generateECDPoP(t)
	tp, e := pub.Thumbprint(crypto.SHA256)
	require.NoError(t, e)
	jkt := base64.RawURLEncoding.EncodeToString(tp)
	parent := "test-parent"
	hash := sha256.Sum256([]byte(parent))
	endpoint := "https://issuer.example/a/delegation/assertions"
	private, e := jwk.FromRaw(priv)
	require.NoError(t, e)
	for _, tc := range []struct {
		name   string
		header map[string]any
		claims independent.MapClaims
		method independent.SigningMethod
		valid  bool
	}{
		{name: "valid", valid: true},
		{name: "private-jwk", header: map[string]any{"jwk": private}},
		{name: "wrong-typ", header: map[string]any{"typ": "JWT"}},
		{name: "missing-jwk", header: map[string]any{"jwk": nil}},
		{name: "wrong-ath-type", claims: independent.MapClaims{"ath": []string{"invalid"}}},
		{name: "missing-ath", claims: independent.MapClaims{"ath": nil}},
		{name: "wrong-nonce-type", claims: independent.MapClaims{"nonce": []string{"invalid"}}},
		{name: "long-jti", claims: independent.MapClaims{"jti": string(make([]byte, 129))}},
		{name: "future-iat", claims: independent.MapClaims{"iat": time.Now().Add(time.Minute).Unix()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := independent.MapClaims{"jti": uuid.NewString(), "iat": time.Now().Unix(), "htm": "POST", "htu": endpoint, "ath": base64.RawURLEncoding.EncodeToString(hash[:]), "nonce": "nonce"}
			for k, v := range tc.claims {
				claims[k] = v
			}
			tok := independent.NewWithClaims(independent.SigningMethodES256, claims)
			tok.Header["typ"] = "dpop+jwt"
			tok.Header["jwk"] = pub
			for k, v := range tc.header {
				tok.Header[k] = v
			}
			raw, e := tok.SignedString(priv)
			require.NoError(t, e)
			key, nonce, e := oidc.ParseDelegationDPoP(raw, "POST", endpoint, parent, jkt)
			if tc.valid {
				require.NoError(t, e)
				require.Equal(t, jkt, key.JKT)
				require.Equal(t, "nonce", nonce)
				// Valid public header/thumbprint with a signature from another
				// private key must fail before any authorisation is returned.
				other, _ := generateECDPoP(t)
				forged, signErr := tok.SignedString(other)
				require.NoError(t, signErr)
				forgedKey, _, verifyErr := oidc.ParseDelegationDPoP(forged, "POST", endpoint, parent, jkt)
				require.Error(t, verifyErr)
				require.Nil(t, forgedKey)
			} else {
				require.Error(t, e)
				require.Nil(t, key)
			}
		})
	}
	rsaKey, rsaPub := generateRSADPoP(t)
	tp, e = rsaPub.Thumbprint(crypto.SHA256)
	require.NoError(t, e)
	for _, method := range []independent.SigningMethod{independent.SigningMethodPS256, independent.SigningMethodRS256} {
		tok := independent.NewWithClaims(method, independent.MapClaims{"jti": uuid.NewString(), "iat": time.Now().Unix(), "htm": "POST", "htu": endpoint, "ath": base64.RawURLEncoding.EncodeToString(hash[:])})
		tok.Header["typ"] = "dpop+jwt"
		tok.Header["jwk"] = rsaPub
		raw, e := tok.SignedString(rsaKey)
		require.NoError(t, e)
		key, _, e := oidc.ParseDelegationDPoP(raw, "POST", endpoint, parent, base64.RawURLEncoding.EncodeToString(tp))
		if method == independent.SigningMethodPS256 {
			require.NoError(t, e)
			require.NotNil(t, key)
		} else {
			require.Error(t, e)
			require.Nil(t, key)
		}
	}
}
