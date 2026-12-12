package oidc

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/delegation"
	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/stretchr/testify/require"
)

func TestDelegationProofCryptographicContract(t *testing.T) {
	keys := newTestKeySet(t)
	tc := &TokenConfig{Keys: keys, Issuer: "https://issuer.test/a"}
	now := time.Now().Truncate(time.Second)
	p := delegation.Proof{ID: uuid.New(), Parent: delegation.Parent{Subject: uuid.New()}, Audience: "https://issuer.test/b/token", IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	raw, e := SignDelegationProof(tc, p)
	require.NoError(t, e)
	got, e := VerifyDelegationProof(raw, tc, p.Audience)
	require.NoError(t, e)
	require.Equal(t, p.ID, got.ID)
	_, _, _, e = tc.VerifyAccessToken(raw)
	require.Error(t, e)
	_, e = tc.ParseTrustedIDToken(raw)
	require.Error(t, e)
	_, e = VerifyDelegationProof(raw, tc, "https://issuer.test/other/token")
	require.Error(t, e)
	other := *tc
	other.Issuer = "https://issuer.test/other"
	_, e = VerifyDelegationProof(raw, &other, p.Audience)
	require.Error(t, e)
	other = *tc
	other.Keys = newTestKeySet(t)
	_, e = VerifyDelegationProof(raw, &other, p.Audience)
	require.Error(t, e)
	// Re-sign using issuer's real key to prove alg/typ checks, not just a bad
	// signature rejection. These are adversarial test artefacts only.
	payload, e := json.Marshal(p)
	require.NoError(t, e)
	tok, e := jwt.NewBuilder().Issuer(tc.Issuer+"/delegation").Subject(p.Parent.Subject.String()).Audience([]string{p.Audience}).JwtID(p.ID.String()).IssuedAt(now).Expiration(p.ExpiresAt).Claim("delegation", json.RawMessage(payload)).Build()
	require.NoError(t, e)
	for _, alg := range []jwa.SignatureAlgorithm{jwa.RS256, jwa.PS256} {
		h := jws.NewHeaders()
		require.NoError(t, h.Set(jws.KeyIDKey, keys.KID()))
		typ := delegation.ProofType
		if alg == jwa.PS256 {
			typ = "JWT"
		}
		require.NoError(t, h.Set(jws.TypeKey, typ))
		bad, e := jwt.Sign(tok, jwt.WithKey(alg, keys.CryptoSigner(), jws.WithProtectedHeaders(h)))
		require.NoError(t, e)
		_, e = VerifyDelegationProof(string(bad), tc, p.Audience)
		require.Error(t, e)
	}
	// Rotation retains the proof during grace; later removal of its key denies it.
	require.NoError(t, keys.Rotate())
	_, e = VerifyDelegationProof(raw, tc, p.Audience)
	require.NoError(t, e)
	tc.Keys = nil
	_, e = SignDelegationProof(tc, p)
	require.Error(t, e)
}
