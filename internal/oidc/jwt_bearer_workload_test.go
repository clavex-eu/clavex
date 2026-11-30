package oidc_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/stretchr/testify/require"
)

type unavailableGrantReplay struct{}

func (unavailableGrantReplay) CheckAndSet(context.Context, string, time.Duration) (bool, error) {
	return false, errors.New("offline")
}

func TestJWTBearerReplayFailureClosedAndOptionalJTI(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ks := jbPublicKeySet(t, key, "test")
	assertion := makeJWTBearerAssertion(t, key, "test")
	_, err = oidc.ValidateJWTBearerGrant(context.Background(), assertion, ks, jbTokenEndpoint, unavailableGrantReplay{})
	require.ErrorIs(t, err, oidc.ErrClientReplayUnavailable)
	assertion = makeJWTBearerAssertion(t, key, "test", func(b *jwt.Builder) *jwt.Builder { return b.JwtID("") })
	tok, err := oidc.ValidateJWTBearerGrant(context.Background(), assertion, ks, jbTokenEndpoint, unavailableGrantReplay{})
	require.NoError(t, err, "generic RFC 7523 does not require jti")
	require.Error(t, oidc.ValidateWorkloadAssertionTimes(tok, 300*time.Second, time.Now()))
	require.Error(t, oidc.ConsumeJWTBearerAssertion(context.Background(), tok, nil, "tenant", true))
}

func TestJWTBearerWorkloadLifetime(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	tests := []struct {
		name          string
		exp, iat, nbf time.Time
		jti           string
		ok            bool
	}{
		{"valid", now.Add(120 * time.Second), now, time.Time{}, "id", true},
		{"expired within generic skew", now.Add(-time.Second), now.Add(-60 * time.Second), time.Time{}, "id", false},
		{"not yet valid within generic skew", now.Add(120 * time.Second), now, now.Add(time.Second), "id", false},
		{"missing iat", now.Add(120 * time.Second), time.Time{}, time.Time{}, "id", false},
		{"future iat", now.Add(120 * time.Second), now.Add(31 * time.Second), time.Time{}, "id", false},
		{"excess lifetime", now.Add(301 * time.Second), now, time.Time{}, "id", false},
		{"missing jti", now.Add(120 * time.Second), now, time.Time{}, "", false},
		{"negative duration", now.Add(120 * time.Second), now.Add(121 * time.Second), time.Time{}, "id", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			tok, err := jwt.NewBuilder().Expiration(test.exp).IssuedAt(test.iat).NotBefore(test.nbf).JwtID(test.jti).Build()
			require.NoError(t, err)
			err = oidc.ValidateWorkloadAssertionTimes(tok, 300*time.Second, now)
			if test.ok {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
	tok, err := jwt.NewBuilder().Issuer("issuer-a").JwtID("same-jti").Expiration(now.Add(time.Minute)).Build()
	require.NoError(t, err)
	cache := newMapJTICache()
	require.NoError(t, oidc.ConsumeJWTBearerAssertion(context.Background(), tok, cache, "tenant-a", true))
	require.Error(t, oidc.ConsumeJWTBearerAssertion(context.Background(), tok, cache, "tenant-a", true))
	require.NoError(t, oidc.ConsumeJWTBearerAssertion(context.Background(), tok, cache, "tenant-b", true))
	require.NoError(t, tok.Set(jwt.IssuerKey, "issuer-b"))
	require.NoError(t, oidc.ConsumeJWTBearerAssertion(context.Background(), tok, cache, "tenant-a", true))
	require.ErrorIs(t, oidc.ConsumeJWTBearerAssertion(context.Background(), tok, nil, "tenant-a", true), oidc.ErrClientReplayUnavailable)
}
