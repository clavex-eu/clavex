package oidc

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/stretchr/testify/require"
)

func TestAccessTokenIssuerOwnershipProfile(t *testing.T) {
	tc := newTestTokenConfig(t)
	raw, _, err := tc.IssueAccessTokenForClient("admitted", "resource", "read", &UserClaims{UserID: "user", OrgID: "tenant", ExtraClaims: map[string]any{OAuthClientOwnerClaim: "attacker", "azp": "mapper", "client_id": "mapper", "aud": []string{"mapped-resource"}}}, nil, nil)
	require.NoError(t, err)
	tok, _, _, err := tc.VerifyClientOwnedAccessToken(raw)
	require.NoError(t, err)
	owner, _ := tok.Get(OAuthClientOwnerClaim)
	require.Equal(t, "admitted", owner)
	require.Equal(t, []string{"mapped-resource"}, tok.Audience())
	require.Equal(t, "user", tok.Subject())
	parts := strings.Split(raw, ".")
	// Removing the protected version invalidates the signature; payload claims
	// alone cannot upgrade a historical token to the new issuer profile.
	parts[0] = base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"PS256","typ":"at+jwt"}`))
	_, _, _, err = tc.VerifyClientOwnedAccessToken(strings.Join(parts, "."))
	require.Error(t, err)
}

func TestAccessTokenHistoricalClaimsCannotAuthorizeRevocation(t *testing.T) {
	tc := newTestTokenConfig(t)
	historical, err := jwt.NewBuilder().Issuer(tc.Issuer).Audience([]string{"client"}).Subject("user").JwtID("historical").IssuedAt(time.Now()).Expiration(time.Now().Add(time.Minute)).Claim("scope", "read").Claim(OAuthClientOwnerClaim, "client").Claim("azp", "client").Build()
	require.NoError(t, err)
	raw, err := signToken(historical, tc.Keys)
	require.NoError(t, err)
	_, _, _, err = tc.VerifyAccessToken(raw)
	require.NoError(t, err, "cutover is not global resource invalidation")
	_, _, _, err = tc.VerifyClientOwnedAccessToken(raw)
	require.Error(t, err, "even same-named historical mapper output is not issuer ownership")
}

func TestAccessTokenMapperCannotRedirectAuthoritySinks(t *testing.T) {
	tc := newTestTokenConfig(t)
	extra := map[string]any{}
	for _, name := range []string{"iss", "sub", "org_id", "jti", "iat", "nbf", "exp", "scope", "cnf", OAuthClientOwnerClaim} {
		extra[name] = "mapper"
	}
	raw, jti, err := tc.IssueAccessToken("client", "read", &UserClaims{UserID: "subject", OrgID: "tenant", ExtraClaims: extra}, nil, nil)
	require.NoError(t, err)
	tok, got, _, err := tc.VerifyClientOwnedAccessToken(raw)
	require.NoError(t, err)
	require.Equal(t, jti, got)
	require.NotEqual(t, "mapper", got)
	require.Equal(t, "subject", tok.Subject())
	require.Equal(t, tc.Issuer, tok.Issuer())
	org, _ := tok.Get("org_id")
	require.Equal(t, "tenant", org)
	scope, _ := tok.Get("scope")
	require.Equal(t, "read", scope)
	_, has := tok.Get("cnf")
	require.False(t, has, "mapper must not fabricate sender binding")
	id, err := tc.IssueIDToken("client", "nonce", UserClaims{UserID: "subject", ExtraClaims: extra})
	require.NoError(t, err)
	idTok, err := tc.ParseTrustedIDToken(id)
	require.NoError(t, err)
	require.Equal(t, "subject", idTok.Subject())
}

func TestClientlessAssertionTokenCannotInventOAuthOwner(t *testing.T) {
	tc := newTestTokenConfig(t)
	raw, _, err := tc.IssueUnownedAccessToken("https://external-issuer.example", "read", &UserClaims{UserID: "external:user", OrgID: "tenant", ExtraClaims: map[string]any{OAuthClientOwnerClaim: "registered-client"}})
	require.NoError(t, err)
	tok, _, _, err := tc.VerifyAccessToken(raw)
	require.NoError(t, err)
	_, has := tok.Get(OAuthClientOwnerClaim)
	require.False(t, has)
	require.Equal(t, []string{"https://external-issuer.example"}, tok.Audience())
	_, _, _, err = tc.VerifyClientOwnedAccessToken(raw)
	require.Error(t, err)
}
