package handler

import (
	"context"
	"net/url"
	"testing"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

// Exercises the approved real HTTP authorization-code/PKCE and authenticated
// private_key_jwt token fixture. A resource audience is deliberately mapped to
// another registered client; it must never confer client-bound revocation.
func TestRevocationMapperAudienceIsNotClientOwnership(t *testing.T) {
	f := newDelegationFixture(t)
	f.server.Config.Handler.(*echo.Echo).POST("/:org_slug/revoke", f.handler.Revoke)
	ctx := context.Background()
	other, _, err := f.handler.clients.Create(ctx, f.org.ID, "", "resource is not requester", []string{"https://rp.invalid/cb"}, nil, nil, nil, nil, true)
	require.NoError(t, err)
	mapper := &models.ProtocolMapper{OrgID: f.org.ID, ClientID: f.client.ClientID, Name: "resource audience", MapperType: "hardcoded", ClaimName: "aud", ClaimValue: &other.ClientID, AddToAccessToken: true}
	_, err = repository.NewMapperRepository(f.pool).Create(ctx, mapper)
	require.NoError(t, err)
	// Neither an existing identity-shaped claim nor the new claim may replace
	// the owner assigned from authenticated admission.
	for _, name := range []string{"azp", oidc.OAuthClientOwnerClaim, "jti", "sub", "org_id", "scope"} {
		_, err = repository.NewMapperRepository(f.pool).Create(ctx, &models.ProtocolMapper{OrgID: f.org.ID, ClientID: f.client.ClientID, Name: name, MapperType: "hardcoded", ClaimName: name, ClaimValue: &other.ClientID, AddToAccessToken: true})
		require.NoError(t, err)
	}
	tokens, _ := f.loginConfidential(t)
	tc, err := f.handler.verificationTC(ctx, "https://issuer.example/"+f.org.Slug, f.org.Slug)
	require.NoError(t, err)
	tok, jti, _, err := tc.VerifyAccessToken(tokens.AccessToken)
	require.NoError(t, err)
	require.Equal(t, []string{other.ClientID}, tok.Audience())
	owner, _ := tok.Get(oidc.OAuthClientOwnerClaim)
	require.Equal(t, f.client.ClientID, owner)
	require.Equal(t, f.user.ID.String(), tok.Subject())
	require.NotEqual(t, other.ClientID, jti, "mapper cannot redirect a JTI-indexed revocation sink")
	org, _ := tok.Get("org_id")
	require.Equal(t, f.org.ID.String(), org)
	azp, _ := tok.Get("azp")
	require.Equal(t, other.ClientID, azp, "mapped azp is not authenticated client ownership")
	var actualClient string
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT client_id FROM authorization_codes WHERE access_token_jti=$1`, jti).Scan(&actualClient))
	require.Equal(t, f.client.ClientID, actualClient)
	t.Logf("verified requester=%s resource audience=%v subject=%s; mapper configured by authorized fixture", actualClient, tok.Audience(), tok.Subject())
	snapshot := func() int {
		var n int
		require.NoError(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM identity.delegation_parent_revocations WHERE jti=$1`, jti).Scan(&n))
		return n
	}
	require.Zero(t, snapshot())
	rec := f.call(t, "POST", "/"+f.org.Slug+"/revoke", url.Values{"client_id": {other.ClientID}, "token": {tokens.AccessToken}})
	require.Equal(t, 200, rec.Code, rec.Body.String())
	require.Zero(t, snapshot(), "mapped resource audience must not authorize another client to revoke")
	rec = f.source(t, "/revoke", url.Values{"token": {tokens.AccessToken}})
	require.Equal(t, 200, rec.Code, rec.Body.String())
	require.Equal(t, 1, snapshot(), "authenticated issuer-assigned owner can revoke irrespective of resource audience")
}

func TestRevocationExchangeResourceDoesNotBecomeOwner(t *testing.T) {
	f := newExchangeFixture(t)
	ctx := context.Background()
	resource, _, err := f.handler.clients.Create(ctx, f.org.ID, "api-resource", "registered resource", []string{}, nil, nil, nil, nil, true)
	require.NoError(t, err)
	form := f.form(f.issue(t, nil))
	form.Set("audience", resource.ClientID)
	out := exchangeOutput(t, f.request(form))
	tc, err := f.handler.verificationTC(ctx, "https://issuer.example/"+f.org.Slug, f.org.Slug)
	require.NoError(t, err)
	tok, jti, _, err := tc.VerifyClientOwnedAccessToken(out.AccessToken)
	require.NoError(t, err)
	owner, _ := tok.Get(oidc.OAuthClientOwnerClaim)
	require.Equal(t, f.client.ClientID, owner)
	require.Equal(t, []string{resource.ClientID}, tok.Audience())
	e := echo.New()
	e.POST("/:org_slug/revoke", f.handler.Revoke)
	require.Equal(t, 200, revokeRequest(e, f.org.Slug, url.Values{"client_id": {resource.ClientID}, "token": {out.AccessToken}}, "", "").Code)
	revoked, err := f.handler.store.IsRevoked(ctx, jti)
	require.NoError(t, err)
	require.False(t, revoked)
	require.Equal(t, 200, revokeRequest(e, f.org.Slug, url.Values{"client_id": {f.client.ClientID}, "token": {out.AccessToken}}, "", "").Code)
	revoked, err = f.handler.store.IsRevoked(ctx, jti)
	require.NoError(t, err)
	require.True(t, revoked)
}
