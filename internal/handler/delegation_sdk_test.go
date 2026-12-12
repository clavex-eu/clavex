package handler

import (
	"context"
	"github.com/clavex-eu/clavex/internal/middleware"
	sdk "github.com/clavex-eu/clavex-sdk-go"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func mountDelegationIntegration(f *delegationFixture) {
	e := f.server.Config.Handler.(*echo.Echo)
	a := e.Group("/api/v1/organizations/:org_id", middleware.RequireAdminJWT(f.handler.cfg), middleware.RequireOrgAccess(), middleware.RequireResourcePermission("security"))
	tr := NewCrossOrgTrustHandler(f.handler.pool)
	a.GET("/cross-org-trusts", tr.List)
	a.POST("/cross-org-trusts", tr.Create)
	a.GET("/cross-org-trusts/:trust_id", tr.Get)
	a.PUT("/cross-org-trusts/:trust_id", tr.Update)
	a.GET("/delegation-bindings", f.handler.DelegationBindingList)
	a.GET("/delegation-bindings/:binding_id", f.handler.DelegationBindingGet)
	a.GET("/delegation-status", f.handler.DelegationProfileStatus)
	e.POST("/:org_slug/delegation/grants/:grant_id/status", f.handler.DelegationGrantStatus)
}

type delegationTestTransport struct {
	server string
	base   http.RoundTripper
}

func (d delegationTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	cp := req.Clone(req.Context())
	u, _ := url.Parse(d.server)
	cp.URL.Scheme = u.Scheme
	cp.URL.Host = u.Host
	return d.base.RoundTrip(cp)
}
func TestDelegationSDKTrustRevisionAndInvalidation(t *testing.T) {
	f := newDelegationFixture(t)
	mountDelegationIntegration(f)
	ctx := context.Background()
	a, e := sdk.New(f.server.URL, sdk.WithToken(f.adminA))
	require.NoError(t, e)
	b, e := sdk.New(f.server.URL, sdk.WithToken(f.adminB))
	require.NoError(t, e)
	source, target := f.org.ID.String(), f.other.ID.String()
	id := f.binding.TrustID.String()
	tr, e := a.CrossOrgTrust.Get(ctx, source, id)
	require.NoError(t, e)
	require.Equal(t, source, tr.SourceOrgID)
	require.Equal(t, target, tr.TargetOrgID)
	require.EqualValues(t, 1, tr.Revision)
	_, e = b.CrossOrgTrust.Get(ctx, source, id)
	require.Error(t, e)
	status, e := a.Delegation.Status(ctx, source)
	require.NoError(t, e)
	require.True(t, status.ConfiguredGateValid)
	list, e := a.Delegation.List(ctx, source)
	require.NoError(t, e)
	require.Len(t, list, 1)
	p := sdk.UpdateCrossOrgTrustParams{AllowedClientIDs: tr.AllowedClientIDs, AllowedScopes: tr.AllowedScopes, MaxTokenTTL: tr.MaxTokenTTL, RequireMFA: tr.RequireMFA, IsActive: tr.IsActive}
	same, e := a.CrossOrgTrust.Update(ctx, source, id, tr.Revision, p)
	require.NoError(t, e)
	require.Equal(t, tr.Revision, same.Revision)
	f.approve(t)
	tokens, cookies := f.loginConfidential(t)
	grant := f.consent(t, tokens.AccessToken, cookies)
	p.AllowedScopes = []string{"read"}
	updated, e := a.CrossOrgTrust.Update(ctx, source, id, tr.Revision, p)
	require.NoError(t, e)
	require.Equal(t, tr.Revision+1, updated.Revision)
	_, e = a.CrossOrgTrust.Update(ctx, source, id, tr.Revision, p)
	require.Error(t, e)
	revoked, e := a.Delegation.Get(ctx, source, f.binding.ID.String())
	require.NoError(t, e)
	require.True(t, revoked.Revoked)
	assertDelegationRejected(t, f.source(t, "/delegation/assertions", url.Values{"parent_token": {tokens.AccessToken}, "grant_id": {grant.String()}, "binding_id": {f.binding.ID.String()}}))
	p.IsActive = false
	updated, e = a.CrossOrgTrust.Update(ctx, source, id, updated.Revision, p)
	require.NoError(t, e)
	p.IsActive = true
	updated, e = a.CrossOrgTrust.Update(ctx, source, id, updated.Revision, p)
	require.NoError(t, e)
	_, e = a.Delegation.Get(ctx, target, f.binding.ID.String())
	require.Error(t, e) // A may not act as B
	revoked, e = b.Delegation.Get(ctx, target, f.binding.ID.String())
	require.NoError(t, e)
	require.True(t, revoked.Revoked)
	var count int
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT count(*) FROM identity.cross_org_trust_versions WHERE trust_id=$1`, f.binding.TrustID).Scan(&count))
	require.EqualValues(t, updated.Revision, count)
}
func TestDelegationSDKPublicRuntimeAgainstHandlers(t *testing.T) {
	f := newPublicDelegationFixture(t)
	mountDelegationIntegration(f.delegationFixture)
	f.bootstrap(t)
	hc := &http.Client{Transport: delegationTestTransport{f.server.URL, http.DefaultTransport}}
	runtime, e := sdk.NewDelegationRuntime("https://issuer.example/"+f.org.Slug, hc)
	require.NoError(t, e)
	proof := func(_ context.Context, method, endpoint, parent, nonce string) (string, error) {
		return publicDPoP(t, f.key, endpoint, parent, nonce, nil), nil
	}
	ctx := context.Background()
	grant, e := runtime.GrantStatus(ctx, f.client.ClientID, f.grant.String(), f.parent.AccessToken, proof, nil)
	require.NoError(t, e)
	require.Equal(t, f.jkt, grant.SourceJKT)
	assertion, e := runtime.Issue(ctx, f.client.ClientID, f.binding.ID.String(), f.grant.String(), f.parent.AccessToken, "read", proof, nil)
	require.NoError(t, e)
	require.NotEmpty(t, assertion.Assertion)
	f.independentProof(t, assertion.Assertion)
	target, e := sdk.NewDelegationRuntime("https://issuer.example/"+f.other.Slug, hc)
	require.NoError(t, e)
	auth := func(_ context.Context, endpoint string) (url.Values, error) {
		return f.authForm(t, f.other, f.b, url.Values{}), nil
	}
	tok, e := target.Redeem(ctx, f.b.ClientID, assertion.Assertion, f.b.ClientID, "read", auth)
	require.NoError(t, e)
	require.NotEmpty(t, tok.AccessToken)
	claims := f.verifyResource(tok.AccessToken)
	require.NotNil(t, claims)
	_, e = target.Redeem(ctx, f.b.ClientID, assertion.Assertion, f.b.ClientID, "read", auth)
	require.Error(t, e)
	_, e = runtime.GrantStatus(ctx, f.client.ClientID, f.grant.String(), f.parent.AccessToken, nil, nil)
	require.Error(t, e)
	require.NoError(t, runtime.Revoke(ctx, f.client.ClientID, f.binding.ID.String(), f.grant.String(), f.parent.AccessToken, "consent", "", proof, nil))
	_, e = runtime.Issue(ctx, f.client.ClientID, f.binding.ID.String(), f.grant.String(), f.parent.AccessToken, "read", proof, nil)
	require.Error(t, e)
}

func TestDelegationTrustUpdateHTTPPreconditions(t *testing.T) {
	f := newDelegationFixture(t)
	mountDelegationIntegration(f)
	base := "/api/v1/organizations/" + f.org.ID.String() + "/cross-org-trusts/" + f.binding.TrustID.String()
	valid := `{"allowed_client_ids":["` + f.b.ClientID + `"],"allowed_scopes":["read"],"max_token_ttl":null,"require_mfa":false,"is_active":true}`
	for _, tc := range []struct {
		name, token, path, tag, body string
		status                       int
	}{
		{"missing revision", f.adminA, base, "", valid, 428},
		{"unquoted revision", f.adminA, base, "1", valid, 400},
		{"missing full policy", f.adminA, base, `"1"`, `{"is_active":true}`, 400},
		{"null state", f.adminA, base, `"1"`, strings.Replace(valid, `"is_active":true`, `"is_active":null`, 1), 400},
		{"other admin", f.adminB, base, `"1"`, valid, 403},
		{"no authentication", "", base, `"1"`, valid, 401},
		{"stale", f.adminA, base, `"9"`, valid, 412},
		{"foreign target client", f.adminA, base, `"1"`, strings.Replace(valid, f.b.ClientID, f.client.ClientID, 1), 404},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, e := http.NewRequest("PUT", f.server.URL+tc.path, strings.NewReader(tc.body))
			require.NoError(t, e)
			req.Header.Set("Content-Type", "application/json")
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			if tc.tag != "" {
				req.Header.Set("If-Match", tc.tag)
			}
			res, e := f.http.Do(req)
			require.NoError(t, e)
			defer res.Body.Close()
			body, e := io.ReadAll(res.Body)
			require.NoError(t, e)
			require.Equal(t, tc.status, res.StatusCode, string(body))
			require.NotContains(t, string(body), "access_token")
			require.NotContains(t, string(body), "delegation_assertion")
		})
	}
	var rev int
	require.NoError(t, f.pool.QueryRow(context.Background(), `SELECT revision FROM identity.cross_org_trusts WHERE id=$1`, f.binding.TrustID).Scan(&rev))
	require.Equal(t, 1, rev)
}

func TestDelegationSDKCreateRetainsDirectionalOwnership(t *testing.T) {
	f := newDelegationFixture(t)
	mountDelegationIntegration(f)
	ctx := context.Background()
	other, e := f.handler.orgs.Create(ctx, "SDK target", "a2d2i-"+uuid.NewString(), nil)
	require.NoError(t, e)
	t.Cleanup(func() {
		_, e := f.pool.Exec(ctx, `DELETE FROM identity.organizations WHERE id=$1`, other.ID)
		require.NoError(t, e)
	})
	client, _, e := f.handler.clients.Create(ctx, other.ID, "sdk-"+uuid.NewString(), "SDK target", []string{}, nil, []string{tokenExchangeGrantType}, nil, nil, true)
	require.NoError(t, e)
	a, e := sdk.New(f.server.URL, sdk.WithToken(f.adminA))
	require.NoError(t, e)
	created, e := a.CrossOrgTrust.Create(ctx, f.org.ID.String(), sdk.CreateCrossOrgTrustParams{TargetOrgSlug: other.Slug, AllowedClientIDs: []string{client.ClientID}, AllowedScopes: []string{"read"}})
	require.NoError(t, e)
	require.Equal(t, f.org.ID.String(), created.SourceOrgID)
	require.Equal(t, other.ID.String(), created.TargetOrgID)
	require.EqualValues(t, 1, created.Revision)
	_, e = a.CrossOrgTrust.Create(ctx, f.org.ID.String(), sdk.CreateCrossOrgTrustParams{TargetOrgSlug: other.Slug, AllowedClientIDs: []string{client.ClientID}})
	require.Error(t, e)
	_, e = a.CrossOrgTrust.Create(ctx, f.org.ID.String(), sdk.CreateCrossOrgTrustParams{TrustedOrgSlug: other.Slug}) //nolint:staticcheck // SA1019: the deprecated field is intentionally submitted to verify legacy-input rejection.
	require.Error(t, e)
}
