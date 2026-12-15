package handler

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// The same HTTP cases can run with a read-only Go overlay of frozen R1 source.
// Only statuses, public registration metadata and issuance booleans are logged.
func TestDCRCompatibilityHTTPMatrix(t *testing.T) {
	f := newSPIFFEHTTPFixture(t)
	ctx := context.Background()
	register := func(method string) map[string]any {
		status, body := spiffeJSON(t, f.server.Client(), http.MethodPost, f.server.URL+"/"+f.org.Slug+"/register", map[string]any{"redirect_uris": []string{"https://rp.invalid/cb"}, "token_endpoint_auth_method": method, "grant_types": []string{"authorization_code", "refresh_token"}}, nil)
		require.Equal(t, 201, status)
		return body
	}
	fresh := register("none")
	historical := register("none")
	confidential := register("client_secret_basic")
	_, err := f.h.pool.Exec(ctx, `UPDATE identity.oidc_clients SET client_secret_hash='$2a$12$historical-unused-DCR-hash' WHERE client_id=$1`, historical["client_id"])
	require.NoError(t, err)
	legacy, _, err := f.h.clients.Create(ctx, f.org.ID, "", "legacy public", []string{"https://rp.invalid/cb"}, nil, []string{"authorization_code", "refresh_token"}, nil, nil, true)
	require.NoError(t, err)
	user, err := f.h.users.Create(ctx, f.org.ID, "dcr-compat-"+uuid.NewString()+"@example.invalid", nil, nil)
	require.NoError(t, err)
	proof := strings.Repeat("r12-valid-proof-", 4)
	digest := sha256.Sum256([]byte(proof))
	challenge := base64.RawURLEncoding.EncodeToString(digest[:])
	for _, tc := range []struct {
		name, id, tenant, secret, redirect, verifier, grant string
		want                                                int
	}{
		{"fresh public S256", fresh["client_id"].(string), f.org.Slug, "", "https://rp.invalid/cb", proof, "authorization_code", 200},
		{"historical DCR hash", historical["client_id"].(string), f.org.Slug, "", "https://rp.invalid/cb", proof, "authorization_code", 200},
		{"existing secretless public S256", legacy.ClientID, f.org.Slug, "", "https://rp.invalid/cb", proof, "authorization_code", 200},
		{"public missing verifier", legacy.ClientID, f.org.Slug, "", "https://rp.invalid/cb", "", "authorization_code", 400},
		{"public wrong verifier", legacy.ClientID, f.org.Slug, "", "https://rp.invalid/cb", "wrong", "authorization_code", 400},
		{"public redirect mismatch", legacy.ClientID, f.org.Slug, "", "https://other.invalid/cb", proof, "authorization_code", 400},
		{"public wrong tenant", legacy.ClientID, f.other.Slug, "", "https://rp.invalid/cb", proof, "authorization_code", 400},
		{"existing public CC denial", legacy.ClientID, f.org.Slug, "", "https://rp.invalid/cb", "", "client_credentials", 400},
		{"public unregistered exchange", legacy.ClientID, f.org.Slug, "", "https://rp.invalid/cb", "", "urn:ietf:params:oauth:grant-type:token-exchange", 400},
		{"confidential Basic S256", confidential["client_id"].(string), f.org.Slug, confidential["client_secret"].(string), "https://rp.invalid/cb", proof, "authorization_code", 200},
		{"confidential wrong secret", confidential["client_id"].(string), f.org.Slug, "wrong", "https://rp.invalid/cb", proof, "authorization_code", 400},
		{"confidential missing secret", confidential["client_id"].(string), f.org.Slug, "", "https://rp.invalid/cb", proof, "authorization_code", 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code := uuid.NewString()
			origin := repository.HumanOrigin{Pending: "login:" + uuid.NewString(), Lineage: uuid.New()}
			require.NoError(t, repository.StartHuman(ctx, f.h.pool, f.org.ID, tc.id, origin.Pending, time.Minute))
			require.NoError(t, f.h.codes.Create(repository.WithHumanOrigin(ctx, origin), repository.CreateAuthCodeParams{OrgID: f.org.ID, ClientID: tc.id, UserID: user.ID, CodeHash: oidc.HashToken(code), RedirectURI: "https://rp.invalid/cb", Scope: "openid", PKCEChallenge: challenge, PKCEMethod: "S256", AuthTime: time.Now().Unix(), ExpiresAt: time.Now().Add(time.Minute)}))
			before := f.authority(t)
			headers := map[string]string{}
			if tc.secret != "" {
				headers["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(tc.id+":"+tc.secret))
			}
			status, body := spiffeForm(t, f.server.Client(), f.server.URL+"/"+tc.tenant+"/token", url.Values{"grant_type": {tc.grant}, "client_id": {tc.id}, "code": {code}, "redirect_uri": {tc.redirect}, "code_verifier": {tc.verifier}}, headers)
			observation, _ := json.Marshal(map[string]any{"case": tc.name, "HTTP": status, "oauth_error": body["error"], "access_token_issued": body["access_token"] != nil, "durable_authority_unchanged": before == f.authority(t)})
			t.Logf("DCR_HTTP_OBSERVATION %s", observation)
			require.Equal(t, tc.want, status)
			if tc.want != 200 {
				require.NotContains(t, body, "access_token")
				require.Equal(t, before, f.authority(t))
			} else {
				require.NotEmpty(t, body["access_token"])
			}
		})
	}
	for _, method := range []string{"none", "client_secret_basic"} {
		status, body := spiffeJSON(t, f.server.Client(), http.MethodPost, f.server.URL+"/"+f.org.Slug+"/register", map[string]any{"token_endpoint_auth_method": method}, nil)
		require.Equal(t, 400, status)
		require.NotContains(t, body, "client_id")
	}
}

func TestDCRConfidentialRegisteredScope(t *testing.T) {
	f := newSPIFFEHTTPFixture(t)
	ctx := context.Background()
	cl, secret, err := f.h.clients.RegisterClient(ctx, repository.RegisterClientParams{OrgID: f.org.ID, RedirectURIs: []string{"https://rp.invalid/cb"}, GrantTypes: []string{"client_credentials"}, TokenEndpointAuthMethod: "client_secret_post", Scopes: []string{"openid"}})
	require.NoError(t, err)
	status, body := spiffeForm(t, f.server.Client(), f.server.URL+"/"+f.org.Slug+"/token", url.Values{"grant_type": {"client_credentials"}, "client_id": {cl.ClientID}, "client_secret": {secret}, "scope": {"openid forbidden"}}, nil)
	require.Equal(t, 200, status)
	require.Equal(t, "openid", body["scope"])
	require.NotEmpty(t, body["access_token"])
	stored, err := f.h.clients.GetByClientID(ctx, cl.ClientID)
	require.NoError(t, err)
	require.Equal(t, []string{"openid"}, stored.Scopes)
}
