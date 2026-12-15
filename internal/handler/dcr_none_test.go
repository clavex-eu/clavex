package handler

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/google/uuid"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

// DCR's declared authentication method determines public-client classification;
// the old DCR implementation stored an unusable secret hash for method none.
func TestDCRNoneClientAuthentication(t *testing.T) {
	f := newSPIFFEHTTPFixture(t)
	ctx := context.Background()
	for _, method := range []string{"none", "client_secret_basic"} {
		t.Run(method, func(t *testing.T) {
			status, body := spiffeJSON(t, f.server.Client(), http.MethodPost, f.server.URL+"/"+f.org.Slug+"/register", map[string]any{
				"redirect_uris": []string{"https://rp.invalid/cb"}, "token_endpoint_auth_method": method,
			}, nil)
			require.Equal(t, http.StatusCreated, status)
			id := body["client_id"].(string)
			repo := repository.NewClientRepository(f.h.pool)
			stored, err := repo.GetByClientID(ctx, id)
			require.NoError(t, err)
			require.Equal(t, []string{"authorization_code"}, stored.GrantTypes)
			require.Equal(t, f.org.ID, stored.OrgID)
			if method == "none" {
				require.NotContains(t, body, "client_secret")
				require.Nil(t, stored.ClientSecretHash)
			} else {
				require.NotNil(t, stored.ClientSecretHash)
			}
			authenticate := func(secret string, basic bool) error {
				form := url.Values{"client_id": {id}}
				if secret != "" {
					form.Set("client_secret", secret)
				}
				req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				if basic {
					req.SetBasicAuth(id, secret)
				}
				c := echo.New().NewContext(req, httptest.NewRecorder())
				c.SetPath("/:org_slug/token")
				c.SetParamNames("org_slug")
				c.SetParamValues(f.org.Slug)
				_, _, _, err := f.h.authenticateClient(c)
				return err
			}
			if method == "none" {
				require.NoError(t, authenticate("", false))
				require.Error(t, authenticate("unexpected", false))
				require.Error(t, authenticate("", true))
				// Restore precisely the historical DCR state, without changing registration.
				_, err = f.h.pool.Exec(ctx, `UPDATE identity.oidc_clients SET client_secret_hash='$2a$12$historical-unused-DCR-hash' WHERE client_id=$1`, id)
				require.NoError(t, err)
				require.NoError(t, authenticate("", false))
			} else {
				require.Error(t, authenticate("", false))
				require.Error(t, authenticate("wrong", true))
				require.NoError(t, authenticate(body["client_secret"].(string), true))
			}
		})
	}
}

func TestDCRNonePKCEAndGrantIsolation(t *testing.T) {
	f := newSPIFFEHTTPFixture(t)
	ctx := context.Background()
	status, body := spiffeJSON(t, f.server.Client(), http.MethodPost, f.server.URL+"/"+f.org.Slug+"/register", map[string]any{
		"redirect_uris": []string{"https://rp.invalid/cb"}, "token_endpoint_auth_method": "none", "grant_types": []string{"authorization_code", "refresh_token"},
	}, nil)
	require.Equal(t, http.StatusCreated, status)
	id := body["client_id"].(string)
	user, err := f.h.users.Create(ctx, f.org.ID, "dcr-"+uuid.NewString()+"@example.invalid", nil, nil)
	require.NoError(t, err)
	verifier := strings.Repeat("verified-pkce-", 4)
	digest := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(digest[:])
	for _, tc := range []struct {
		name, grant, proof, secret, tenant string
		success                            bool
	}{
		{"S256 code", "authorization_code", verifier, "", f.org.Slug, true},
		{"missing verifier", "authorization_code", "", "", f.org.Slug, false},
		{"wrong verifier", "authorization_code", "wrong", "", f.org.Slug, false},
		{"unexpected secret", "authorization_code", verifier, "unexpected", f.org.Slug, false},
		{"public CC denied", "client_credentials", "", "", f.org.Slug, false},
		{"unregistered exchange denied", "urn:ietf:params:oauth:grant-type:token-exchange", "", "", f.org.Slug, false},
		{"wrong tenant", "authorization_code", verifier, "", f.other.Slug, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code := uuid.NewString()
			origin := repository.HumanOrigin{Pending: "login:" + uuid.NewString(), Lineage: uuid.New()}
			require.NoError(t, repository.StartHuman(ctx, f.h.pool, f.org.ID, id, origin.Pending, time.Minute))
			require.NoError(t, f.h.codes.Create(repository.WithHumanOrigin(ctx, origin), repository.CreateAuthCodeParams{OrgID: f.org.ID, ClientID: id, UserID: user.ID, CodeHash: oidc.HashToken(code), RedirectURI: "https://rp.invalid/cb", Scope: "openid", PKCEChallenge: challenge, PKCEMethod: "S256", AuthTime: time.Now().Unix(), ExpiresAt: time.Now().Add(time.Minute)}))
			var before int
			require.NoError(t, f.h.pool.QueryRow(ctx, `SELECT count(*) FROM sessions.refresh_tokens WHERE client_id=$1`, id).Scan(&before))
			status, token := spiffeForm(t, f.server.Client(), f.server.URL+"/"+tc.tenant+"/token", url.Values{"grant_type": {tc.grant}, "client_id": {id}, "code": {code}, "redirect_uri": {"https://rp.invalid/cb"}, "code_verifier": {tc.proof}, "client_secret": {tc.secret}}, nil)
			if tc.success {
				require.Equal(t, 200, status)
				require.NotEmpty(t, token["access_token"])
			} else {
				require.NotEqual(t, 200, status)
				require.NotContains(t, token, "access_token")
				var after int
				require.NoError(t, f.h.pool.QueryRow(ctx, `SELECT count(*) FROM sessions.refresh_tokens WHERE client_id=$1`, id).Scan(&after))
				require.Equal(t, before, after)
			}
		})
	}
}
