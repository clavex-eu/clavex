package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/clavex-eu/clavex/internal/distribution"
	"github.com/clavex-eu/clavex/internal/nhi/spiffe"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

func TestSPIFFERegistrationScopeCompatibilityProfiles(t *testing.T) {
	f := newDelegationFixture(t)
	f.server.Config.Handler.(*echo.Echo).POST("/:org_slug/register", f.handler.Register)
	for _, scope := range []string{"", "openid"} {
		request := map[string]any{"redirect_uris": []string{"https://rp.invalid/cb"}, "grant_types": []string{"client_credentials"}, "token_endpoint_auth_method": spiffe.Method, "spiffe_id": "spiffe://r1.invalid/service/test"}
		if scope != "" {
			request["scope"] = scope
		}
		raw, err := json.Marshal(request)
		require.NoError(t, err)
		req, err := http.NewRequest(http.MethodPost, f.server.URL+"/"+f.org.Slug+"/register", strings.NewReader(string(raw)))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		res, err := f.http.Do(req)
		require.NoError(t, err)
		var body map[string]any
		require.NoError(t, json.NewDecoder(res.Body).Decode(&body))
		require.NoError(t, res.Body.Close())
		if distribution.Public && scope == "" {
			require.Equal(t, 400, res.StatusCode)
			require.NotContains(t, body, "client_id")
			continue
		}
		require.Equal(t, 201, res.StatusCode)
		require.NotContains(t, body, "client_secret")
		row, err := f.handler.clients.GetForOrg(t.Context(), body["client_id"].(string), f.org.ID)
		require.NoError(t, err)
		if distribution.Public {
			require.Equal(t, []string{"openid"}, row.Scopes)
			require.Equal(t, "openid", body["scope"])
		} else {
			require.Equal(t, []string{"openid", "profile", "email"}, row.Scopes)
			require.NotContains(t, body, "scope")
		}
	}
}

func TestSPIFFERequestedScopeCompatibilityProfiles(t *testing.T) {
	for _, request := range []string{"openid", "openid profile", "openid admin", "", "openid  profile"} {
		want := true
		if distribution.RequireExplicitSPIFFEScopes {
			want = request == "openid" || request == "openid profile"
		}
		require.Equal(t, want, spiffeScopesAdmitted(request, []string{"openid", "profile"}), request)
	}
}

func TestSPIFFEParsedRequestCompatibilityProfiles(t *testing.T) {
	for _, method := range []string{spiffe.Method, spiffe.X509Method, spiffe.WITMethod} {
		for _, mutation := range []string{"valid", "duplicate scope", "empty scope", "secret presence", "empty authorization", "empty dpop", "assertion conflict"} {
			t.Run(method+"/"+mutation, func(t *testing.T) {
				form := url.Values{"client_id": {"registered"}, "grant_type": {"client_credentials"}, "scope": {"openid"}}
				if method == spiffe.Method {
					form.Set("client_assertion_type", spiffe.AssertionType)
					form.Set("client_assertion", "credential")
				}
				r := httptest.NewRequest(http.MethodPost, "/tenant/token", strings.NewReader(form.Encode()))
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				require.NoError(t, r.ParseForm())
				switch mutation {
				case "duplicate scope":
					r.PostForm.Add("scope", "openid")
				case "empty scope":
					r.PostForm.Set("scope", "")
				case "secret presence":
					r.PostForm.Set("client_secret", "")
				case "empty authorization":
					r.Header.Set("Authorization", "")
				case "empty dpop":
					r.Header.Set("DPoP", "")
				case "assertion conflict":
					r.PostForm.Add("client_assertion", "")
				}
				require.Equal(t, !distribution.Public || mutation == "valid", spiffeRequestProfileAdmitted(r, method))
			})
		}
	}
}
