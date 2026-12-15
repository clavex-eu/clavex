package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/clavex-eu/clavex/internal/federation"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

func TestDefaultOutboundPolicies(t *testing.T) {
	ctx := context.Background()
	_, err := fetchWAGJWKS(ctx, "https://issuer.example", "https://other.invalid/key")
	require.ErrorContains(t, err, "origin must match")
	_, err = enterpriseReadMetadata(ctx, "https://metadata.invalid:444/")
	require.ErrorIs(t, err, repository.ErrFederationAuthority)
	local := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("unexpected local request") }))
	defer local.Close()
	resp, err := federation.NewResolver(nil).ProtocolHTTPClient().Get(local.URL)
	if resp != nil {
		resp.Body.Close()
	}
	require.ErrorContains(t, err, "safehttp:")
	_, err = oidc.FetchRequestURI(ctx, local.URL, &models.OIDCClient{}, "https://issuer.example")
	require.ErrorContains(t, err, "safehttp:")
}

func TestLogoutRegistrationBeforeSessionSelection(t *testing.T) {
	f := vciFixture(t)
	h, id, _ := confidentialWallet(t, f)
	const registered = "https://app.example/end"
	result, err := f.pool.Exec(context.Background(), "UPDATE identity.oidc_clients SET post_logout_redirect_uris=$1 WHERE org_id=$2 AND client_id=$3", []string{registered}, f.org.ID, id)
	require.NoError(t, err)
	require.EqualValues(t, 1, result.RowsAffected())
	for _, target := range []string{registered, registered + "/other", "https://another.example/end"} {
		q := url.Values{"client_id": {id}, "post_logout_redirect_uri": {target}}
		rec := httptest.NewRecorder()
		c := echo.New().NewContext(httptest.NewRequest(http.MethodGet, "https://issuer.example/"+f.org.Slug+"/logout?"+q.Encode(), nil), rec)
		c.SetParamNames("org_slug")
		c.SetParamValues(f.org.Slug)
		err = h.confirmRPLogout(c, id)
		if target == registered {
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, rec.Code)
			require.JSONEq(t, `{"message":"no local session"}`, rec.Body.String())
		} else {
			require.ErrorIs(t, err, echo.ErrBadRequest)
		}
		require.Empty(t, rec.Header().Get("Location"))
	}
}
