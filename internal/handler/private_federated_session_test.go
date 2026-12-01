package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/clavex-eu/clavex/internal/session"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

func TestPrivateSPIDProofIsBoundToOptInTenantRPAndBrowser(t *testing.T) {
	e := echo.New()
	h := &OIDCHandler{spidReuse: &spidReusePolicy{TenantID: "tenant", Provider: "https://idp.example.test", Origin: "https://clavex.example.test", Clients: []string{"app", "second"}}}
	login := &session.LoginSession{ID: "owned-transaction", OrgID: "tenant", ClientID: "app"}
	req := httptest.NewRequest(http.MethodGet, "https://clavex.example.test/t/authorize", nil)
	response := httptest.NewRecorder()
	h.bindSPIDBrowser(e.NewContext(req, response), login)
	cookies := response.Result().Cookies()
	require.Len(t, cookies, 1)
	require.True(t, cookies[0].Secure && cookies[0].HttpOnly)
	require.Equal(t, http.SameSiteNoneMode, cookies[0].SameSite)
	without := httptest.NewRequest(http.MethodPost, "https://clavex.example.test/spid/callback", nil)
	require.False(t, spidBrowserBound(e.NewContext(without, httptest.NewRecorder()), login))
	req.AddCookie(cookies[0])
	require.True(t, spidBrowserBound(e.NewContext(req, httptest.NewRecorder()), login))
	for _, candidate := range []session.LoginSession{
		{OrgID: "different", ClientID: "app"}, {OrgID: "tenant", ClientID: "other"},
	} {
		candidate.ID = "owned-new"
		out := httptest.NewRecorder()
		h.bindSPIDBrowser(e.NewContext(req, out), &candidate)
		require.Empty(t, out.Result().Cookies())
		require.Empty(t, candidate.SPIDBrowserProof)
	}
}
