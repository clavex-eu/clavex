package server

import (
	"github.com/stretchr/testify/require"
	"net/http/httptest"
	"testing"
)

func TestPublicPilotProvisioningRouteAbsent(t *testing.T) {
	t.Setenv("CLAVEX_CLOUD_PROVISION_TOKEN", "setting-a-secret-cannot-enable-this-route")
	srv := canonicalRouterFixture(t)
	for _, route := range srv.echo.Routes() {
		require.NotContains(t, []string{"/api/v1/system/cloud/provision", "/api/v1/system/cloud/billing-event", "/api/v1/organizations/:org_id/billing"}, route.Path)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/v1/system/cloud/provision", nil)
	// No host-dependent domain resolution in this in-memory fixture (nil SQL pool).
	req.Host = ""
	srv.echo.ServeHTTP(rec, req)
	// Existing /api/v1 middleware also protects unknown routes. Exclusion must
	// preserve that contract, not introduce a new unauthenticated 404 path.
	require.Equal(t, 401, rec.Code)
	control := httptest.NewRecorder()
	unknown := httptest.NewRequest("POST", "/api/v1/system/cloud/not-registered", nil)
	unknown.Host = ""
	srv.echo.ServeHTTP(control, unknown)
	require.Equal(t, control.Code, rec.Code)
	require.Equal(t, control.Body.String(), rec.Body.String())
	require.Nil(t, cloudProvisioningHandler(nil))
	require.Nil(t, cloudBillingEventHandler(nil))
	require.Nil(t, cloudBillingViewHandler(nil))
	// The public hook is a no-op even when no SQL authority exists.
	startReservedBilling(t.Context(), nil, srv.echo)
	for _, path := range []string{"/api/v1/system/cloud/billing-event", "/api/v1/organizations/00000000-0000-0000-0000-000000000001/billing"} {
		method := "POST"
		if path[len(path)-7:] == "billing" {
			method = "GET"
		}
		r := httptest.NewRecorder()
		q := httptest.NewRequest(method, path, nil)
		q.Host = ""
		srv.echo.ServeHTTP(r, q)
		require.Equal(t, 401, r.Code)
	}
}
