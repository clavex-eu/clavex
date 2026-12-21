package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

func TestMaintenanceAgentDelegation(t *testing.T) {
	f := vciFixture(t)
	org := f.org
	org.Settings = map[string]any{"agent_delegable_scopes": []any{"mcp:read"}}
	c := echo.New().NewContext(httptest.NewRequest(http.MethodPost, "/", nil), httptest.NewRecorder())
	authorize := func(scope string) error {
		return authorizeDelegation(c, f.pool, org, "agent", "synthetic", "https://issuer.example", []string{scope})
	}
	denied := func(scope string) {
		var e *echo.HTTPError
		require.ErrorAs(t, authorize(scope), &e)
		require.Equal(t, http.StatusForbidden, e.Code)
	}
	perms := []string{middleware.PermUsersWrite, middleware.PermAgentDelegate}
	c.Set("claims", middleware.APIKeyClaims(uuid.New(), &org.ID, perms[:1], "org"))
	denied("mcp:read")
	c.Set("claims", middleware.APIKeyClaims(uuid.New(), &org.ID, perms, "org"))
	require.NoError(t, authorize("mcp:read"))
	denied(ScopeDeviceCARotationManage)
	denied(ScopeSSHCARotationManage)
	require.True(t, protectedGrant(c, perms))
}
