package middleware

import (
	"context"
	"encoding/json"
	"github.com/clavex-eu/clavex/internal/config"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

func TestManagementPrincipalIsNotAHumanOrJWTClaim(t *testing.T) {
	org, key := uuid.New(), uuid.New()
	c := echo.New().NewContext(httptest.NewRequest("GET", "/", nil), httptest.NewRecorder())
	c.Request().Header.Set("X-Owner", uuid.NewString())
	claims := APIKeyClaims(key, &org, []string{"security:write"}, "read-write")
	c.Set(string(claimsKey), claims)
	require.Empty(t, claims.Subject)
	want := "api_key:" + org.String() + ":" + key.String()
	require.Equal(t, want, ManagementActor(c))
	require.True(t, IsMachineManagement(c))
	encoded, err := json.Marshal(claims)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), key.String())
	var parsed Claims
	require.NoError(t, json.Unmarshal([]byte(`{"managementPrincipal":{"Kind":"api_key"},"sub":"human"}`), &parsed))
	c.Set(string(claimsKey), &parsed)
	require.False(t, IsMachineManagement(c))
	require.Empty(t, ManagementActor(c)) // decoded claims alone are not verified evidence
	c.Set(string(claimsKey), APIKeyClaims(key, &org, []string{}, "read-only"))
	require.Equal(t, want, ManagementActor(c))
	require.Nil(t, APIKeyClaims(uuid.Nil, &org, nil, "read-write"))
}

func TestMachineScopeAndExplicitCredentialDoNotFallBack(t *testing.T) {
	org, key := uuid.New(), uuid.New()
	for _, tc := range []struct {
		name, method string
		claims       *Claims
		status       int
	}{
		{"read allowed", "GET", APIKeyClaims(key, &org, []string{"security:write"}, "read-only"), 204},
		{"read scope never writes", "POST", APIKeyClaims(key, &org, []string{"security:write"}, "read-only"), 403},
		{"unknown key cannot use ambient session", "GET", nil, 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := echo.New()
			req := httptest.NewRequest(tc.method, "/", nil)
			req.Header.Set("X-API-Key", "unrecognised")
			req.Header.Set("Authorization", "Bearer unrelated-credential")
			r := httptest.NewRecorder()
			c := e.NewContext(req, r)
			h := RequireAdminJWT(&config.Config{}, func(context.Context, string) (*Claims, error) { return tc.claims, nil })(func(c echo.Context) error { return c.NoContent(204) })
			if err := h(c); err != nil {
				e.HTTPErrorHandler(err, c)
			}
			require.Equal(t, tc.status, r.Code)
		})
	}
}
