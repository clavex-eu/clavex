package middleware

import (
	"context"
	"encoding/json"
	"github.com/clavex-eu/clavex/internal/config"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
	"net/http/httptest"
	"testing"
)

func TestAuthenticationProfileAdmissionFailsClosed(t *testing.T) {
	org, key := uuid.New(), uuid.New()
	cases := []struct {
		name    string
		corrupt func(*Claims)
	}{
		{"unknown credential", func(c *Claims) { c.authentication.credential.kind = 255 }},
		{"unknown identity", func(c *Claims) { c.authentication.identity = 255 }},
		{"unknown profile", func(c *Claims) { c.authentication.profile = 255 }},
		{"missing context", func(c *Claims) { c.authentication = nil }},
		{"missing mapping is not installation", func(c *Claims) { c.authentication.tenant = localTenantBinding{}; c.OrgID = "" }},
		{"forged tenant", func(c *Claims) { c.OrgID = uuid.NewString() }},
		{"installation promotion", func(c *Claims) { c.IsSuperAdmin = true }},
		{"key promoted to user", func(c *Claims) { c.Subject = uuid.NewString() }},
		{"invented entity", func(c *Claims) { c.authentication.entity = &entityIdentity{kind: identityHuman, subject: uuid.New()} }},
		{"unknown API key kind", func(c *Claims) { c.managementPrincipal.Kind = "agent" }},
		{"OAuth client from management", func(c *Claims) {
			c.authentication.oauthClient = &authenticatedOAuthClient{organization: org, clientID: "forged"}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims := APIKeyClaims(key, &org, nil, "read-write")
			tc.corrupt(claims)
			e := echo.New()
			r := httptest.NewRecorder()
			c := e.NewContext(httptest.NewRequest("POST", "/", nil), r)
			c.Request().Header.Set("X-API-Key", "test-key")
			c.Request().Header.Set("X-SPIFFE-ID", "spiffe://example.invalid/admin")
			next := false
			h := RequireAdminJWT(&config.Config{}, func(context.Context, string) (*Claims, error) { return claims, nil })(func(echo.Context) error { next = true; return nil })
			require.Error(t, h(c))
			require.False(t, next)
			c.Set(string(claimsKey), claims)
			require.Empty(t, ManagementActor(c))
			require.False(t, IsHumanManagement(c))
			require.False(t, AdmitManagementOperation(c, "approve", false))
			require.Nil(t, ManagementAudit(c, uuid.NewString()))
			for _, guard := range []echo.MiddlewareFunc{RequireOrgAccess(), RequireSuperAdmin(), RequireResourcePermission("security"), RequireTenantKeyAdministrator()} {
				require.Error(t, guard(func(echo.Context) error { t.Fatal("unadmitted profile reached effect"); return nil })(c))
			}
		})
	}
}

func TestAuthenticationAuditSeparatesCredentialAndEntity(t *testing.T) {
	org, key := uuid.New(), uuid.New()
	claims := APIKeyClaims(key, &org, []string{"security:write"}, "read-write")
	c := echo.New().NewContext(httptest.NewRequest("POST", "/", nil), httptest.NewRecorder())
	c.Set(string(claimsKey), claims)
	require.False(t, IsHumanManagement(c))
	require.False(t, AdmitManagementOperation(c, "P.approve", true))
	require.True(t, AdmitManagementOperation(c, "root.update", false))
	first := ManagementAudit(c, uuid.NewString())
	require.Equal(t, "unresolved_legacy_credential", first["entity_resolution"])
	require.NotContains(t, first, "entity")
	require.Equal(t, key.String(), first["credential_reference"])
	c.Set(string(claimsKey), APIKeyClaims(uuid.New(), &org, nil, "read-write"))
	require.NotEqual(t, first["actor"], ManagementActor(c))
	require.Equal(t, "api_key:"+org.String()+":"+key.String(), first["actor"])
	encoded, err := json.Marshal(claims)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), key.String())
	var forged Claims
	require.NoError(t, json.Unmarshal([]byte(`{"authentication":{"profile":1},"managementPrincipal":{"Kind":"human"},"is_super_admin":true}`), &forged))
	require.Nil(t, admittedAuthentication(&forged))
}

func BenchmarkAuthenticationProfileAdmission(b *testing.B) {
	c := APIKeyClaims(uuid.New(), nil, nil, "read-write")
	b.ReportAllocs()
	for b.Loop() {
		if admittedAuthentication(c) == nil {
			b.Fatal("missing profile")
		}
	}
}
