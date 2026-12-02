package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/require"
)

// Admission reaches the required revision check without interpreting a machine
// credential as a human subject. No repository is needed before that boundary.
func TestTrustUpdateTypedMachineAdmission(t *testing.T) {
	tenant, foreign, key := uuid.New(), uuid.New(), uuid.New()
	for _, tc := range []struct {
		name        string
		owner       uuid.UUID
		scope       string
		permissions []string
		want        int
	}{
		{"tenant machine", tenant, "read-write", []string{"security:write"}, http.StatusPreconditionRequired},
		{"other tenant", foreign, "read-write", []string{"security:write"}, http.StatusForbidden},
		{"read only", tenant, "read-only", []string{"security:write"}, http.StatusForbidden},
		{"missing permission", tenant, "read-write", []string{"users:write"}, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := echo.New()
			verifier := middleware.APIKeyVerifyFunc(func(context.Context, string) (*middleware.Claims, error) {
				return middleware.APIKeyClaims(key, &tc.owner, tc.permissions, tc.scope), nil
			})
			h := &CrossOrgTrustHandler{}
			e.PUT("/organizations/:org_id/trusts/:trust_id", h.Update, middleware.RequireAdminJWT(&config.Config{}, verifier))
			req := httptest.NewRequest(http.MethodPut, "/organizations/"+tenant.String()+"/trusts/"+uuid.NewString(), nil)
			req.Header.Set("X-API-Key", "fixture-only-key")
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			require.Equal(t, tc.want, rec.Code)
		})
	}
}
