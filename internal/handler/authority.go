package handler

import (
	"net/http"
	"slices"
	"strings"

	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
)

// Sensitive grants are affirmative. In particular an empty union of assigned
// roles must never turn into legacy full access when a role is withdrawn.
func hasAuthority(c echo.Context, pool *pgxpool.Pool, org uuid.UUID, manage, grant string) (bool, error) {
	claims := middleware.GetClaims(c)
	if claims == nil || !claims.IsAdmin || middleware.ManagementActor(c) == "" {
		return false, nil
	}
	if middleware.IsMachineManagement(c) {
		return claims.OrgID == org.String() && slices.Contains(claims.Permissions, grant) && slices.Contains(claims.Permissions, manage), nil
	}
	if claims.IsSuperAdmin {
		return true, nil
	}
	user, err := uuid.Parse(claims.Subject)
	if err != nil || claims.OrgID != org.String() {
		return false, nil
	}
	var allowed bool
	err = pool.QueryRow(c.Request().Context(), `SELECT COALESCE(bool_or($3=ANY(r.permissions)) AND bool_or($4=ANY(r.permissions)),false)
 FROM identity.admin_role_assignments a JOIN identity.admin_roles r ON r.org_id=a.org_id AND r.id=a.role_id
 JOIN identity.users u ON (u.org_id,u.id)=(a.org_id,a.user_id)
 WHERE a.org_id=$1 AND a.user_id=$2 AND u.is_active`, org, user, manage, grant).Scan(&allowed)
	return allowed, err
}

func policyReceipt(c echo.Context, pool *pgxpool.Pool, org uuid.UUID, action string, allowed bool, details map[string]any) error {
	status := "success"
	if !allowed {
		status = "failure"
	}
	details["actor"] = middleware.ManagementActor(c)
	if err := repository.NewAuditRepository(pool).Record(c.Request().Context(), &models.AuditLog{OrgID: &org, Action: action, Status: status, Metadata: details}); err != nil {
		return echo.ErrServiceUnavailable
	}
	return nil
}

// The decision records approval of the ceiling, independently of whether
// subsequent key generation or persistence succeeds.
func authorizeDelegation(c echo.Context, pool *pgxpool.Pool, org *models.Organization, kind, principal, audience string, scopes []string) error {
	manage, grant := middleware.PermClientsWrite, middleware.PermServiceDelegate
	if kind == "agent" {
		manage, grant = middleware.PermUsersWrite, middleware.PermAgentDelegate
	}
	ok, err := hasAuthority(c, pool, org.ID, manage, grant)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	allowed, limited := org.Settings[kind+"_delegable_scopes"]
	ceiling, _ := allowed.([]any)
	for _, scope := range scopes {
		if scope == "" || len(scope) > 256 || strings.IndexFunc(scope, func(r rune) bool { return r < 33 || r > 126 || r == '"' || r == '\\' }) >= 0 {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid scope token")
		}
		if limited && !slices.Contains(ceiling, any(scope)) {
			ok = false
		}
	}
	if err := policyReceipt(c, pool, org.ID, "nhi."+kind+".delegation", ok, map[string]any{"principal": principal, "audience": audience, "scopes": scopes}); err != nil {
		return err
	}
	if !ok {
		return echo.NewHTTPError(http.StatusForbidden, "explicit delegation and tenant scope approval required")
	}
	return nil
}

func protectedGrant(c echo.Context, permissions []string) bool {
	for _, p := range permissions {
		if p == middleware.PermAgentDelegate || p == middleware.PermServiceDelegate || p == middleware.PermTemplatePublish {
			a := middleware.GetClaims(c)
			return a == nil || !a.IsSuperAdmin || middleware.IsMachineManagement(c)
		}
	}
	return false
}
