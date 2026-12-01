package middleware

import (
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
)

// ManagementPrincipal identifies a verified credential, not a user or OAuth actor.
// It is local authentication context and is never decoded from JWT claims or headers.
type ManagementPrincipal struct {
	Kind           string
	KeyID          uuid.UUID
	OrganizationID *uuid.UUID
	Scope          string
}

// APIKeyClaims must only be called after repository verification of the credential.
// Subject deliberately remains empty: human-UUID consumers must not see a key as a user.
func APIKeyClaims(keyID uuid.UUID, orgID *uuid.UUID, permissions []string, scope string) *Claims {
	if keyID == uuid.Nil {
		return nil
	}
	p := ManagementPrincipal{Kind: "api_key", KeyID: keyID, Scope: scope}
	c := &Claims{IsAdmin: true, IsSuperAdmin: orgID == nil, Permissions: permissions}
	if orgID != nil {
		id := *orgID
		if id == uuid.Nil {
			return nil
		}
		p.OrganizationID = &id
		c.OrgID = id.String()
	}
	c.managementPrincipal = &p
	c.authentication = apiKeyAuthentication(&p)
	return c
}

// ManagementActor returns stable text for text-based audit sinks only. It is not
// suitable for user foreign keys, consent, source parents or OAuth act claims.
func ManagementActor(c echo.Context) string {
	claims := GetClaims(c)
	if claims == nil {
		return ""
	}
	a := admittedAuthentication(claims)
	if a == nil {
		return ""
	}
	return a.actor
}

func IsMachineManagement(c echo.Context) bool {
	claims := GetClaims(c)
	a := admittedAuthentication(claims)
	return a != nil && a.profile == profileAPIKeyManagement
}
