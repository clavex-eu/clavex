package middleware

import (
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
)

// These are closed, private discriminants, not strings decoded from credentials.
// Adding a verifier requires a separately reviewed admission profile.
type credentialKind uint8
type identityKind uint8
type authorizationProfile uint8

const (
	credentialAdminJWT credentialKind = iota + 1
	credentialAdminSession
	credentialAPIKey
	credentialJWTSVID
	credentialX509SVID
	credentialWITSVID
)
const (
	identityHuman identityKind = iota + 1
	identityUnresolvedLegacyCredential
	identityWorkloadCredential // verified credential, not a persistent workload entity
)
const (
	profileHumanManagement authorizationProfile = iota + 1
	profileAPIKeyManagement
	profileSPIFFEOAuthClient // expressly NOT admitted by management dispatch
)

type credentialEvidence struct {
	kind         credentialKind
	reference    string // verified record/JTI reference only; never a credential
	verifier     string
	authority    string
	policyDigest string
}
type entityIdentity struct {
	kind    identityKind
	subject uuid.UUID
}
type localTenantBinding struct {
	organization string
	installation bool
}
type authenticatedOAuthClient struct {
	organization uuid.UUID
	clientID     string
}
type operationDecision struct {
	operation, reason string
	allowed           bool
}

// authenticationContext is private trusted process state. Management credentials
// do not establish an OAuth client, consent, delegator, workload, agent or task.
type authenticationContext struct {
	credential  credentialEvidence
	identity    identityKind
	entity      *entityIdentity
	oauthClient *authenticatedOAuthClient // unresolved for both management adapters
	tenant      localTenantBinding
	profile     authorizationProfile
	actor       string
	decision    *operationDecision
}

func humanAuthentication(claims *Claims, session bool) *authenticationContext {
	if claims == nil || claims.managementPrincipal != nil {
		return nil
	}
	// Preserve legacy management subjects; only resolve a human entity when the
	// actual verified subject is a UUID. Never fabricate an entity for legacy JWTs.
	a := &authenticationContext{credential: credentialEvidence{kind: credentialAdminJWT, reference: claims.ID, verifier: "clavex-management-hmac/v1"}, identity: identityHuman, profile: profileHumanManagement, actor: claims.Subject, tenant: localTenantBinding{organization: claims.OrgID, installation: claims.IsSuperAdmin}}
	if session {
		a.credential.kind = credentialAdminSession
	}
	if id, err := uuid.Parse(claims.Subject); err == nil && id != uuid.Nil {
		a.entity = &entityIdentity{kind: identityHuman, subject: id}
	}
	if claims.OrgID == "" && !claims.IsSuperAdmin {
		return nil
	}
	return a
}

func apiKeyAuthentication(p *ManagementPrincipal) *authenticationContext {
	if p == nil || p.Kind != "api_key" || p.KeyID == uuid.Nil {
		return nil
	}
	org, namespace := "", "installation"
	if p.OrganizationID != nil {
		if *p.OrganizationID == uuid.Nil {
			return nil
		}
		org = p.OrganizationID.String()
		namespace = org
	}
	return &authenticationContext{credential: credentialEvidence{kind: credentialAPIKey, reference: p.KeyID.String(), verifier: "clavex-admin-api-key/v1"}, identity: identityUnresolvedLegacyCredential, profile: profileAPIKeyManagement, tenant: localTenantBinding{organization: org, installation: p.OrganizationID == nil}, actor: "api_key:" + namespace + ":" + p.KeyID.String()}
}

func admittedAuthentication(claims *Claims) *authenticationContext {
	if claims == nil || claims.authentication == nil {
		return nil
	}
	a := claims.authentication
	if a.tenant.organization != claims.OrgID || a.tenant.installation != claims.IsSuperAdmin || (a.tenant.organization == "" && !a.tenant.installation) {
		return nil
	}
	// No unknown kind/profile, external mapping or nil-key -> human fallback.
	switch a.profile {
	case profileHumanManagement:
		if a.credential.verifier != "clavex-management-hmac/v1" || a.identity != identityHuman || (a.credential.kind != credentialAdminJWT && a.credential.kind != credentialAdminSession) || claims.managementPrincipal != nil || a.actor != claims.Subject {
			return nil
		}
	case profileAPIKeyManagement:
		p := claims.managementPrincipal
		expected := apiKeyAuthentication(p)
		if a.credential.verifier != "clavex-admin-api-key/v1" || expected == nil || a.identity != identityUnresolvedLegacyCredential || a.entity != nil || a.credential.kind != credentialAPIKey || a.actor != expected.actor || a.credential.reference != expected.credential.reference || claims.Subject != "" || !claims.IsAdmin {
			return nil
		}
	default:
		return nil
	}
	if a.entity != nil && (a.entity.kind != identityHuman || a.entity.subject.String() != claims.Subject) {
		return nil
	}
	if a.oauthClient != nil {
		return nil
	} // no admitted management/OAuth hybrid
	return a
}

// IsHumanManagement is positive admission, never the negation of IsMachineManagement.
func IsHumanManagement(c echo.Context) bool {
	a := admittedAuthentication(GetClaims(c))
	return a != nil && a.profile == profileHumanManagement && a.entity != nil && a.entity.kind == identityHuman
}

// AdmitManagementOperation checks profile only, after the caller has performed
// existing tenant/permission checks. It records that separate decision for audit.
// This does not grant permissions or turn a receipt into reusable authority.
func AdmitManagementOperation(c echo.Context, operation string, humanOnly bool) bool {
	a := admittedAuthentication(GetClaims(c))
	if a == nil || operation == "" || (humanOnly && (a.profile != profileHumanManagement || a.entity == nil)) {
		return false
	}
	a.decision = &operationDecision{operation: operation, reason: "existing_tenant_permission_checks", allowed: true}
	return true
}

// ManagementAudit returns a compatible versioned JSON metadata envelope. It is
// never decoded as authentication or consulted to authorize a later request.
func ManagementAudit(c echo.Context, requestID string) map[string]any {
	a := admittedAuthentication(GetClaims(c))
	if a == nil {
		return nil
	}
	kind, profile, resolution := "management_jwt", "legacy_human_management/v1", "unresolved_legacy_subject"
	if a.credential.kind == credentialAdminSession {
		kind = "management_session"
	}
	if a.profile == profileAPIKeyManagement {
		kind = "api_key"
		profile = "legacy_api_key_management/v1"
		resolution = "unresolved_legacy_credential"
	}
	envelope := map[string]any{"version": 1, "actor": a.actor, "credential_kind": kind, "credential_reference": a.credential.reference, "verifier": a.credential.verifier, "entity_resolution": resolution, "authorization_profile": profile, "tenant": a.tenant.organization, "installation_binding": a.tenant.installation, "request_id": requestID, "operation_id": requestID}
	if a.entity != nil {
		envelope["entity_resolution"] = "verified_local_user"
		envelope["entity"] = map[string]string{"kind": "human", "subject": a.entity.subject.String()}
	}
	if a.decision != nil {
		envelope["decision"] = map[string]any{"operation": a.decision.operation, "allowed": a.decision.allowed, "reason": a.decision.reason}
	}
	return envelope
}
