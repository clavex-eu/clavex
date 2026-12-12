package middleware

import (
	"context"
	"github.com/clavex-eu/clavex/internal/nhi/spiffe"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"time"
)

type oauthAuthenticationKey struct{}

// AdmitSPIFFEClient accepts verifier output only after server-side registration,
// tenant and grant checks. It never populates management Claims or an entity.
func AdmitSPIFFEClient(c echo.Context, e *spiffe.Evidence, org uuid.UUID, clientID, pin string) bool {
	if e == nil || !e.Verified() || !time.Now().Before(e.Expiry()) || org == uuid.Nil || clientID == "" || len(pin) != 64 || GetClaims(c) != nil {
		return false
	}
	a := &authenticationContext{credential: credentialEvidence{kind: credentialJWTSVID, reference: e.KeyReference(), verifier: "spiffe-jwt-svid/draft03-es256-rs256-ps256-v1", authority: e.Authority(), policyDigest: pin}, identity: identityWorkloadCredential, tenant: localTenantBinding{organization: org.String()}, oauthClient: &authenticatedOAuthClient{organization: org, clientID: clientID}, profile: profileSPIFFEOAuthClient, actor: e.Identity()}
	c.SetRequest(c.Request().WithContext(context.WithValue(c.Request().Context(), oauthAuthenticationKey{}, a)))
	return SPIFFEClientAdmitted(c, org, clientID)
}

func SPIFFEClientAdmitted(c echo.Context, org uuid.UUID, clientID string) bool {
	a, _ := c.Request().Context().Value(oauthAuthenticationKey{}).(*authenticationContext)
	if a == nil {
		return false
	}
	verifiedProfile := (a.credential.kind == credentialJWTSVID && a.credential.verifier == "spiffe-jwt-svid/draft03-es256-rs256-ps256-v1") || (a.credential.kind == credentialX509SVID && a.credential.verifier == "spiffe-x509-svid/draft03-direct-mtls-v1")
	verifiedProfile = verifiedProfile || (a.credential.kind == credentialWITSVID && a.credential.verifier == "spiffe-wit/draft03-attestation12-v1")
	return verifiedProfile && a.profile == profileSPIFFEOAuthClient && a.identity == identityWorkloadCredential && a.entity == nil && len(a.credential.policyDigest) == 64 && a.credential.authority != "" && !a.tenant.installation && a.tenant.organization == org.String() && a.oauthClient != nil && a.oauthClient.organization == org && a.oauthClient.clientID == clientID
}

// AdmitSPIFFEX509Client admits independently verified transport evidence only to
// the OAuth context. It never creates management Claims or a persistent entity.
func AdmitSPIFFEX509Client(c echo.Context, e *spiffe.X509Evidence, org uuid.UUID, clientID, pin string) bool {
	if e == nil || !e.Verified() || !time.Now().Before(e.Expiry()) || org == uuid.Nil || clientID == "" || len(pin) != 64 || GetClaims(c) != nil {
		return false
	}
	a := &authenticationContext{credential: credentialEvidence{kind: credentialX509SVID, reference: e.KeyReference(), verifier: "spiffe-x509-svid/draft03-direct-mtls-v1", authority: e.Authority(), policyDigest: pin}, identity: identityWorkloadCredential, tenant: localTenantBinding{organization: org.String()}, oauthClient: &authenticatedOAuthClient{organization: org, clientID: clientID}, profile: profileSPIFFEOAuthClient, actor: e.Identity()}
	c.SetRequest(c.Request().WithContext(context.WithValue(c.Request().Context(), oauthAuthenticationKey{}, a)))
	return SPIFFEClientAdmitted(c, org, clientID)
}

// AdmitSPIFFEWITClient only accepts evidence after WIT, holder proof and shared
// replay verification. No management claims or persistent identity are created.
func AdmitSPIFFEWITClient(c echo.Context, e *spiffe.WITEvidence, org uuid.UUID, clientID, pin string) bool {
	if e == nil || !e.Verified() || !time.Now().Before(e.Expiry()) || org == uuid.Nil || clientID == "" || len(pin) != 64 || GetClaims(c) != nil {
		return false
	}
	a := &authenticationContext{credential: credentialEvidence{kind: credentialWITSVID, reference: e.KeyReference(), verifier: "spiffe-wit/draft03-attestation12-v1", authority: e.Authority(), policyDigest: pin}, identity: identityWorkloadCredential, tenant: localTenantBinding{organization: org.String()}, oauthClient: &authenticatedOAuthClient{organization: org, clientID: clientID}, profile: profileSPIFFEOAuthClient, actor: e.Identity()}
	c.SetRequest(c.Request().WithContext(context.WithValue(c.Request().Context(), oauthAuthenticationKey{}, a)))
	return SPIFFEClientAdmitted(c, org, clientID)
}
