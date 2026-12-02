package handler

import (
	"context"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/nhi/spiffe"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"
)

// This private request context is OAuth evidence only. It cannot populate the
// existing human JWT/session or API-key context, nor create persistent identity.
type oauthCredentialKey struct{}
type oauthCredentialKind uint8

const (
	jwtSVIDCredential oauthCredentialKind = iota + 1
	x509SVIDCredential
	witSVIDCredential
)

type oauthCredential struct {
	kind                                              oauthCredentialKind
	clientID                                          string
	organization                                      uuid.UUID
	workloadID, authority, keyReference, policyDigest string
	expiresAt                                         time.Time
}
type verifiedWorkload interface {
	Verified() bool
	Identity() string
	Authority() string
	KeyReference() string
	Expiry() time.Time
}

func admitOAuthCredential(c echo.Context, evidence verifiedWorkload, kind oauthCredentialKind, org uuid.UUID, client, pin string) bool {
	switch evidence.(type) {
	case *spiffe.Evidence:
		if kind != jwtSVIDCredential {
			return false
		}
	case *spiffe.X509Evidence:
		if kind != x509SVIDCredential {
			return false
		}
	case *spiffe.WITEvidence:
		if kind != witSVIDCredential {
			return false
		}
	default:
		return false
	}
	if evidence == nil || !evidence.Verified() || !time.Now().Before(evidence.Expiry()) || evidence.Identity() == "" || evidence.Authority() == "" || evidence.KeyReference() == "" || org == uuid.Nil || client == "" || len(pin) != 64 || middleware.GetClaims(c) != nil || (kind != jwtSVIDCredential && kind != x509SVIDCredential && kind != witSVIDCredential) {
		return false
	}
	credential := &oauthCredential{kind: kind, clientID: client, organization: org, workloadID: evidence.Identity(), authority: evidence.Authority(), keyReference: evidence.KeyReference(), policyDigest: pin, expiresAt: evidence.Expiry()}
	c.SetRequest(c.Request().WithContext(context.WithValue(c.Request().Context(), oauthCredentialKey{}, credential)))
	return oauthCredentialAdmitted(c, org, client)
}
func oauthCredentialAdmitted(c echo.Context, org uuid.UUID, client string) bool {
	e, _ := c.Request().Context().Value(oauthCredentialKey{}).(*oauthCredential)
	return e != nil && (e.kind == jwtSVIDCredential || e.kind == x509SVIDCredential || e.kind == witSVIDCredential) && e.organization == org && e.clientID == client && org != uuid.Nil && client != "" && e.authority != "" && e.workloadID != "" && e.keyReference != "" && len(e.policyDigest) == 64 && time.Now().Before(e.expiresAt) && middleware.GetClaims(c) == nil
}
func spiffeMethod(method string) bool {
	return method == spiffe.Method || method == spiffe.X509Method || method == spiffe.WITMethod
}

func validateSPIFFERegistration(req dcrRequest) error {
	if !spiffeMethod(req.TokenEndpointAuthMethod) {
		if req.SPIFFEID != "" || strings.HasPrefix(req.TokenEndpointAuthMethod, "spiffe_") {
			return spiffe.ErrDenied
		}
		return nil
	}
	domain, err := spiffe.Domain(req.SPIFFEID)
	if err != nil || req.TokenEndpointAuthMethod == spiffe.X509Method && req.SPIFFEID == "spiffe://"+domain || len(req.GrantTypes) != 1 || req.GrantTypes[0] != "client_credentials" || req.Scope == "" || req.DpopBoundAccessTokens || req.TLSClientCertBoundAccessTokens || req.JWKSUri != "" || len(req.JWKS) > 0 {
		return spiffe.ErrDenied
	}
	seen := map[string]bool{}
	for _, scope := range strings.Split(req.Scope, " ") {
		if scope == "" || seen[scope] {
			return spiffe.ErrDenied
		}
		for _, ch := range scope {
			if ch < 0x21 || ch == 0x22 || ch == 0x5c || ch > 0x7e {
				return spiffe.ErrDenied
			}
		}
		seen[scope] = true
	}
	return nil
}
func (h *OIDCHandler) spiffeIssuer(slug string) (string, error) {
	base := h.cfg.Auth.IssuerBase
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", spiffe.ErrUnavailable
	}
	return strings.TrimRight(base, "/") + "/" + slug, nil
}
func (h *OIDCHandler) tokenAuthenticationMethods(org *models.Organization) []string {
	methods := []string{"client_secret_basic", "client_secret_post", "private_key_jwt", "tls_client_auth", "attest_jwt_client_auth", "none"}
	pin := h.cfg.Auth.SPIFFEClientAuthSHA256
	if org == nil || pin == "" || org.Settings[spiffe.TenantPin] != pin {
		return methods
	}
	if _, err := h.spiffeIssuer(org.Slug); err != nil {
		return methods
	}
	policy, err := spiffe.Load(h.cfg.Auth.SPIFFEClientAuthFile, pin, time.Now())
	if err != nil {
		return methods
	}
	available := map[string]bool{}
	for _, binding := range policy.Bindings {
		if binding.OrganizationID != org.ID || !binding.Enabled {
			continue
		}
		if policy.Version == 1 {
			available[spiffe.Method] = true
		}
		for _, method := range binding.AuthenticationMethods {
			available[method] = true
		}
	}
	if available[spiffe.WITMethod] && policy.Version == 3 {
		methods = append(methods, spiffe.WITMethod)
	}
	if available[spiffe.Method] {
		methods = append(methods, spiffe.Method)
	}
	if available[spiffe.X509Method] && h.cfg.HTTP.TLSCertFile != "" && h.cfg.HTTP.TLSKeyFile != "" {
		methods = append(methods, spiffe.X509Method)
	}
	return methods
}

// authenticateSPIFFE is confined to the actual CC token route. It uses neither
// management verifiers, arbitrary issuer JWKS nor certificate forwarding headers.
func (h *OIDCHandler) authenticateSPIFFE(c echo.Context, method string) (string, error) {
	r := c.Request()
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if !spiffeMethod(method) || r.Method != http.MethodPost || c.Path() != "/:org_slug/token" || r.URL.RawQuery != "" || err != nil || media != "application/x-www-form-urlencoded" || r.ParseForm() != nil {
		return "", echo.ErrUnauthorized
	}
	for _, name := range []string{"client_id", "grant_type", "scope"} {
		if len(r.PostForm[name]) != 1 || r.PostForm.Get(name) == "" {
			return "", echo.ErrUnauthorized
		}
	}
	if r.PostForm.Get("grant_type") != "client_credentials" || len(r.PostForm["client_secret"]) != 0 {
		return "", echo.ErrUnauthorized
	}
	for _, name := range []string{"Authorization", "DPoP", "OAuth-Client-Attestation", "OAuth-Client-Attestation-PoP"} {
		if len(r.Header.Values(name)) != 0 {
			return "", echo.ErrUnauthorized
		}
	}
	if method == spiffe.Method {
		if len(r.PostForm["client_assertion_type"]) != 1 || r.PostForm.Get("client_assertion_type") != spiffe.AssertionType || len(r.PostForm["client_assertion"]) != 1 {
			return "", echo.ErrUnauthorized
		}
	} else if len(r.PostForm["client_assertion_type"]) != 0 || len(r.PostForm["client_assertion"]) != 0 {
		return "", echo.ErrUnauthorized
	}
	org, err := h.orgs.GetBySlug(r.Context(), c.Param("org_slug"))
	if err != nil || !org.IsActive {
		return "", echo.ErrUnauthorized
	}
	clientID := r.PostForm.Get("client_id")
	client, err := h.clients.GetByClientID(r.Context(), clientID)
	if err != nil || !client.IsActive || client.OrgID != org.ID || client.TokenEndpointAuthMethod != method || client.DpopBoundAccessTokens || client.TLSClientCertBoundAccessTokens || len(client.GrantTypes) != 1 || client.GrantTypes[0] != "client_credentials" || len(client.Scopes) == 0 {
		return "", echo.ErrUnauthorized
	}
	for _, scope := range strings.Split(r.PostForm.Get("scope"), " ") {
		found := false
		for _, allowed := range client.Scopes {
			found = found || scope != "" && scope == allowed
		}
		if !found {
			return "", echo.ErrUnauthorized
		}
	}
	id, ok := client.Metadata["spiffe_id"].(string)
	if !ok {
		return "", echo.ErrUnauthorized
	}
	pin := h.cfg.Auth.SPIFFEClientAuthSHA256
	if pin == "" || org.Settings[spiffe.TenantPin] != pin {
		return "", echo.ErrUnauthorized
	}
	issuer, err := h.spiffeIssuer(org.Slug)
	if err != nil {
		return "", echo.ErrUnauthorized
	}
	policy, err := spiffe.Load(h.cfg.Auth.SPIFFEClientAuthFile, pin, time.Now())
	if err != nil {
		return "", echo.ErrServiceUnavailable
	}
	authority, _, err := policy.ResolveMethod(org.ID, clientID, id, method)
	if err != nil {
		return "", echo.ErrUnauthorized
	}
	admitted := false
	if method == spiffe.Method {
		evidence, verifyErr := spiffe.Verify(r.PostForm.Get("client_assertion"), *authority, id, issuer, policy.MaxRemainingSeconds, time.Now())
		if verifyErr != nil {
			return "", echo.ErrUnauthorized
		}
		admitted = admitOAuthCredential(c, evidence, jwtSVIDCredential, org.ID, clientID, pin)
	} else {
		evidence, verifyErr := spiffe.VerifyX509(r.TLS, *authority, id, time.Now())
		if verifyErr != nil {
			return "", echo.ErrUnauthorized
		}
		admitted = admitOAuthCredential(c, evidence, x509SVIDCredential, org.ID, clientID, pin)
	}
	if !admitted {
		return "", echo.ErrUnauthorized
	}
	return clientID, nil
}

// Enforce the selected grant before dispatch to wallet/device/federation handlers,
// some of which intentionally have independent authorization-grant semantics.
// A registered SPIFFE ID in the legacy sa_ client namespace also cannot fall
// through to the separate service-account secret-authentication path.
func (h *OIDCHandler) spiffeGrantBoundary(c echo.Context, grant string) error {
	if grant == "client_credentials" && !strings.HasPrefix(c.FormValue("client_id"), "sa_") {
		return nil
	}
	if c.FormValue("client_assertion_type") == spiffe.AssertionType {
		return echo.ErrUnauthorized
	}
	clientID := c.FormValue("client_id")
	if clientID == "" {
		if id, _, ok := c.Request().BasicAuth(); ok {
			clientID = id
		}
	}
	if clientID == "" {
		return nil
	}
	if h.clients == nil {
		return echo.ErrServiceUnavailable
	}
	client, err := h.clients.GetByClientID(c.Request().Context(), clientID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return echo.ErrServiceUnavailable
	}
	if strings.HasPrefix(client.TokenEndpointAuthMethod, "spiffe_") {
		return echo.ErrUnauthorized
	}
	return nil
}
