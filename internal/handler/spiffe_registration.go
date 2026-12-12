package handler

import (
	"errors"
	"github.com/clavex-eu/clavex/internal/distribution"
	"github.com/clavex-eu/clavex/internal/nhi/spiffe"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"
	"net/http"
	"strings"
)

func spiffeMethod(method string) bool {
	return method == spiffe.Method || method == spiffe.X509Method || method == spiffe.WITMethod
}

func validateSPIFFERegistrationMetadata(req dcrRequest) error {
	if !distribution.Public {
		return validateSPIFFERegistration(req.TokenEndpointAuthMethod, req.SPIFFEID)
	}
	if err := validateSPIFFERegistration(req.TokenEndpointAuthMethod, req.SPIFFEID); err != nil {
		return err
	}
	if !spiffeMethod(req.TokenEndpointAuthMethod) {
		if req.SPIFFEID != "" || strings.HasPrefix(req.TokenEndpointAuthMethod, "spiffe_") {
			return spiffe.ErrDenied
		}
		return nil
	}
	domain, err := spiffe.Domain(req.SPIFFEID)
	if err != nil || req.TokenEndpointAuthMethod == spiffe.X509Method && req.SPIFFEID == "spiffe://"+domain || len(req.GrantTypes) != 1 || req.GrantTypes[0] != "client_credentials" || (req.Scope == "" && distribution.RequireExplicitSPIFFEScopes) || req.DpopBoundAccessTokens || req.TLSClientCertBoundAccessTokens || req.JWKSUri != "" || len(req.JWKS) > 0 {
		return spiffe.ErrDenied
	}
	if req.Scope == "" {
		return nil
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

// Preserve the downstream profile's all-or-nothing scope admission. The private
// profile retains its existing filtering policy; neither profile grants a scope
// absent from the registration.
func spiffeScopesAdmitted(request string, registered []string) bool {
	if !distribution.RequireExplicitSPIFFEScopes {
		return true
	}
	for _, scope := range strings.Split(request, " ") {
		found := false
		for _, allowed := range registered {
			found = found || scope != "" && scope == allowed
		}
		if !found {
			return false
		}
	}
	return true
}

// Parsed request framing for the existing public SVID profiles. Presence of an
// empty conflicting credential/header is still a conflict. The private profile
// retains its established request parser and downstream validation.
func spiffeRequestProfileAdmitted(r *http.Request, method string) bool {
	if !distribution.Public {
		return true
	}
	for _, name := range []string{"client_id", "grant_type", "scope"} {
		if len(r.PostForm[name]) != 1 || r.PostForm.Get(name) == "" {
			return false
		}
	}
	if r.PostForm.Get("grant_type") != "client_credentials" || len(r.PostForm["client_secret"]) != 0 {
		return false
	}
	for _, name := range []string{"Authorization", "DPoP"} {
		if len(r.Header.Values(name)) != 0 {
			return false
		}
	}
	if method != spiffe.WITMethod {
		for _, name := range []string{"OAuth-Client-Attestation", "OAuth-Client-Attestation-PoP"} {
			if len(r.Header.Values(name)) != 0 {
				return false
			}
		}
	}
	if method == spiffe.Method {
		return len(r.PostForm["client_assertion_type"]) == 1 && r.PostForm.Get("client_assertion_type") == spiffe.AssertionType && len(r.PostForm["client_assertion"]) == 1 && r.PostForm.Get("client_assertion") != ""
	}
	return len(r.PostForm["client_assertion_type"]) == 0 && len(r.PostForm["client_assertion"]) == 0
}
