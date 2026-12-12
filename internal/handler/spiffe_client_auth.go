package handler

import (
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/distribution"
	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/nhi/spiffe"
	"github.com/labstack/echo/v4"
)

func validateSPIFFERegistration(method, id string) error {
	if method == spiffe.Method || method == spiffe.X509Method || method == spiffe.WITMethod {
		domain, err := spiffe.Domain(id)
		if err == nil && method == spiffe.X509Method && id == "spiffe://"+domain {
			return spiffe.ErrDenied
		}
		return err
	}
	if id != "" {
		return spiffe.ErrDenied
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
	if org != nil && org.Settings[spiffe.TenantPin] == h.cfg.Auth.SPIFFEClientAuthSHA256 && h.cfg.Auth.SPIFFEClientAuthSHA256 != "" {
		if _, issuerErr := h.spiffeIssuer(org.Slug); issuerErr != nil {
			return methods
		}
		if policy, err := spiffe.Load(h.cfg.Auth.SPIFFEClientAuthFile, h.cfg.Auth.SPIFFEClientAuthSHA256, time.Now()); err == nil {
			if distribution.Public {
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
				if available[spiffe.X509Method] && policy.Version >= 2 && h.cfg.HTTP.TLSCertFile != "" && h.cfg.HTTP.TLSKeyFile != "" {
					methods = append(methods, spiffe.X509Method)
				}
				return methods
			}
			methods = append(methods, spiffe.Method)
			if policy.Version == 3 {
				methods = append(methods, spiffe.WITMethod)
			}
			if policy.Version >= 2 && h.cfg.HTTP.TLSCertFile != "" && h.cfg.HTTP.TLSKeyFile != "" {
				methods = append(methods, spiffe.X509Method)
			}
		}
	}
	return methods
}

func (h *OIDCHandler) authenticateClientBySPIFFE(c echo.Context) (string, error) {
	// This initial subset never authenticates PAR/CIBA/wallet/revocation or a
	// delegation source/actor. Canonical route and issuer come from server config.
	if c.Request().Method != http.MethodPost || c.Path() != "/:org_slug/token" || c.FormValue("grant_type") != "client_credentials" {
		return "", echo.ErrUnauthorized
	}
	media, _, mediaErr := mime.ParseMediaType(c.Request().Header.Get("Content-Type"))
	if mediaErr != nil || media != "application/x-www-form-urlencoded" {
		return "", echo.ErrUnauthorized
	}
	if err := c.Request().ParseForm(); err != nil || c.Request().URL.RawQuery != "" {
		return "", echo.ErrUnauthorized
	}
	if !spiffeRequestProfileAdmitted(c.Request(), spiffe.Method) {
		return "", echo.ErrUnauthorized
	}
	for _, name := range []string{"client_id", "client_assertion_type", "client_assertion", "grant_type"} {
		if len(c.Request().PostForm[name]) != 1 {
			return "", echo.ErrUnauthorized
		}
	}
	if _, _, basic := c.Request().BasicAuth(); basic || c.FormValue("client_secret") != "" || c.Request().Header.Get("Authorization") != "" || c.Request().Header.Get("OAuth-Client-Attestation") != "" {
		return "", echo.ErrUnauthorized
	}
	ctx := c.Request().Context()
	org, err := h.orgs.GetBySlug(ctx, c.Param("org_slug"))
	if err != nil || !org.IsActive {
		return "", echo.ErrUnauthorized
	}
	pin := h.cfg.Auth.SPIFFEClientAuthSHA256
	if pin == "" || org.Settings[spiffe.TenantPin] != pin {
		return "", echo.ErrUnauthorized
	}
	clientID := c.FormValue("client_id")
	client, err := h.clients.GetForOrg(ctx, clientID, org.ID)
	if err != nil || !client.IsActive || client.TokenEndpointAuthMethod != spiffe.Method || !clientCredentialsAllowed(client) {
		return "", echo.ErrUnauthorized
	}
	// Existing sender-constrained/FAPI configurations are not reinterpreted as
	// this initial bearer-SVID profile. A dedicated composite profile is deferred.
	if client.DpopBoundAccessTokens || client.TLSClientCertBoundAccessTokens {
		return "", echo.ErrUnauthorized
	}
	id, ok := client.Metadata["spiffe_id"].(string)
	if !ok {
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
	authority, _, err := policy.Resolve(org.ID, clientID, id)
	if err != nil {
		return "", echo.ErrUnauthorized
	}
	evidence, err := spiffe.Verify(c.FormValue("client_assertion"), *authority, id, issuer, policy.MaxRemainingSeconds, time.Now())
	if err != nil {
		return "", echo.ErrUnauthorized
	}
	if !middleware.AdmitSPIFFEClient(c, evidence, org.ID, clientID, pin) {
		return "", echo.ErrUnauthorized
	}
	return clientID, nil
}
