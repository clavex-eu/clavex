package handler

import (
	"mime"
	"net/http"
	"time"

	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/clavex-eu/clavex/internal/nhi/spiffe"
	"github.com/labstack/echo/v4"
)

func (h *OIDCHandler) authenticateClientBySPIFFEX509(c echo.Context) (string, error) {
	r := c.Request()
	if r.Method != http.MethodPost || c.Path() != "/:org_slug/token" || c.FormValue("grant_type") != "client_credentials" || r.TLS == nil || !r.TLS.HandshakeComplete {
		return "", echo.ErrUnauthorized
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/x-www-form-urlencoded" || r.ParseForm() != nil || r.URL.RawQuery != "" {
		return "", echo.ErrUnauthorized
	}
	if !spiffeRequestProfileAdmitted(c.Request(), spiffe.X509Method) {
		return "", echo.ErrUnauthorized
	}
	for _, name := range []string{"client_id", "grant_type"} {
		if len(r.PostForm[name]) != 1 {
			return "", echo.ErrUnauthorized
		}
	}
	for _, name := range []string{"client_secret", "client_assertion", "client_assertion_type"} {
		if len(r.PostForm[name]) != 0 {
			return "", echo.ErrUnauthorized
		}
	}
	if r.Header.Get("Authorization") != "" || r.Header.Get("DPoP") != "" || r.Header.Get("OAuth-Client-Attestation") != "" {
		return "", echo.ErrUnauthorized
	}
	ctx := r.Context()
	org, err := h.orgs.GetBySlug(ctx, c.Param("org_slug"))
	if err != nil || !org.IsActive {
		return "", echo.ErrUnauthorized
	}
	if _, err = h.spiffeIssuer(org.Slug); err != nil {
		return "", echo.ErrUnauthorized
	}
	clientID := c.FormValue("client_id")
	client, err := h.clients.GetForOrg(ctx, clientID, org.ID)
	if err != nil || !client.IsActive || client.TokenEndpointAuthMethod != spiffe.X509Method || !clientCredentialsAllowed(client) || client.DpopBoundAccessTokens || client.TLSClientCertBoundAccessTokens {
		return "", echo.ErrUnauthorized
	}
	id, ok := client.Metadata["spiffe_id"].(string)
	if !ok {
		return "", echo.ErrUnauthorized
	}
	pin := h.cfg.Auth.SPIFFEClientAuthSHA256
	if pin == "" || org.Settings[spiffe.TenantPin] != pin {
		return "", echo.ErrUnauthorized
	}
	policy, err := spiffe.Load(h.cfg.Auth.SPIFFEClientAuthFile, pin, time.Now())
	if err != nil {
		return "", echo.ErrServiceUnavailable
	}
	authority, _, err := policy.ResolveMethod(org.ID, clientID, id, spiffe.X509Method)
	if err != nil {
		return "", echo.ErrUnauthorized
	}
	evidence, err := spiffe.VerifyX509(r.TLS, *authority, id, time.Now())
	if err != nil {
		return "", echo.ErrUnauthorized
	}
	if !middleware.AdmitSPIFFEX509Client(c, evidence, org.ID, clientID, pin) {
		return "", echo.ErrUnauthorized
	}
	return clientID, nil
}
