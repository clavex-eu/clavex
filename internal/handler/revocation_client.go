package handler

import (
	"errors"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

// Revocation is a separate client-authentication operation, not an OAuth grant.
// In particular, CC-only workload adapters must never be selected here.
func parseRevocationRequest(c echo.Context) error {
	r := c.Request()
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/x-www-form-urlencoded" || r.URL.RawQuery != "" {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid_request")
	}
	r.Body = http.MaxBytesReader(c.Response(), r.Body, 256<<10)
	if err := r.ParseForm(); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid_request")
	}
	for _, name := range []string{"token", "token_type_hint", "client_id", "client_secret", "client_assertion", "client_assertion_type"} {
		if len(r.PostForm[name]) > 1 || len(r.PostForm.Get(name)) > 65536 {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid_request")
		}
	}
	if len(r.Header.Values("Authorization")) > 1 {
		return echo.NewHTTPError(http.StatusBadRequest, "invalid_request")
	}
	return nil
}

func (h *OIDCHandler) authenticateRevocationClient(c echo.Context) (*models.OIDCClient, error) {
	r := c.Request()
	ctx := r.Context()
	org, err := h.orgs.GetBySlug(ctx, c.Param("org_slug"))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, echo.ErrUnauthorized
	}
	if err != nil {
		return nil, echo.ErrServiceUnavailable
	}
	if !org.IsActive {
		return nil, echo.ErrUnauthorized
	}
	id := c.FormValue("client_id")
	basicID, basicSecret, basic := r.BasicAuth()
	if r.Header.Get("Authorization") != "" && !basic {
		return nil, echo.ErrUnauthorized
	}
	if basic {
		if id != "" && id != basicID {
			return nil, echo.ErrUnauthorized
		}
		if c.FormValue("client_secret") != "" || c.FormValue("client_assertion") != "" {
			return nil, echo.ErrUnauthorized
		}
		id = basicID
	}
	// Only a lookup selector, never authentication evidence.
	if id == "" && c.FormValue("client_assertion_type") == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		tok, err := jwt.Parse([]byte(c.FormValue("client_assertion")), jwt.WithVerify(false), jwt.WithValidate(false))
		if err != nil {
			return nil, echo.ErrUnauthorized
		}
		id = tok.Issuer()
	}
	if id == "" {
		return nil, echo.ErrUnauthorized
	}
	client, err := h.clients.GetForOrg(ctx, id, org.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, echo.ErrUnauthorized
	}
	if err != nil {
		return nil, echo.ErrServiceUnavailable
	}
	if !client.IsActive {
		return nil, echo.ErrUnauthorized
	}
	if r.Header.Get("OAuth-Client-Attestation") != "" || r.Header.Get("OAuth-Client-Attestation-PoP") != "" {
		return nil, echo.ErrUnauthorized
	}
	method := client.TokenEndpointAuthMethod
	if method != "private_key_jwt" && (c.FormValue("client_assertion") != "" || c.FormValue("client_assertion_type") != "") {
		return nil, echo.ErrUnauthorized
	}
	var secret string
	switch method {
	case "private_key_jwt":
		if strings.TrimSpace(h.cfg.Auth.IssuerBase) == "" {
			return nil, echo.ErrServiceUnavailable
		}
		if basic || c.FormValue("client_secret") != "" || c.FormValue("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
			return nil, echo.ErrUnauthorized
		}
		verified, err := h.validateRegisteredClientAssertion(c, client, h.issuerFromRequest(c, c.Param("org_slug"))+"/revoke")
		if err != nil {
			return nil, err
		}
		if verified != id {
			return nil, echo.ErrUnauthorized
		}
		return client, nil
	case "client_secret_basic", "":
		if !basic || client.ClientSecretHash == nil {
			return nil, echo.ErrUnauthorized
		}
		secret = basicSecret
	case "client_secret_post":
		if basic || c.FormValue("client_secret") == "" || client.ClientSecretHash == nil {
			return nil, echo.ErrUnauthorized
		}
		secret = c.FormValue("client_secret")
	case "none":
		if basic || c.FormValue("client_secret") != "" {
			return nil, echo.ErrUnauthorized
		}
		return client, nil
	case "tls_client_auth":
		if basic || c.FormValue("client_secret") != "" {
			return nil, echo.ErrUnauthorized
		}
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 || !authenticateByClientCert(r.TLS.PeerCertificates[0], client) {
			return nil, echo.ErrUnauthorized
		}
		return client, nil
	default:
		return nil, echo.ErrUnauthorized
	}
	if c.FormValue("client_assertion") != "" || c.FormValue("client_assertion_type") != "" {
		return nil, echo.ErrUnauthorized
	}
	if !h.clients.CheckSecret(*client.ClientSecretHash, secret) {
		return nil, echo.ErrUnauthorized
	}
	return client, nil
}

// Call only after VerifyClientOwnedAccessToken verifies the signature, issuer
// and protected ownership profile. No resource, subject, actor or mapper claim
// supplies a fallback owner; historical unprofiled tokens fail closed.
func revocationAccessOwner(tok jwt.Token, client *models.OIDCClient) bool {
	if !client.CreatedAt.IsZero() {
		value, ok := tok.Get(oidc.OAuthClientRegistrationClaim)
		stamp, valid := value.(string)
		if !ok || !valid || stamp != client.CreatedAt.UTC().Format(time.RFC3339Nano) {
			return false
		}
	}

	if _, bound := tok.Get("cnf"); bound && !authenticatedRevocationMethod(client) {
		return false
	}
	scope, ok := tok.Get("scope")
	if _, valid := scope.(string); !ok || !valid {
		return false
	}
	if org, present := tok.Get("org_id"); present && org != client.OrgID.String() {
		return false
	}
	for _, name := range []string{"token_type", "agent_id", "may_act"} {
		if _, present := tok.Get(name); present {
			return false
		}
	}
	ownerValue, present := tok.Get(oidc.OAuthClientOwnerClaim)
	owner, valid := ownerValue.(string)
	if !present || !valid || strings.TrimSpace(owner) == "" {
		return false
	}
	// Service-account tokens use this reserved, non-OAuth owner namespace.
	return !strings.HasPrefix(owner, "sa:") && owner == client.ClientID
}

// Call only after authenticateRevocationClient has verified the registered
// method. This classification alone is never authentication evidence.
func authenticatedRevocationMethod(client *models.OIDCClient) bool {
	if client == nil {
		return false
	}
	switch client.TokenEndpointAuthMethod {
	case "", "client_secret_basic", "client_secret_post", "private_key_jwt", "tls_client_auth":
		return true
	default:
		return false
	}
}
