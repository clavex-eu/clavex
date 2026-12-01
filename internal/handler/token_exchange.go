package handler

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/audit"
	"github.com/clavex-eu/clavex/internal/delegation"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

const tokenExchangeGrantType = "urn:ietf:params:oauth:grant-type:token-exchange"

func (h *OIDCHandler) tokenExchangeGrant(c echo.Context) error {
	// Explicit new profile; legacy A2b path and all aud/azp checks stay intact.
	if c.FormValue("subject_token_type") == delegation.SubjectTokenType {
		return h.delegatedTokenExchange(c)
	}
	ctx := c.Request().Context()
	slug := c.Param("org_slug")
	target, err := h.orgs.GetBySlug(ctx, slug)
	if err != nil || !target.IsActive {
		return tokenError(c, "invalid_request", "target tenant unavailable")
	}
	requestID := c.Response().Header().Get(echo.HeaderXRequestID)
	if requestID == "" {
		requestID = uuid.NewString()
		c.Response().Header().Set(echo.HeaderXRequestID, requestID)
	}
	details := map[string]interface{}{"request_id": requestID, "target_tenant": target.ID.String(), "decision": "deny", "reason": "invalid_request"}
	success := false
	defer func() {
		if h.audit != nil {
			status := "failure"
			if success {
				status = "success"
			}
			audit.NewEmitter(h.cfg.Auth.IssuerBase, h.audit).Emit(ctx, audit.EmitParams{OrgID: target.ID, Action: "oauth.token_exchange", Status: status, RequestID: &requestID, Metadata: details})
		}
	}()
	reject := func(code, why string) error { details["reason"] = why; return tokenError(c, code, why) }
	unavailable := func(why string) error { details["reason"] = why; return echo.ErrServiceUnavailable }
	if err = c.Request().ParseForm(); err != nil {
		return reject("invalid_request", "invalid request form")
	}
	for _, name := range []string{"client_id", "subject_token", "subject_token_type", "audience", "resource", "scope", "requested_token_type", "actor_token", "actor_token_type"} {
		if len(c.Request().Form[name]) > 1 {
			return reject("invalid_request", "multiple parameter values are not supported")
		}
	}
	for _, name := range []string{"actor_token", "actor_token_type"} {
		if _, present := c.Request().Form[name]; present {
			return reject("invalid_request", "actor delegation is not supported")
		}
	}
	if requested := c.FormValue("requested_token_type"); requested != "" && requested != oidc.ExchangeAccessTokenType {
		return reject("invalid_request", "requested_token_type not supported")
	}
	if c.FormValue("subject_token_type") != oidc.ExchangeAccessTokenType {
		return reject("invalid_request", "only access subject tokens supported; use refresh_token grant for refresh")
	}
	if c.Request().Header.Get("DPoP") != "" {
		return reject("invalid_request", "DPoP token exchange profile is not implemented")
	}
	id, _, _, err := h.authenticateClient(c)
	if err != nil {
		return reject("invalid_client", "client authentication failed")
	}
	details["client_id"] = id
	client, err := h.clients.GetForOrg(ctx, id, target.ID)
	if err != nil {
		return unavailable("client_repository_unavailable")
	}
	if !client.IsActive || !slices.Contains(client.GrantTypes, tokenExchangeGrantType) {
		return reject("unauthorized_client", "token exchange grant not registered")
	}
	if client.DpopBoundAccessTokens || client.TLSClientCertBoundAccessTokens {
		return reject("unauthorized_client", "sender-constrained exchange issuance not supported")
	}
	source := target
	resource := c.FormValue("resource")
	var trust *models.CrossOrgTrust
	if resource != "" {
		const prefix = "urn:clavex:org:"
		if !strings.HasPrefix(resource, prefix) || strings.TrimPrefix(resource, prefix) == "" {
			return reject("invalid_target", "unsupported resource")
		}
		source, err = h.orgs.GetBySlug(ctx, strings.TrimPrefix(resource, prefix))
		if err != nil || !source.IsActive {
			return reject("invalid_request", "source tenant unavailable")
		}
		if source.ID == target.ID {
			return reject("invalid_request", "cross-org source and destination must differ")
		}
		trust, err = h.crossOrgTrusts.GetTrust(ctx, source.ID, target.ID)
		if errors.Is(err, pgx.ErrNoRows) {
			return reject("access_denied", "active directional trust required")
		}
		if err != nil {
			return unavailable("trust_repository_unavailable")
		}
		details["trust_id"] = trust.ID.String()
	}
	details["source_tenant"] = source.ID.String()
	// Store only bounded request metadata; never subject_token/client credentials.
	audience := c.FormValue("audience")
	scope := c.FormValue("scope")
	if len(audience) > 2048 || len(scope) > 4096 {
		return reject("invalid_request", "requested audience or scope too large")
	}
	details["requested_audience"] = audience
	details["requested_scope"] = scope
	verifyTC, err := h.verificationTC(ctx, h.issuerFromRequest(c, source.Slug), source.Slug)
	if err != nil {
		return unavailable("source_signer_unavailable")
	}
	issuing := h.newTC(h.issuerFromRequest(c, target.Slug))
	if err = h.applyOrgOverrides(ctx, issuing, target, client); err != nil {
		return unavailable("destination_signer_unavailable")
	}
	// TTL overrides are all upper bounds for exchange, not a way to outlive a
	// shorter installation/org policy by configuring a longer client lifetime.
	for _, capTTL := range []time.Duration{h.tc.AccessTokenTTL} {
		if capTTL < issuing.AccessTokenTTL {
			issuing.AccessTokenTTL = capTTL
		}
	}
	if target.AccessTokenTTL != nil && *target.AccessTokenTTL > 0 {
		capTTL := time.Duration(*target.AccessTokenTTL) * time.Second
		if capTTL < issuing.AccessTokenTTL {
			issuing.AccessTokenTTL = capTTL
		}
	}
	constraints := oidc.TokenExchangeConstraints{SourceOrgID: source.ID, TargetOrgID: target.ID, ClientScopes: client.Scopes, Trust: trust, OnVerified: func(tok jwt.Token) {
		details["source_issuer"] = tok.Issuer()
		details["subject_type"] = "local_user"
		details["source_subject"] = tok.Subject()
	}}
	response, err := oidc.ExchangeToken(ctx, id, c.FormValue("subject_token"), c.FormValue("subject_token_type"), audience, scope, client.AllowedAudiences, verifyTC, issuing, h.users, h.store, constraints)
	if err != nil {
		var te *oidc.TokenError
		if errors.As(err, &te) {
			return reject(te.Code, te.Description)
		}
		return unavailable("exchange_security_dependency_unavailable")
	}
	details["decision"] = "allow"
	details["reason"] = "issued"
	details["effective_scope"] = response.Scope
	success = true
	return c.JSON(http.StatusOK, response)
}
