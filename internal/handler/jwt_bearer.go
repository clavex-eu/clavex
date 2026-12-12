package handler

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/audit"
	"github.com/clavex-eu/clavex/internal/metrics"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/oidc"
	policy "github.com/clavex-eu/clavex/internal/policy/workload"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"
	jwkPkg "github.com/lestrrat-go/jwx/v2/jwk"
	jwtPkg "github.com/lestrrat-go/jwx/v2/jwt"
)

const (
	jwtBearerGrantType         = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	jwtBearerMaxAssertionBytes = 32 * 1024
)

// jwtBearerGrant implements RFC 7523 section 2.1 (authorisation grant), not
// section 2.2 (private_key_jwt client authentication). A registered confidential
// client must independently satisfy its configured authentication method.
func (h *OIDCHandler) jwtBearerGrant(c echo.Context) error {
	ctx := c.Request().Context()
	orgSlug := c.Param("org_slug")
	org, err := h.orgs.GetBySlug(ctx, orgSlug)
	if err != nil || !org.IsActive {
		return tokenError(c, "invalid_request", "organization not found")
	}

	// Only verified source identity is recorded. Never audit raw JWTs or claims
	// copied from an unverified assertion. Existing audit storage remains best effort.
	requestID := c.Response().Header().Get(echo.HeaderXRequestID)
	if requestID == "" {
		requestID = uuid.NewString()
		c.Response().Header().Set(echo.HeaderXRequestID, requestID)
	}
	details := map[string]interface{}{"request_id": requestID, "policy_decision": "deny", "reason": "invalid_assertion"}
	success := false
	defer func() {
		if h.audit == nil {
			return
		}
		status := "failure"
		if success {
			status = "success"
		}
		ip := c.RealIP()
		audit.NewEmitter(h.cfg.Auth.IssuerBase, h.audit).Emit(ctx, audit.EmitParams{
			OrgID: org.ID, Action: "oauth.jwt_bearer", Status: status, RequestID: &requestID, IPAddress: &ip, Metadata: details,
		})
	}()
	reject := func(code, reason string) error { details["reason"] = reason; return tokenError(c, code, reason) }
	unavailable := func(reason string) error { details["reason"] = reason; return echo.ErrServiceUnavailable }
	assertion := c.FormValue("assertion")
	if assertion == "" || len(assertion) > jwtBearerMaxAssertionBytes || oidc.HasWAGTokenType(assertion) {
		return reject("invalid_request", "assertion missing or too large")
	}
	unverified, err := jwtPkg.Parse([]byte(assertion), jwtPkg.WithVerify(false), jwtPkg.WithValidate(false))
	if err != nil || unverified.Issuer() == "" || len(unverified.Issuer()) > 2048 {
		return reject("invalid_grant", "invalid assertion")
	}
	trusted, err := h.jwtBearerIssuers.GetActiveByIssuer(ctx, org.ID, unverified.Issuer())
	if errors.Is(err, pgx.ErrNoRows) {
		return reject("invalid_grant", "issuer is not trusted for this organization")
	}
	if err != nil {
		return unavailable("trust_repository_unavailable")
	}
	if trusted.OrgID != org.ID || !trusted.IsActive {
		return reject("invalid_grant", "invalid trust binding")
	}
	if err = policy.ValidateWorkloadTrust(trusted.ClaimMappings, trusted.WorkloadPolicy); err != nil {
		return reject("invalid_grant", "unsafe trusted issuer configuration")
	}
	keySet, err := resolveTrustedIssuerJWKS(ctx, trusted)
	if err != nil {
		return reject("invalid_grant", "trusted issuer keys unavailable")
	}
	issuer := h.issuerFromRequest(c, orgSlug)
	// Replay is consumed only after all authorisation checks have succeeded.
	tok, err := oidc.ValidateJWTBearerGrant(ctx, assertion, keySet, issuer+"/token", nil)
	if err != nil {
		return reject("invalid_grant", "assertion verification failed")
	}
	if tok.Issuer() != trusted.Issuer || len(tok.Subject()) > 2048 || !tok.Expiration().After(time.Now()) {
		return reject("invalid_grant", "assertion identity or expiry invalid")
	}
	details["external_issuer"] = tok.Issuer()
	details["external_subject"] = tok.Subject()
	details["trust_id"] = trusted.ID.String()
	wp := trusted.WorkloadPolicy
	details["profile"] = "standard"
	if wp != nil {
		details["profile"] = "workload"
		if err = oidc.ValidateWorkloadAssertionTimes(tok, time.Duration(wp.MaxAssertionLifetimeSeconds)*time.Second, time.Now()); err != nil {
			return reject("invalid_grant", "workload lifetime/jti policy rejected assertion")
		}
	}

	// Audience is the authorised registered client. No resource/audience override
	// is implemented in this grant. Legacy client-less standard grants retain the
	// external issuer destination; workload grants require an explicit binding.
	clientID := c.FormValue("client_id")
	_, _, hasBasic := c.Request().BasicAuth()
	clientSpecified := clientID != "" || hasBasic || c.FormValue("client_assertion") != "" || c.Request().Header.Get("OAuth-Client-Attestation") != ""
	var client *models.OIDCClient
	if clientSpecified {
		authenticated, _, _, authErr := h.authenticateClient(c)
		if authErr != nil {
			return reject("invalid_client", "client authentication failed")
		}
		clientID = authenticated
		client, err = h.clients.GetForOrg(ctx, clientID, org.ID)
		if err != nil {
			return unavailable("client_repository_unavailable")
		}
		if !client.IsActive || !slices.Contains(client.GrantTypes, jwtBearerGrantType) {
			return reject("unauthorized_client", "JWT bearer grant not registered")
		}
		// Sender-constrained token issuance is not implemented here: do not silently
		// mint an unbound Bearer token for a client requiring cnf.
		if client.DpopBoundAccessTokens || client.TLSClientCertBoundAccessTokens {
			return reject("unauthorized_client", "sender-constrained JWT bearer grants are not supported")
		}
	} else {
		if wp != nil {
			return reject("invalid_client", "workload client_id is required")
		}
		clientID = tok.Issuer()
	}
	details["destination"] = clientID
	if c.FormValue("audience") != "" || c.FormValue("resource") != "" {
		return reject("invalid_target", "destination overrides are not supported")
	}
	scope := c.FormValue("scope")
	if wp != nil {
		if !policy.AuthoriseWorkload(wp, tok, clientID, scope) {
			return reject("invalid_grant", "workload policy denied request")
		}
		// Trust-wide and registered-client scope restrictions are additional caps.
		for _, allowed := range [][]string{trusted.AllowedScopes, client.Scopes} {
			for _, requested := range strings.Fields(scope) {
				if !slices.Contains(allowed, requested) {
					return reject("invalid_scope", "scope is not authorised")
				}
			}
		}
	} else {
		scope = oidc.FilterScope(scope, trusted.AllowedScopes)
	}
	scope = strings.Join(strings.Fields(scope), " ")
	uc := oidc.UserClaims{UserID: policy.ExternalSubject(org.ID.String(), tok.Issuer(), tok.Subject()), OrgID: org.ID.String()}
	details["output_subject"] = uc.UserID
	if len(trusted.ClaimMappings) > 0 {
		uc.ExtraClaims = make(map[string]any)
		for source, target := range trusted.ClaimMappings {
			if value, ok := tok.Get(source); ok {
				uc.ExtraClaims[target] = value
			}
		}
	}
	tc := h.newTC(issuer)
	if err = h.applyOrgOverrides(ctx, tc, org, client); err != nil {
		return unavailable("signer_unavailable")
	}
	if wp != nil {
		// All configured TTLs are upper bounds for workload grants; a client setting
		// must not lengthen the organisation/installation lifetime.
		for _, capTTL := range []time.Duration{h.tc.AccessTokenTTL, time.Duration(wp.MaxTokenTTLSeconds) * time.Second} {
			if capTTL < tc.AccessTokenTTL {
				tc.AccessTokenTTL = capTTL
			}
		}
		if org.AccessTokenTTL != nil && *org.AccessTokenTTL > 0 {
			capTTL := time.Duration(*org.AccessTokenTTL) * time.Second
			if capTTL < tc.AccessTokenTTL {
				tc.AccessTokenTTL = capTTL
			}
		}
	}
	// Bound every derived token to the remaining assertion lifetime, rounded down.
	remaining := time.Duration(time.Until(tok.Expiration()).Seconds()) * time.Second
	if remaining < tc.AccessTokenTTL {
		tc.AccessTokenTTL = remaining
	}
	if tc.AccessTokenTTL < time.Second {
		return reject("invalid_grant", "assertion lifetime exhausted")
	}
	if err = oidc.ConsumeJWTBearerAssertion(ctx, tok, &redisJTICache{rdb: h.rdb}, org.ID.String()+":"+trusted.ID.String(), wp != nil); err != nil {
		if errors.Is(err, oidc.ErrClientReplayUnavailable) {
			return unavailable("replay_store_unavailable")
		}
		return reject("invalid_grant", "assertion replay rejected")
	}
	// Recheck after the network replay-store operation; an expired assertion must
	// not authorise a new issuance even when cache latency is high.
	remaining = time.Duration(time.Until(tok.Expiration()).Seconds()) * time.Second
	if remaining < tc.AccessTokenTTL {
		tc.AccessTokenTTL = remaining
	}
	if tc.AccessTokenTTL < time.Second {
		return reject("invalid_grant", "assertion lifetime exhausted")
	}
	var accessToken string
	if client == nil {
		accessToken, _, err = tc.IssueUnownedAccessToken(clientID, scope, &uc)
	} else {
		accessToken, _, err = tc.IssueAccessToken(clientID, scope, &uc, nil, nil)
	}
	if err != nil {
		return unavailable("token_signing_failed")
	}
	details["policy_decision"] = "allow"
	details["reason"] = "issued"
	success = true
	metrics.TokensIssuedTotal.WithLabelValues(orgSlug, "jwt-bearer").Inc()
	return c.JSON(http.StatusOK, &oidc.TokenSet{AccessToken: accessToken, TokenType: "Bearer", ExpiresIn: int(tc.AccessTokenTTL.Seconds()), Scope: scope})
}

func resolveTrustedIssuerJWKS(ctx context.Context, t *models.JWTBearerTrustedIssuer) (jwkPkg.Set, error) {
	switch {
	case t.JWKS != nil && len(*t.JWKS) > 2:
		set, err := jwkPkg.Parse(*t.JWKS)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted issuer JWKS")
		}
		return set, nil
	case t.JWKSURI != nil && *t.JWKSURI != "":
		fetchCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		set, err := jwkPkg.Fetch(fetchCtx, *t.JWKSURI)
		if err != nil {
			return nil, fmt.Errorf("cannot fetch trusted issuer jwks_uri")
		}
		return set, nil
	default:
		return nil, fmt.Errorf("trusted issuer has no JWKS configured")
	}
}
