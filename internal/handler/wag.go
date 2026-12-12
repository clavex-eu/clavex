package handler

import (
	"crypto/sha256"
	"errors"
	"mime"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/policy/workload"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"
)

// Discovery is enabled only after validation with an independent issuer and resource verifier.
const wagInteroperabilityVerified = true

func (h *OIDCHandler) wagIssuerConfigured() bool {
	return workload.WAGHTTPSIdentifier(h.cfg.Auth.IssuerBase)
}

func (h *OIDCHandler) dispatchWAG(c echo.Context, formErr error) (bool, error) {
	raw := c.FormValue("assertion")
	if raw == "" || len(raw) > jwtBearerMaxAssertionBytes {
		// Preserve the existing generic grant's request validation when there
		// is no admissible assertion to classify.
		return false, nil
	}
	envelope, err := oidc.InspectWAG(raw)
	reject := func() error { return tokenError(c, "invalid_grant", "invalid workload assertion or inactive trust") }
	if err != nil {
		return true, reject()
	}
	wagType := oidc.WAGTokenType(envelope.Type)
	if !wagType && !workload.WAGHTTPSIdentifier(envelope.Issuer) {
		return false, nil
	}
	ctx := c.Request().Context()
	trusted, err := h.jwtBearerIssuers.WAGIssuer(ctx, envelope.Issuer)
	if errors.Is(err, pgx.ErrNoRows) {
		if !wagType {
			return false, nil
		}
		return true, reject()
	}
	if err != nil {
		return true, echo.ErrServiceUnavailable
	}
	if envelope.Type != oidc.WAGAssertionType || !trusted.IsActive || !trusted.WAGEnabled ||
		trusted.WAGRevision == nil || trusted.JWKS == nil || h.orgSigners == nil ||
		!h.wagIssuerConfigured() ||
		workload.ValidateWAGPolicy(trusted.Issuer, trusted.WAGPolicy) != nil {
		return true, reject()
	}

	r := c.Request()
	contentType, _, mediaErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mediaErr != nil || contentType != echo.MIMEApplicationForm ||
		r.URL.RawQuery != "" || (r.TLS != nil && len(r.TLS.PeerCertificates) != 0) || formErr != nil {
		return true, tokenError(c, "invalid_request", "workload grants require a form with no client credentials or proof")
	}
	for _, name := range []string{
		echo.HeaderAuthorization, "DPoP", "OAuth-Client-Attestation", "OAuth-Client-Attestation-PoP",
		"X-Forwarded-Tls-Client-Cert", "X-SSL-Client-Cert", "Ssl-Client-Cert", "X-Client-Cert", "X-Forwarded-Client-Cert",
	} {
		if len(r.Header.Values(name)) != 0 {
			return true, tokenError(c, "invalid_request", "workload grants do not accept client credentials or proof")
		}
	}
	for name, values := range r.PostForm {
		if !slices.Contains([]string{"grant_type", "assertion", "resource", "scope"}, name) || len(values) != 1 {
			return true, tokenError(c, "invalid_request", "unsupported or repeated workload grant parameter")
		}
	}

	org, err := h.orgs.GetBySlug(ctx, c.Param("org_slug"))
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return true, echo.ErrServiceUnavailable
	}
	if org == nil || !org.IsActive || org.ID != trusted.OrgID {
		return true, reject()
	}
	issuer := h.issuerFromRequest(c, org.Slug)
	keys, err := oidc.WAGJWKS(*trusted.JWKS)
	if err != nil {
		return true, reject()
	}
	assertion, err := envelope.Verify(raw, keys, trusted.Issuer, issuer, trusted.WAGPolicy.Partition, org.ID.String(), time.Now())
	if err != nil {
		return true, reject()
	}
	subject := oidc.WAGSubject(org.ID, trusted.ID, assertion.Subject)
	if slices.Contains(trusted.WAGPolicy.SuspendedSubjects, subject) {
		return true, reject()
	}
	resource := r.PostForm.Get("resource")
	allowedScopes := trusted.WAGPolicy.Resources[resource]
	if len(allowedScopes) == 0 {
		return true, tokenError(c, "invalid_target", "an administrator must authorize this resource")
	}
	scopes, err := wagGrantedScopes(r.PostForm["scope"], assertion.Scopes, allowedScopes)
	if err != nil || len(scopes) == 0 {
		return true, tokenError(c, "invalid_scope", "an administrator must authorize the requested scopes")
	}

	signer, err := h.orgSigners.ResolveManaged(ctx, org.ID)
	if err != nil {
		return true, echo.ErrServiceUnavailable
	}
	scope := strings.Join(scopes, " ")
	rawToken, expiry, err := h.jwtBearerIssuers.RedeemWAG(ctx, repository.WAGRedemption{
		Org: org.ID, TenantSlug: org.Slug, Provider: trusted.ID, Revision: *trusted.WAGRevision, KID: signer.KID(),
		IssuedAt: assertion.IssuedAt, ExpiresAt: assertion.ExpiresAt, JTIHash: sha256.Sum256([]byte(assertion.JTI)),
		MaxTTL: h.tc.AccessTokenTTL,
	}, func(expiry time.Time) (string, error) {
		return oidc.IssueWAGAccessToken(signer, issuer, resource, subject, scope, org.ID, trusted.ID, expiry)
	})
	if errors.Is(err, repository.ErrWAGAdmission) {
		return true, reject()
	}
	if err != nil {
		return true, echo.ErrServiceUnavailable
	}
	expiresIn := expiry.Unix() - time.Now().Unix()
	if expiresIn <= 0 {
		return true, echo.ErrServiceUnavailable
	}
	return true, c.JSON(http.StatusOK, map[string]any{
		"access_token": rawToken, "token_type": "Bearer", "expires_in": expiresIn, "scope": scope,
	})
}

func wagGrantedScopes(request, assertion, allowed []string) ([]string, error) {
	if len(request) != 0 {
		scopes, err := workload.WAGScopes(request[0])
		if err != nil {
			return nil, err
		}
		for _, scope := range scopes {
			if !slices.Contains(allowed, scope) || (len(assertion) != 0 && !slices.Contains(assertion, scope)) {
				return nil, errors.New("scope exceeds assertion or local policy")
			}
		}
		return scopes, nil
	}
	var scopes []string
	for _, scope := range assertion {
		if slices.Contains(allowed, scope) {
			scopes = append(scopes, scope)
		}
	}
	return scopes, nil
}
