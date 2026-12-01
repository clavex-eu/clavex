package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/clavex-eu/clavex/internal/delegation"
	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

func (h *OIDCHandler) delegationStore() delegation.Store {
	return delegation.Store{Pool: h.pool, GatePath: h.cfg.Auth.DelegationGateFile}
}
func (h *OIDCHandler) delegationRun(c echo.Context, fn func(*delegation.Tx) error) error {
	if h.pool == nil {
		return echo.ErrServiceUnavailable
	}
	c.Response().Header().Set("Cache-Control", "no-store")
	c.Response().Header().Set("Referrer-Policy", "no-referrer")
	// This profile never derives an issuer/destination from forwarded headers.
	origin, originErr := url.Parse(h.cfg.Auth.IssuerBase)
	if originErr != nil || origin.Scheme != "https" || origin.Host == "" || origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" || (origin.Path != "" && origin.Path != "/") {
		return echo.ErrServiceUnavailable
	}
	requestID := uuid.NewString()
	if values := c.Request().Header.Values("Idempotency-Key"); len(values) > 0 {
		if len(values) != 1 || len(values[0]) != 36 {
			return echo.ErrBadRequest
		}
		id, err := uuid.Parse(values[0])
		if err != nil || id == uuid.Nil {
			return echo.ErrBadRequest
		}
		requestID = id.String()
	}
	gate, e := h.delegationStore().CurrentGate(c.Request().Context())
	if e != nil {
		pin, _ := delegation.ReadGate(h.cfg.Auth.DelegationGateFile)
		// A separate fixed-shape audit is possible while SQL is reachable, even
		// when ACTIVE cannot be acquired. Dependency failure still denies output.
		_, _ = h.pool.Exec(c.Request().Context(), `SELECT identity.delegation_record_denial($1,$2,$3)`, pin.InstallationID, requestID, map[string]string{"reason": "fence_unavailable"})
		return echo.ErrServiceUnavailable
	}
	c.Response().Header().Set(echo.HeaderXRequestID, requestID)
	c.Set("delegation_operation_id", requestID)
	details := map[string]any{}
	e = h.delegationStore().Transaction(c.Request().Context(), gate, requestID, func(t *delegation.Tx) error {
		request := c.Request()
		c.SetRequest(request.WithContext(repository.WithQueryTransaction(t.Context(), h.pool, t.Tx)))
		defer c.SetRequest(request)
		c.Set("delegation_sql_gate", gate)
		if err := h.delegationRedisContinuity(c, gate); err != nil {
			return err
		}
		t.AuthenticationAudit = middleware.ManagementAudit(c, requestID)
		err := fn(t)
		if err == nil {
			err = h.delegationRedisContinuity(c, gate)
		}
		for k, v := range t.Audit {
			details[k] = v
		}
		return err
	})
	if e == nil {
		return nil
	}
	// No JWT, secret, arbitrary form value or dependency error string in audit.
	// Denials use a separate durable transaction because issuance is rolled back.
	reason := "dependency_unavailable"
	code := http.StatusServiceUnavailable
	if errors.Is(e, delegation.ErrDenied) || errors.Is(e, pgx.ErrNoRows) {
		reason = "denied"
		code = http.StatusBadRequest
	}
	if errors.Is(e, delegation.ErrConflict) {
		reason = "revision_conflict"
		code = http.StatusPreconditionFailed
	}
	if errors.Is(e, errDelegationNonce) {
		reason = "nonce_required"
	}
	details["reason"] = reason
	if client, ok := c.Get("delegation_authenticated_client").(string); ok {
		details["authenticated_client"] = client
	}
	_, auditErr := h.pool.Exec(c.Request().Context(), `SELECT identity.delegation_record_denial($1,$2,$3)`, gate.InstallationID, requestID, details)
	if auditErr != nil {
		return echo.ErrServiceUnavailable
	}
	if errors.Is(e, errDelegationNonce) {
		return echo.NewHTTPError(http.StatusBadRequest, map[string]string{"error": "use_dpop_nonce"})
	}
	return echo.NewHTTPError(code, reason)
}
func delegationForm(c echo.Context) error {
	if c.Request().URL.RawQuery != "" {
		return delegation.ErrDenied
	}
	c.Request().Body = http.MaxBytesReader(c.Response(), c.Request().Body, 65536)
	if e := c.Request().ParseForm(); e != nil {
		return delegation.ErrDenied
	}
	for _, v := range c.Request().Form {
		if len(v) != 1 {
			return delegation.ErrDenied
		}
	}
	for key, want := range map[string]string{"authority_mode": delegation.FreshParent, "authorization_basis": delegation.UserConsent} {
		if values, ok := c.Request().Form[key]; ok && values[0] != want {
			return delegation.ErrDenied
		}
	}
	return nil
}
func delegationID(v string) (uuid.UUID, error) {
	id, e := uuid.Parse(v)
	if e != nil || id == uuid.Nil {
		return id, delegation.ErrDenied
	}
	return id, nil
}
func (h *OIDCHandler) delegationClient(c echo.Context) (*models.OIDCClient, *models.Organization, error) {
	if e := delegationForm(c); e != nil {
		return nil, nil, e
	}
	org, e := h.orgs.GetBySlug(c.Request().Context(), c.Param("org_slug"))
	if e != nil || !org.IsActive {
		return nil, nil, delegation.ErrDenied
	}
	// This prefilter does not authenticate: full signature/JTI/client validation
	// follows through A1. It adds mandatory replay/lifetime/audience requirements
	// only to this new profile, preserving existing FAPI/OAuth behaviour.
	if raw := c.FormValue("client_assertion"); raw != "" {
		if len(raw) > 32768 {
			return nil, nil, delegation.ErrDenied
		}
		message, parseErr := jws.Parse([]byte(raw))
		if parseErr != nil || len(message.Signatures()) != 1 {
			return nil, nil, delegation.ErrDenied
		}
		algorithm := message.Signatures()[0].ProtectedHeaders().Algorithm()
		if algorithm != jwa.PS256 && algorithm != jwa.RS256 && algorithm != jwa.ES256 {
			return nil, nil, delegation.ErrDenied
		}
		t, e := jwt.Parse([]byte(raw), jwt.WithVerify(false), jwt.WithValidate(false))
		now := time.Now()
		if e != nil || t.JwtID() == "" || len(t.JwtID()) > 512 || t.IssuedAt().IsZero() || t.IssuedAt().After(now) || !t.Expiration().After(now) || t.Expiration().Sub(t.IssuedAt()) > 120*time.Second {
			return nil, nil, delegation.ErrDenied
		}
		issuer := h.issuerFromRequest(c, org.Slug)
		if len(t.Audience()) != 1 || (t.Audience()[0] != issuer && t.Audience()[0] != issuer+"/token") {
			return nil, nil, delegation.ErrDenied
		}
	}
	id, _, _, e := h.authenticateClient(c)
	if e != nil {
		return nil, nil, e
	}
	cl, e := h.clients.GetForOrg(c.Request().Context(), id, org.ID)
	if e != nil {
		return nil, nil, e
	}
	if !cl.IsActive || (cl.TokenEndpointAuthMethod != "private_key_jwt" && cl.TokenEndpointAuthMethod != "tls_client_auth") || cl.DpopBoundAccessTokens || cl.TLSClientCertBoundAccessTokens || c.Request().Header.Get("DPoP") != "" {
		return nil, nil, delegation.ErrDenied
	}
	c.Set("delegation_authenticated_client", cl.ClientID)
	return cl, org, nil
}
func (h *OIDCHandler) delegationParent(c echo.Context, org *models.Organization, cl *models.OIDCClient, raw string) (delegation.Parent, error) {
	var p delegation.Parent
	if len(raw) == 0 || len(raw) > 32768 {
		return p, delegation.ErrDenied
	}
	tc, e := h.verificationTC(c.Request().Context(), h.issuerFromRequest(c, org.Slug), org.Slug)
	if e != nil {
		return p, e
	}
	tok, jti, exp, e := tc.VerifyAccessToken(raw)
	if e != nil {
		return p, delegation.ErrDenied
	}
	m, e := jws.Parse([]byte(raw))
	if e != nil || len(m.Signatures()) != 1 {
		return p, delegation.ErrDenied
	}
	hdr := m.Signatures()[0].ProtectedHeaders()
	if hdr.Algorithm() != jwa.PS256 || hdr.KeyID() == "" {
		return p, delegation.ErrDenied
	}
	uid, e := delegationID(tok.Subject())
	if e != nil {
		return p, e
	}
	o, _ := tok.Get("org_id")
	scope, _ := tok.Get("scope")
	scopeText, ok := scope.(string)
	if !ok || o != org.ID.String() || jti == "" || tok.IssuedAt().IsZero() || tok.IssuedAt().After(time.Now()) || !exp.After(time.Now()) || !slices.Contains(tok.Audience(), cl.ClientID) {
		return p, delegation.ErrDenied
	}
	if azp, present := tok.Get("azp"); present {
		if azp != cl.ClientID {
			return p, delegation.ErrDenied
		}
	} else if len(tok.Audience()) != 1 {
		return p, delegation.ErrDenied
	}
	for _, claim := range []string{"client_id", "token_type", "act", "may_act", "agent_id"} {
		if _, present := tok.Get(claim); present {
			return p, delegation.ErrDenied
		}
	}
	jkt := ""
	if cl.TokenEndpointAuthMethod == "none" {
		var valid bool
		jkt, valid = oidc.JKTFromCNF(tok)
		cnf, _ := tok.Get("cnf")
		fields, _ := cnf.(map[string]interface{})
		if !valid || len(fields) != 1 {
			return p, delegation.ErrDenied
		}
		if e = h.delegationDPoP(c, org, cl, raw, jkt); e != nil {
			return p, e
		}
	} else if _, present := tok.Get("cnf"); present {
		return p, delegation.ErrDenied
	}
	revoked, e := h.store.IsRevoked(c.Request().Context(), jti)
	if e != nil {
		return p, e
	}
	if revoked {
		return p, delegation.ErrDenied
	}
	p = delegation.Parent{JKT: jkt, JTI: jti, Subject: uid, Issuer: tok.Issuer(), KID: hdr.KeyID(), Scope: scopeText, ExpiresAt: exp, IssuedAt: tok.IssuedAt()}
	if v, ok := tok.Get("acr"); ok {
		p.ACR, _ = v.(string)
	}
	if v, ok := tok.Get("amr"); ok {
		if list, ok := v.([]interface{}); ok {
			for _, a := range list {
				if a == "mfa" {
					p.MFA = true
				}
			}
		}
	}
	return p, nil
}
func (h *OIDCHandler) delegationParentLive(c echo.Context, b delegation.Binding, p delegation.Parent) error {
	if (b.Spec.SourceProfile == delegation.PublicDPoP) != (p.JKT != "") {
		return delegation.ErrDenied
	}
	ctx := c.Request().Context()
	org, e := h.orgs.GetByID(ctx, b.SourceOrg)
	if e != nil {
		return e
	}
	tc, e := h.verificationTC(ctx, h.issuerFromRequest(c, org.Slug), org.Slug)
	if e != nil {
		return e
	}
	if p.Issuer != tc.Issuer || !p.ExpiresAt.After(time.Now()) || p.IssuedAt.After(time.Now()) || p.JTI == "" {
		return delegation.ErrDenied
	}
	// Respect A1 override isolation, not merely the compatibility public JWKS.
	data := tc.Keys.JWKS()
	if provider, ok := tc.Keys.(interface{ VerificationJWKS() []byte }); ok {
		data = provider.VerificationJWKS()
	}
	set, e := jwk.Parse(data)
	if e != nil {
		return e
	}
	if _, ok := set.LookupKeyID(p.KID); !ok {
		return delegation.ErrDenied
	}
	revoked, e := h.store.IsRevoked(ctx, p.JTI)
	if e != nil {
		return e
	}
	if revoked {
		return delegation.ErrDenied
	}
	if b.Spec.RequireMFA && !p.MFA {
		return delegation.ErrDenied
	}
	if len(b.Spec.AllowedACR) > 0 && !slices.Contains(b.Spec.AllowedACR, p.ACR) {
		return delegation.ErrDenied
	}
	return nil
}
func delegationAdmin(c echo.Context) (uuid.UUID, string, error) {
	claims := middleware.GetClaims(c)
	org, e := delegationID(c.Param("org_id"))
	if e != nil {
		return org, "", e
	}
	if claims == nil || !claims.IsAdmin || claims.IsSuperAdmin || claims.OrgID != org.String() {
		return org, "", echo.ErrForbidden
	}
	if claims.Permissions != nil && !slices.Contains(claims.Permissions, "security:write") {
		return org, "", echo.ErrForbidden
	}
	actor := middleware.ManagementActor(c)
	if actor == "" || !middleware.AdmitManagementOperation(c, "delegation.administration", false) {
		return org, "", echo.ErrForbidden
	}
	return org, actor, nil
}
func delegationJSON(c echo.Context, v any) error {
	c.Request().Body = http.MaxBytesReader(c.Response(), c.Request().Body, 16384)
	d := json.NewDecoder(c.Request().Body)
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		return delegation.ErrDenied
	}
	return nil
}
