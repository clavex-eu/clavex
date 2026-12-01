package handler

import (
	"net/http"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/delegation"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

func (h *OIDCHandler) DelegationAssertion(c echo.Context) error {
	var raw string
	var proof delegation.Proof
	e := h.delegationRun(c, func(t *delegation.Tx) error {
		cl, org, e := h.delegationSourceClient(c)
		if e != nil {
			return e
		}
		bid, e := delegationID(c.FormValue("binding_id"))
		if e != nil {
			return e
		}
		b, e := t.Binding(bid)
		if e != nil {
			return e
		}
		if org.ID != b.SourceOrg || cl.ClientID != b.Spec.SourceClient {
			return delegation.ErrDenied
		}
		if e = t.Live(b); e != nil {
			return e
		}
		gid, e := delegationID(c.FormValue("grant_id"))
		if e != nil {
			return e
		}
		g, e := t.Grant(gid, b)
		if e != nil {
			return e
		}
		p, e := h.delegationParent(c, org, cl, c.FormValue("parent_token"))
		if e != nil {
			return e
		}
		if p.Subject != g.Subject || p.JKT != g.SourceJKT {
			return delegation.ErrDenied
		}
		if e = t.ParentAuthority(p); e != nil {
			return e
		}
		if e = h.delegationParentLive(c, b, p); e != nil {
			return e
		}
		scope := c.FormValue("scope")
		if scope == "" {
			scope = g.Scopes
		}
		scope, e = delegation.Narrow(scope, strings.Fields(g.Scopes), strings.Fields(p.Scope), b.Spec.Scopes)
		if e != nil {
			return e
		}
		target, e := h.orgs.GetByID(c.Request().Context(), b.TargetOrg)
		if e != nil {
			return e
		}
		now := time.Now().Truncate(time.Second)
		end := delegation.Deadline(p.ExpiresAt, g.ExpiresAt, b.Spec.ExpiresAt)
		proof = delegation.Proof{ID: uuid.New(), Grant: g, Binding: b, Parent: p, Audience: h.issuerFromRequest(c, target.Slug) + "/token", Scope: scope, IssuedAt: now, ExpiresAt: delegation.Deadline(now.Add(time.Duration(b.Spec.ProofTTL)*time.Second), end), AuthorityNotAfter: end, MaxOutputTTL: b.Spec.MaxTokenTTL}
		if !proof.ExpiresAt.After(now.Add(time.Second)) {
			return delegation.ErrDenied
		}
		tc := h.newTC(h.issuerFromRequest(c, org.Slug))
		if e = h.applyOrgOverrides(c.Request().Context(), tc, org, cl); e != nil {
			return e
		}
		t.BoundCommit(proof.ExpiresAt)
		raw, e = oidc.SignDelegationProof(tc, proof)
		if e != nil {
			return e
		}
		if len(raw) > 32768 {
			return delegation.ErrDenied
		}
		return t.SaveProof(proof, raw)
	})
	if e != nil {
		return e
	}
	return h.delegationRespond(c, map[string]any{"delegation_assertion": raw, "token_type": delegation.SubjectTokenType, "expires_in": int(time.Until(proof.ExpiresAt).Seconds()), "delegation_id": proof.ID})
}
func (h *OIDCHandler) delegatedTokenExchange(c echo.Context) error {
	var output oidc.TokenExchangeResponse
	e := h.delegationRun(c, func(t *delegation.Tx) error {
		cl, target, e := h.delegationClient(c)
		if e != nil {
			return e
		}
		for _, name := range []string{"actor_token", "actor_token_type", "resource"} {
			if _, present := c.Request().Form[name]; present {
				return delegation.ErrDenied
			}
		}
		if c.FormValue("requested_token_type") != "" && c.FormValue("requested_token_type") != oidc.ExchangeAccessTokenType {
			return delegation.ErrDenied
		}
		raw := c.FormValue("subject_token")
		if len(raw) > 32768 || raw == "" {
			return delegation.ErrDenied
		}
		// Lookup by untrusted JTI only narrows the ledger lookup. Neither issuer nor
		// org/client authority is accepted until the signed exact snapshot verifies.
		hint, e := jwt.Parse([]byte(raw), jwt.WithVerify(false), jwt.WithValidate(false))
		if e != nil {
			return delegation.ErrDenied
		}
		pid, e := delegationID(hint.JwtID())
		if e != nil {
			return e
		}
		var bid uuid.UUID
		if e = t.QueryRow(c.Request().Context(), `SELECT binding_id FROM identity.delegation_proofs WHERE id=$1`, pid).Scan(&bid); e != nil {
			return e
		}
		b, e := t.Binding(bid)
		if e != nil {
			return e
		}
		if b.TargetOrg != target.ID || b.Spec.ActorClient != cl.ClientID {
			return delegation.ErrDenied
		}
		if e = t.Live(b); e != nil {
			return e
		}
		source, e := h.orgs.GetByID(c.Request().Context(), b.SourceOrg)
		if e != nil {
			return e
		}
		verify, e := h.verificationTC(c.Request().Context(), h.issuerFromRequest(c, source.Slug), source.Slug)
		if e != nil {
			return e
		}
		p, e := oidc.VerifyDelegationProof(raw, verify, h.issuerFromRequest(c, target.Slug)+"/token")
		if e != nil {
			return e
		}
		if p.Binding.ID != b.ID || p.Binding.Version != b.Version || p.Binding.Epoch != b.Epoch || p.Grant.BindingID != b.ID || p.Parent.Subject != p.Grant.Subject || p.Parent.Issuer != verify.Issuer {
			return delegation.ErrDenied
		}
		g, e := t.Grant(p.Grant.ID, b)
		if e != nil {
			return e
		}
		if g.Subject != p.Parent.Subject || g.SourceJKT != p.Parent.JKT {
			return delegation.ErrDenied
		}
		if e = t.ParentAuthority(p.Parent); e != nil {
			return e
		}
		if e = h.delegationParentLive(c, b, p.Parent); e != nil {
			return e
		}
		if c.FormValue("audience") != b.Spec.Resource {
			return delegation.ErrDenied
		}
		scope := c.FormValue("scope")
		if scope == "" {
			scope = p.Scope
		}
		scope, e = delegation.Narrow(scope, strings.Fields(p.Scope), strings.Fields(g.Scopes), strings.Fields(p.Parent.Scope), b.Spec.Scopes, cl.Scopes)
		if e != nil {
			return e
		}
		tc := h.newTC(h.issuerFromRequest(c, target.Slug))
		if e = h.applyOrgOverrides(c.Request().Context(), tc, target, cl); e != nil {
			return e
		}
		capTTL := min(int(tc.AccessTokenTTL.Seconds()), int(h.tc.AccessTokenTTL.Seconds()), b.Spec.MaxTokenTTL)
		if target.AccessTokenTTL != nil {
			capTTL = min(capTTL, *target.AccessTokenTTL)
		}
		end := delegation.Deadline(g.ExpiresAt, b.Spec.ExpiresAt, p.Parent.ExpiresAt)
		expiry, e := delegation.OutputExpiry(time.Now(), p, end, capTTL)
		if e != nil {
			return e
		}
		t.BoundCommit(delegation.Deadline(p.ExpiresAt, expiry))
		if e = t.Consume(p, raw); e != nil {
			return e
		}
		if e = t.ParentAuthority(p.Parent); e != nil {
			return e
		}
		if e = h.delegationParentLive(c, b, p.Parent); e != nil {
			return e
		}
		output.AccessToken, e = oidc.IssueDelegatedAccessToken(tc, p, scope, expiry)
		if e != nil {
			return e
		}
		output.IssuedTokenType = oidc.ExchangeAccessTokenType
		output.TokenType = "Bearer"
		output.Scope = scope
		output.ExpiresIn = int(time.Until(expiry).Seconds())
		return t.Event("proof.redeemed", b.ID, cl.ClientID, map[string]any{"proof": p.ID, "grant": g.ID, "subject": g.Subject, "source_org": b.SourceOrg, "target_org": b.TargetOrg, "scope": scope, "audience": b.Spec.Resource, "expiry": expiry})
	})
	if e != nil {
		if he, ok := e.(*echo.HTTPError); ok && he.Code < 500 {
			return tokenError(c, "invalid_grant", "delegation request rejected")
		}
		return c.JSON(http.StatusServiceUnavailable, map[string]string{"error": "temporarily_unavailable", "error_description": "delegation security dependency unavailable"})
	}
	return h.delegationRespond(c, output)
}
