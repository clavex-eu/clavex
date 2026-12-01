package handler

import (
	"bytes"
	"html/template"
	"net/http"
	"strconv"

	"github.com/clavex-eu/clavex/internal/delegation"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
)

func (h *OIDCHandler) DelegationIntentCreate(c echo.Context) error {
	var i delegation.Intent
	e := h.delegationRun(c, func(t *delegation.Tx) error {
		cl, org, e := h.delegationSourceClient(c)
		if e != nil {
			return e
		}
		id, e := delegationID(c.FormValue("binding_id"))
		if e != nil {
			return e
		}
		b, e := t.Binding(id)
		if e != nil {
			return e
		}
		if org.ID != b.SourceOrg || cl.ClientID != b.Spec.SourceClient {
			return delegation.ErrDenied
		}
		parent, e := h.delegationParent(c, org, cl, c.FormValue("parent_token"))
		if e != nil {
			return e
		}
		if e = h.delegationParentLive(c, b, parent); e != nil {
			return e
		}
		duration, e := strconv.Atoi(c.FormValue("duration_seconds"))
		if e != nil {
			return delegation.ErrDenied
		}
		t.BoundCommit(parent.ExpiresAt)
		i, e = t.NewIntent(b, parent, c.FormValue("scope"), duration)
		return e
	})
	if e != nil {
		return e
	}
	return c.JSON(http.StatusCreated, map[string]any{"intent_id": i.ID, "consent_uri": h.issuerFromRequest(c, c.Param("org_slug")) + "/delegation/consent/" + i.ID.String(), "expires_at": i.ExpiresAt})
}
func (h *OIDCHandler) delegationSession(c echo.Context, org uuid.UUID, client string) (*session.SSOSession, error) {
	for _, name := range []string{isolatedCookieName(client), ssoCookie} {
		cookie, e := c.Cookie(name)
		if e != nil {
			continue
		}
		s, e := h.store.GetSSOSession(c.Request().Context(), cookie.Value)
		if e != nil {
			return nil, e
		}
		if s != nil && s.OrgID == org.String() && (s.ClientID == "" || s.ClientID == client) {
			return s, nil
		}
	}
	return nil, delegation.ErrDenied
}

var delegationConsentTemplate = template.Must(template.New("consent").Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Clavex — Delegation consent</title></head><body><main><h1>Authorise cross-organisation access</h1><p>This grants the authenticated application permission to act for you until the stated expiry. Login alone does not grant this permission.</p><dl><dt>Source organisation</dt><dd>{{.Binding.SourceOrg}}</dd><dt>Source client</dt><dd>{{.Binding.Spec.SourceClient}}</dd><dt>Actor organisation</dt><dd>{{.Binding.TargetOrg}}</dd>{{if .Intent.Parent.JKT}}<dt>Source DPoP key</dt><dd>{{.Intent.Parent.JKT}}</dd>{{end}}<dt>Actor client</dt><dd>{{.Binding.Spec.ActorClient}}</dd><dt>Resource</dt><dd>{{.Binding.Spec.Resource}}</dd><dt>Subject</dt><dd>{{.Intent.Parent.Subject}}</dd><dt>Scope</dt><dd>{{.Intent.Scope}}</dd><dt>Expires</dt><dd>{{.Intent.GrantExpires}}</dd></dl><p>The application can renew access using a current authorised source token, without another prompt, until this permission expires or is revoked. No source roles are transferred.{{if .Intent.Parent.JKT}} You authorise this specific source key to delegate to the confidential actor shown above. Losing or changing this key requires new authorisation; this permission is not transferred automatically.{{end}}</p><form method="post"><input type="hidden" name="csrf" value="{{.Challenge}}"><button type="submit" name="decision" value="approve">Approve delegation</button><button type="submit" name="decision" value="deny">Deny</button></form></main></body></html>`))

func (h *OIDCHandler) DelegationConsent(c echo.Context) error {
	var content bytes.Buffer
	var approvedGrant uuid.UUID
	e := h.delegationRun(c, func(t *delegation.Tx) error {
		id, e := delegationID(c.Param("intent_id"))
		if e != nil {
			return e
		}
		// Find the parent binding before taking intent locks to preserve lock order.
		var bid uuid.UUID
		if e = t.QueryRow(c.Request().Context(), `SELECT binding_id FROM identity.delegation_intents WHERE id=$1`, id).Scan(&bid); e != nil {
			return e
		}
		b, e := t.Binding(bid)
		if e != nil {
			return e
		}
		if e = t.Live(b); e != nil {
			return e
		}
		org, e := h.orgs.GetBySlug(c.Request().Context(), c.Param("org_slug"))
		if e != nil || org.ID != b.SourceOrg {
			return delegation.ErrDenied
		}
		i, e := t.Intent(id)
		if e != nil {
			return e
		}
		if i.Version != b.Version || i.GrantID != nil {
			return delegation.ErrDenied
		}
		s, e := h.delegationSession(c, b.SourceOrg, b.Spec.SourceClient)
		if e != nil {
			return e
		}
		if s.UserID != i.Parent.Subject.String() {
			return delegation.ErrDenied
		}
		if e = h.delegationParentLive(c, b, i.Parent); e != nil {
			return e
		}
		if c.Request().Method == "GET" {
			challenge := uuid.NewString() + uuid.NewString()
			if e = t.Challenge(id, challenge); e != nil {
				return e
			}
			return delegationConsentTemplate.Execute(&content, map[string]any{"Binding": b, "Intent": i, "Challenge": challenge})
		}
		if e = delegationForm(c); e != nil {
			return e
		}
		decision := c.FormValue("decision")
		if decision != "approve" && decision != "deny" {
			return delegation.ErrDenied
		}
		t.BoundCommit(i.Parent.ExpiresAt)
		g, err := t.Consent(b, i, i.Parent.Subject, c.FormValue("csrf"), decision == "approve", s.AuthTime)
		approvedGrant = g.ID
		return err
	})
	if e != nil {
		return e
	}
	c.Response().Header().Set("Content-Security-Policy", "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	c.Response().Header().Set("X-Frame-Options", "DENY")
	if c.Request().Method == "GET" {
		return c.HTMLBlob(http.StatusOK, content.Bytes())
	}
	if approvedGrant != uuid.Nil {
		link := "/" + c.Param("org_slug") + "/delegation/grants/" + approvedGrant.String()
		return c.HTML(http.StatusOK, "<!doctype html><html lang=\"en\"><title>Clavex delegation</title><p>Permission granted.</p><a href=\""+template.HTMLEscapeString(link)+"\">Review or revoke this permission</a></html>")
	}
	return c.HTML(http.StatusOK, "<!doctype html><html lang=\"en\"><title>Clavex delegation</title><p>Your decision has been recorded. You can close this page.</p></html>")
}
func (h *OIDCHandler) DelegationIntentStatus(c echo.Context) error {
	var out delegation.Intent
	e := h.delegationRun(c, func(t *delegation.Tx) error {
		cl, org, e := h.delegationSourceClient(c)
		if e != nil {
			return e
		}
		id, e := delegationID(c.Param("intent_id"))
		if e != nil {
			return e
		}
		var bid uuid.UUID
		if e = t.QueryRow(c.Request().Context(), `SELECT binding_id FROM identity.delegation_intents WHERE id=$1`, id).Scan(&bid); e != nil {
			return e
		}
		b, e := t.Binding(bid)
		if e != nil {
			return e
		}
		if b.SourceOrg != org.ID || b.Spec.SourceClient != cl.ClientID {
			return delegation.ErrDenied
		}
		if e = t.Live(b); e != nil {
			return e
		}
		out, e = t.Intent(id)
		if e != nil {
			return e
		}
		if b.Spec.SourceProfile == delegation.PublicDPoP {
			p, err := h.delegationParent(c, org, cl, c.FormValue("parent_token"))
			if err != nil {
				return err
			}
			if p.Subject != out.Parent.Subject || p.JKT != out.Parent.JKT {
				return delegation.ErrDenied
			}
			if err = h.delegationParentLive(c, b, p); err != nil {
				return err
			}
			t.BoundCommit(p.ExpiresAt)
		}
		return nil
	})
	if e != nil {
		return e
	}
	return c.JSON(http.StatusOK, map[string]any{"intent_id": out.ID, "grant_id": out.GrantID})
}
