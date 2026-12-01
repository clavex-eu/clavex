package handler

import (
	"bytes"
	"html/template"
	"net/http"

	"github.com/clavex-eu/clavex/internal/delegation"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
)

// Revocation uses authenticated source client plus a current parent for the
// matching user. A grant ID alone conveys no authority.
func (h *OIDCHandler) DelegationGrantRevoke(c echo.Context) error {
	return h.delegationRun(c, func(t *delegation.Tx) error {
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
		id, e := delegationID(c.FormValue("grant_id"))
		if e != nil {
			return e
		}
		g, e := t.Grant(id, b)
		if e != nil {
			return e
		}
		p, e := h.delegationParent(c, org, cl, c.FormValue("parent_token"))
		if e != nil {
			return e
		}
		if e = t.Live(b); e != nil {
			return e
		}
		if e = h.delegationParentLive(c, b, p); e != nil {
			return e
		}
		t.BoundCommit(p.ExpiresAt)
		if p.Subject != g.Subject || p.JKT != g.SourceJKT {
			return delegation.ErrDenied
		}
		kind := c.FormValue("kind")
		if kind != "consent" && kind != "grant" && kind != "proof" {
			return delegation.ErrDenied
		}
		if kind == "proof" {
			pid, e := delegationID(c.FormValue("proof_id"))
			if e != nil {
				return e
			}
			tag, e := t.Exec(c.Request().Context(), `UPDATE identity.delegation_proofs SET revoked_at=NOW() WHERE id=$1 AND binding_id=$2 AND grant_id=$3 AND consumed_at IS NULL`, pid, b.ID, g.ID)
			if e != nil {
				return e
			}
			if tag.RowsAffected() != 1 {
				return delegation.ErrDenied
			}
			return t.Event("proof.revoked", b.ID, cl.ClientID, map[string]any{"proof": pid, "grant": g.ID})
		}
		return t.RevokeGrant(b, id, g.Subject, kind)
	})
}

var delegationRevokeTemplate = template.Must(template.New("revoke").Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Clavex — Revoke delegation</title></head><body><main><h1>Review delegation permission</h1><dl><dt>Actor</dt><dd>{{.Binding.Spec.ActorClient}}</dd><dt>Resource</dt><dd>{{.Binding.Spec.Resource}}</dd><dt>Scope</dt><dd>{{.Grant.Scopes}}</dd><dt>Absolute expiry</dt><dd>{{.Grant.ExpiresAt}}</dd></dl><p>Revocation prevents new proofs and exchanges. Previously issued resource tokens expire independently.</p><form method="post"><input type="hidden" name="csrf" value="{{.Challenge}}"><button name="kind" value="consent">Revoke consent and grant</button><button name="kind" value="grant">Revoke operational grant</button></form></main></body></html>`))

// The user may revoke without the source application's cooperation. The SSO
// session identifies the subject; the grant identifier never authenticates it.
func (h *OIDCHandler) DelegationUserGrant(c echo.Context) error {
	var page bytes.Buffer
	e := h.delegationRun(c, func(t *delegation.Tx) error {
		id, e := delegationID(c.Param("grant_id"))
		if e != nil {
			return e
		}
		var bid uuid.UUID
		if e = t.QueryRow(c.Request().Context(), `SELECT binding_id FROM identity.delegation_grants WHERE id=$1`, id).Scan(&bid); e != nil {
			return e
		}
		b, e := t.Binding(bid)
		if e != nil {
			return e
		}
		org, e := h.orgs.GetBySlug(c.Request().Context(), c.Param("org_slug"))
		if e != nil || org.ID != b.SourceOrg {
			return delegation.ErrDenied
		}
		s, e := h.delegationSession(c, b.SourceOrg, b.Spec.SourceClient)
		if e != nil {
			return e
		}
		g, e := t.Grant(id, b)
		if e != nil {
			return e
		}
		if s.UserID != g.Subject.String() {
			return delegation.ErrDenied
		}
		if c.Request().Method == "GET" {
			challenge := uuid.NewString() + uuid.NewString()
			_, e = t.Exec(c.Request().Context(), `UPDATE identity.delegation_grants SET revoke_csrf_hash=$2,revoke_session_hash=$3 WHERE id=$1`, id, delegation.Hash(challenge), delegation.Hash(s.ID))
			if e != nil {
				return e
			}
			return delegationRevokeTemplate.Execute(&page, map[string]any{"Binding": b, "Grant": g, "Challenge": challenge})
		}
		if e = delegationForm(c); e != nil {
			return e
		}
		kind := c.FormValue("kind")
		if kind != "grant" && kind != "consent" {
			return delegation.ErrDenied
		}
		var csrf, sessionHash *string
		if e = t.QueryRow(c.Request().Context(), `SELECT revoke_csrf_hash,revoke_session_hash FROM identity.delegation_grants WHERE id=$1`, id).Scan(&csrf, &sessionHash); e != nil {
			return e
		}
		if csrf == nil || sessionHash == nil || *csrf != delegation.Hash(c.FormValue("csrf")) || *sessionHash != delegation.Hash(s.ID) {
			return delegation.ErrDenied
		}
		_, e = t.Exec(c.Request().Context(), `UPDATE identity.delegation_grants SET revoke_csrf_hash=NULL,revoke_session_hash=NULL WHERE id=$1`, id)
		if e != nil {
			return e
		}
		return t.RevokeGrant(b, id, g.Subject, kind)
	})
	if e != nil {
		return e
	}
	c.Response().Header().Set("Content-Security-Policy", "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	c.Response().Header().Set("X-Frame-Options", "DENY")
	if c.Request().Method == "GET" {
		return c.HTMLBlob(http.StatusOK, page.Bytes())
	}
	return c.HTML(http.StatusOK, "<!doctype html><html lang=\"en\"><title>Clavex delegation revoked</title><p>Permission revoked. Previously issued resource tokens expire independently.</p></html>")
}
