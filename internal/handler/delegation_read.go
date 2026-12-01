package handler

import (
	"encoding/json"
	"github.com/clavex-eu/clavex/internal/delegation"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
	"strconv"
)

func (h *OIDCHandler) DelegationBindingGet(c echo.Context) error {
	org, _, e := delegationAdmin(c)
	if e != nil {
		return echo.ErrForbidden
	}
	var b delegation.Binding
	e = h.delegationRun(c, func(t *delegation.Tx) error {
		id, err := delegationID(c.Param("binding_id"))
		if err != nil {
			return err
		}
		b, err = t.Binding(id)
		if err != nil {
			return err
		}
		if org != b.SourceOrg && org != b.TargetOrg {
			return delegation.ErrDenied
		}
		return nil
	})
	if e != nil {
		return e
	}
	c.Response().Header().Set("ETag", strconv.Quote(strconv.Itoa(b.Version)))
	return c.JSON(200, b)
}
func (h *OIDCHandler) DelegationBindingList(c echo.Context) error {
	org, _, e := delegationAdmin(c)
	if e != nil {
		return echo.ErrForbidden
	}
	out := []delegation.Binding{}
	e = h.delegationRun(c, func(t *delegation.Tx) error {
		// Snapshot read only: do not accumulate root write locks across tenants.
		rows, err := t.Query(c.Request().Context(), `SELECT b.id,b.trust_id,r.source_org_id,r.target_org_id,b.version,b.epoch,b.revoked,v.spec,v.approved_a,v.approved_b,r.is_active FROM identity.delegation_bindings b JOIN identity.cross_org_trusts r ON r.id=b.trust_id JOIN identity.delegation_binding_versions v ON v.binding_id=b.id AND v.version=b.version WHERE r.source_org_id=$1 OR r.target_org_id=$1 ORDER BY b.id`, org)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var b delegation.Binding
			var spec []byte
			if err = rows.Scan(&b.ID, &b.TrustID, &b.SourceOrg, &b.TargetOrg, &b.Version, &b.Epoch, &b.Revoked, &spec, &b.ApprovedA, &b.ApprovedB, &b.TrustActive); err != nil {
				return err
			}
			if err = json.Unmarshal(spec, &b.Spec); err != nil {
				return err
			}
			out = append(out, b)
		}
		if err = rows.Err(); err != nil {
			return err
		}
		return nil
	})
	if e != nil {
		return e
	}
	return c.JSON(200, out)
}
func (h *OIDCHandler) DelegationProfileStatus(c echo.Context) error {
	if _, _, e := delegationAdmin(c); e != nil {
		return echo.ErrForbidden
	}
	c.Response().Header().Set("Cache-Control", "no-store")
	gate, e := h.delegationStore().CurrentGate(c.Request().Context())
	if e != nil {
		return c.JSON(200, map[string]any{"configured_gate_valid": false})
	}
	return c.JSON(200, map[string]any{"configured_gate_valid": true, "epoch": gate.Epoch, "not_before": gate.NotBefore, "authority_modes": []string{delegation.FreshParent}, "authorization_bases": []string{delegation.UserConsent}})
}
func (h *OIDCHandler) DelegationGrantStatus(c echo.Context) error {
	var out delegation.Grant
	e := h.delegationRun(c, func(t *delegation.Tx) error {
		cl, org, err := h.delegationSourceClient(c)
		if err != nil {
			return err
		}
		id, err := delegationID(c.Param("grant_id"))
		if err != nil {
			return err
		}
		var bid uuid.UUID
		if err = t.QueryRow(c.Request().Context(), `SELECT binding_id FROM identity.delegation_grants WHERE id=$1`, id).Scan(&bid); err != nil {
			return err
		}
		b, err := t.Binding(bid)
		if err != nil {
			return err
		}
		if org.ID != b.SourceOrg || cl.ClientID != b.Spec.SourceClient {
			return delegation.ErrDenied
		}
		if err = t.Live(b); err != nil {
			return err
		}
		out, err = t.Grant(id, b)
		if err != nil {
			return err
		}
		p, err := h.delegationParent(c, org, cl, c.FormValue("parent_token"))
		if err != nil {
			return err
		}
		if p.Subject != out.Subject || p.JKT != out.SourceJKT {
			return delegation.ErrDenied
		}
		if err = h.delegationParentLive(c, b, p); err != nil {
			return err
		}
		t.BoundCommit(p.ExpiresAt)
		return nil
	})
	if e != nil {
		return e
	}
	return c.JSON(200, out)
}
