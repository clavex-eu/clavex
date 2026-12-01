package handler

import (
	"net/http"
	"strconv"

	"github.com/clavex-eu/clavex/internal/delegation"
	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
)

func (h *OIDCHandler) DelegationBindingCreate(c echo.Context) error {
	if middleware.IsMachineManagement(c) {
		return h.denyMachineDelegationAdministration(c)
	}
	if !middleware.IsHumanManagement(c) {
		return echo.ErrForbidden
	}
	org, actor, e := delegationAdmin(c)
	if e != nil {
		return echo.ErrForbidden
	}
	var req struct {
		TrustID uuid.UUID       `json:"trust_id"`
		Spec    delegation.Spec `json:"spec"`
	}
	if e = delegationJSON(c, &req); e != nil {
		return echo.ErrBadRequest
	}
	var b delegation.Binding
	e = h.delegationRun(c, func(t *delegation.Tx) error {
		var err error
		b, err = t.CreateBinding(org, req.TrustID, req.Spec, actor)
		return err
	})
	if e != nil {
		return e
	}
	c.Response().Header().Set("ETag", strconv.Quote(strconv.Itoa(b.Version)))
	return c.JSON(http.StatusCreated, b)
}
func (h *OIDCHandler) DelegationBindingChange(c echo.Context) error {
	if middleware.IsMachineManagement(c) {
		return h.denyMachineDelegationAdministration(c)
	}
	if !middleware.IsHumanManagement(c) {
		return echo.ErrForbidden
	}
	org, actor, e := delegationAdmin(c)
	if e != nil {
		return echo.ErrForbidden
	}
	id, e := delegationID(c.Param("binding_id"))
	if e != nil {
		return echo.ErrBadRequest
	}
	tag := c.Request().Header.Get("If-Match")
	v, e := strconv.Unquote(tag)
	if e != nil {
		return echo.NewHTTPError(http.StatusPreconditionRequired, "If-Match required")
	}
	version, e := strconv.Atoi(v)
	if e != nil {
		return echo.ErrBadRequest
	}
	action := c.Param("action")
	var spec *delegation.Spec
	if action == "update" || action == "reactivate" {
		spec = &delegation.Spec{}
		if e = delegationJSON(c, spec); e != nil {
			return echo.ErrBadRequest
		}
	}
	var b delegation.Binding
	e = h.delegationRun(c, func(t *delegation.Tx) error {
		var err error
		b, err = t.Change(org, id, version, action, actor, spec)
		return err
	})
	if e != nil {
		return e
	}
	c.Response().Header().Set("ETag", strconv.Quote(strconv.Itoa(b.Version)))
	return c.JSON(http.StatusOK, b)
}

// No approved machine P policy exists. Attribution alone grants no authority.
func (h *OIDCHandler) denyMachineDelegationAdministration(c echo.Context) error {
	pin, err := delegation.ReadGate(h.cfg.Auth.DelegationGateFile)
	if err != nil || h.pool == nil {
		return echo.ErrServiceUnavailable
	}
	requestID := uuid.NewString()
	envelope := middleware.ManagementAudit(c, requestID)
	if envelope == nil {
		return echo.ErrForbidden
	}
	envelope["decision"] = map[string]any{"operation": "delegation.binding.mutate", "allowed": false, "reason": "machine_p_approval_policy_blocked"}
	_, err = h.pool.Exec(c.Request().Context(), `SELECT identity.delegation_record_denial($1,$2,$3)`, pin.InstallationID, requestID, map[string]any{
		"authentication_v1": envelope,
		"reason":            "machine_p_approval_policy_blocked", "principal_kind": "api_key", "authenticated_owner": middleware.ManagementActor(c),
	})
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	c.Response().Header().Set(echo.HeaderXRequestID, requestID)
	return echo.NewHTTPError(http.StatusForbidden, "machine_p_approval_policy_blocked")
}
