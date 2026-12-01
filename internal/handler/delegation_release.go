package handler

import (
	"context"
	"github.com/clavex-eu/clavex/internal/delegation"
	"github.com/labstack/echo/v4"
	"net/http"
	"time"
)

// This is a suppression check and a durable observation, NOT an atomic
// SQL/network release fence. CLOSE can still race the HTTP write. Quarantine
// confirmation therefore requires verified stop-world/drain; Q_release is not
// inferred from an empty pending list or from Write returning nil.
func (h *OIDCHandler) delegationRespond(c echo.Context, output any) error {
	if h.delegationRelease == nil {
		return echo.ErrServiceUnavailable
	}
	id, ok := c.Get("delegation_operation_id").(string)
	if !ok {
		return echo.ErrServiceUnavailable
	}
	old, ok := c.Get("delegation_sql_gate").(delegation.Gate)
	if !ok {
		return echo.ErrServiceUnavailable
	}
	finish, admissionErr := h.delegationRelease.Begin()
	if admissionErr == nil {
		defer finish()
	}
	current, err := h.delegationStore().CurrentGate(c.Request().Context())
	state := "SUPPRESSED"
	if admissionErr == nil && err == nil && current.InstallationID == old.InstallationID && current.Epoch == old.Epoch && current.Lineage == old.Lineage {
		err = c.JSON(http.StatusOK, output)
		state = "ATTEMPT_COMPLETE"
		if err != nil {
			state = "UNKNOWN"
		}
	} else {
		err = echo.ErrServiceUnavailable
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, recordErr := h.pool.Exec(ctx, `SELECT identity.delegation_release($1,$2)`, id, state)
	// Never retry the response or turn a historical record into a fresh token.
	if recordErr != nil && !c.Response().Committed {
		return echo.ErrServiceUnavailable
	}
	return err
}

// DrainDelegationRelease closes local write admission before graceful shutdown.
// Success is local only, never proof that another process cannot still write.
func (h *OIDCHandler) DrainDelegationRelease(ctx context.Context) error {
	if h.delegationRelease == nil {
		return delegation.ErrDenied
	}
	return h.delegationRelease.Drain(ctx)
}

func (h *OIDCHandler) DelegationReleaseSnapshot() delegation.ReleaseSnapshot {
	if h.delegationRelease == nil {
		return delegation.ReleaseSnapshot{Draining: true}
	}
	return h.delegationRelease.Snapshot()
}
