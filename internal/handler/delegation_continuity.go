package handler

import (
	"github.com/clavex-eu/clavex/internal/delegation"
	"github.com/labstack/echo/v4"
	"strings"
)

// A pinned process incarnation and retained marker detect restart, failover and
// whole-store loss. They cannot attest arbitrary selective key rollback; such
// operations require governed stop-world recovery, even if Redis answers PING.
func (h *OIDCHandler) delegationRedisContinuity(c echo.Context, g delegation.Gate) error {
	if h.rdb == nil {
		return delegation.ErrDenied
	}
	info, err := h.rdb.Info(c.Request().Context(), "server").Result()
	if err != nil {
		return err
	}
	run := ""
	for _, line := range strings.Split(info, "\n") {
		if strings.HasPrefix(line, "run_id:") {
			run = strings.TrimSpace(strings.TrimPrefix(line, "run_id:"))
		}
	}
	expected, _, ok := strings.Cut(g.RedisMarker, ":")
	if !ok || run == "" || expected != run {
		return delegation.ErrDenied
	}
	marker, err := h.rdb.Get(c.Request().Context(), "delegation:continuity:"+g.InstallationID.String()).Result()
	if err != nil {
		return err
	}
	if marker != g.RedisMarker {
		return delegation.ErrDenied
	}
	return nil
}
