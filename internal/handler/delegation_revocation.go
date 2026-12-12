package handler

import (
	"errors"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"
)

// One verified SQL record supplies tenant, client, subject and the mutation ID.
// Unknown/foreign tokens have no cache, event or source-family effects.
func (h *OIDCHandler) revokeClientRefresh(c echo.Context, client *models.OIDCClient, raw string) (string, bool, error) {
	ctx := c.Request().Context()
	rt, err := h.tokens.GetByHash(ctx, oidc.HashToken(raw))
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, echo.ErrServiceUnavailable
	}
	if rt.OrgID != client.OrgID || rt.ClientID != client.ClientID || rt.CreatedAt.Before(client.CreatedAt) {
		return "", false, nil
	}
	if (rt.DpopJKT != "" || rt.MTLSX5TS256 != "" || rt.AttestationJKT != "") && !authenticatedRevocationMethod(client) {
		return "", false, nil
	}
	if err = h.tokens.RevokeByID(ctx, rt.ID); err != nil {
		return "", false, echo.ErrServiceUnavailable
	}
	sub := ""
	if rt.UserID != nil {
		sub = rt.UserID.String()
	}
	return sub, true, nil
}
