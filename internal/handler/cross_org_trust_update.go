package handler

import (
	"encoding/json"
	"errors"
	"github.com/clavex-eu/clavex/internal/middleware"
	"io"
	"net/http"
	"strconv"

	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"
)

func trustRevision(c echo.Context) (int64, error) {
	if c.Request().Header.Get("If-Match") == "" {
		return 0, echo.NewHTTPError(http.StatusPreconditionRequired, "If-Match required")
	}
	value, e := strconv.Unquote(c.Request().Header.Get("If-Match"))
	if e != nil {
		return 0, echo.ErrBadRequest
	}
	rev, e := strconv.ParseInt(value, 10, 64)
	if e != nil || rev < 1 {
		return 0, echo.ErrBadRequest
	}
	return rev, nil
}
func (h *CrossOrgTrustHandler) Get(c echo.Context) error {
	org, e := uuidParam(c, "org_id")
	if e != nil {
		return e
	}
	id, e := uuid.Parse(c.Param("trust_id"))
	if e != nil {
		return echo.ErrBadRequest
	}
	t, e := h.repo.GetByID(c.Request().Context(), id, org)
	if errors.Is(e, pgx.ErrNoRows) {
		return echo.ErrNotFound
	}
	if e != nil {
		return echo.ErrServiceUnavailable
	}
	target, lookupErr := h.orgs.GetByID(c.Request().Context(), t.TargetOrgID)
	if lookupErr != nil {
		return echo.ErrServiceUnavailable
	}
	t.TargetOrgSlug = target.Slug
	c.Response().Header().Set("ETag", strconv.Quote(strconv.FormatInt(t.Revision, 10)))
	return c.JSON(200, t)
}
func (h *CrossOrgTrustHandler) Update(c echo.Context) error {
	org, e := uuidParam(c, "org_id")
	if e != nil {
		return e
	}
	claims := middleware.GetClaims(c)
	if claims == nil || !claims.IsAdmin || claims.IsSuperAdmin || claims.OrgID != org.String() || claims.Subject == "" {
		return echo.ErrForbidden
	}
	actor := claims.Subject
	id, e := uuid.Parse(c.Param("trust_id"))
	if e != nil {
		return echo.ErrBadRequest
	}
	revision, e := trustRevision(c)
	if e != nil {
		return e
	}
	var fields map[string]json.RawMessage
	decoder := json.NewDecoder(http.MaxBytesReader(c.Response().Writer, c.Request().Body, 16<<10))
	if e = decoder.Decode(&fields); e != nil {
		return echo.ErrBadRequest
	}
	if err := decoder.Decode(new(json.RawMessage)); !errors.Is(err, io.EOF) {
		return echo.ErrBadRequest
	}
	for _, name := range []string{"allowed_client_ids", "allowed_scopes", "max_token_ttl", "require_mfa", "is_active"} {
		if _, ok := fields[name]; !ok {
			return echo.NewHTTPError(400, "full trust policy required")
		}
	}
	for name := range fields {
		switch name {
		case "allowed_client_ids", "allowed_scopes", "max_token_ttl", "require_mfa", "is_active":
		default:
			return echo.ErrBadRequest
		}
	}
	if string(fields["require_mfa"]) == "null" || string(fields["is_active"]) == "null" {
		return echo.ErrBadRequest
	}
	data, err := json.Marshal(fields)
	if err != nil {
		return echo.ErrBadRequest
	}
	var p repository.UpdateCrossOrgTrustParams
	if e = json.Unmarshal(data, &p); e != nil {
		return echo.ErrBadRequest
	}
	out, e := h.repo.Update(c.Request().Context(), id, org, revision, p, actor)
	switch {
	case errors.Is(e, repository.ErrTrustRevision):
		return echo.NewHTTPError(412, "trust revision conflict")
	case errors.Is(e, repository.ErrTrustPolicy):
		return echo.ErrBadRequest
	case errors.Is(e, pgx.ErrNoRows):
		return echo.ErrNotFound
	case e != nil:
		return echo.ErrServiceUnavailable
	}
	c.Response().Header().Set("ETag", strconv.Quote(strconv.FormatInt(out.Revision, 10)))
	return c.JSON(200, out)
}
