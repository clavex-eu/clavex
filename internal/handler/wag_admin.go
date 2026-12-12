package handler

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/oidc"
	"github.com/clavex-eu/clavex/internal/policy/workload"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/safehttp"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/labstack/echo/v4"
)

type wagRegistrationRequest struct {
	WAGPolicy  *models.WAGPolicy `json:"wag_policy"`
	WAGEnabled *bool             `json:"wag_enabled"`
}

type wagUpdateRequest struct {
	wagRegistrationRequest
	ExpectedRevision int64           `json:"expected_revision"`
	JWKS             json.RawMessage `json:"jwks,omitempty"`
	JWKSURI          string          `json:"jwks_uri,omitempty"`
}

func (h *JWTBearerTrustedIssuerHandler) UpdateWAG(c echo.Context) error {
	org, err := uuidParam(c, "org_id")
	if err != nil {
		return err
	}
	id, err := uuidParam(c, "issuer_id")
	if err != nil {
		return err
	}
	var req wagUpdateRequest
	if err := c.Bind(&req); err != nil || req.ExpectedRevision <= 0 || req.WAGEnabled == nil {
		return echo.ErrBadRequest
	}
	ctx := c.Request().Context()
	current, err := h.repo.WAGRegistration(ctx, org, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return echo.ErrNotFound
	}
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	if current.WAGRevision == nil || *current.WAGRevision != req.ExpectedRevision {
		return echo.ErrConflict
	}
	retainingSnapshot := len(req.JWKS) == 0 && req.JWKSURI == "" && current.JWKS != nil
	if retainingSnapshot {
		req.JWKS = *current.JWKS
	}
	reg, err := prepareWAGRegistration(ctx, current.Issuer, req.wagRegistrationRequest, req.JWKS, req.JWKSURI)
	if err != nil {
		return err
	}
	if retainingSnapshot {
		reg.JWKSURI = current.JWKSURI
	}
	updated, err := h.repo.UpdateWAG(ctx, org, id, req.ExpectedRevision, reg)
	if errors.Is(err, pgx.ErrNoRows) {
		return echo.ErrConflict
	}
	if err != nil {
		return wagRegistrationError(err)
	}
	return c.JSON(http.StatusOK, updated)
}

func prepareWAGRegistration(ctx context.Context, issuer string, req wagRegistrationRequest, keys json.RawMessage, uri string) (repository.WAGRegistration, error) {
	if err := workload.ValidateWAGPolicy(issuer, req.WAGPolicy); err != nil {
		return repository.WAGRegistration{}, echo.NewHTTPError(http.StatusBadRequest, err.Error())
	}
	if (len(keys) == 0) == (uri == "") {
		return repository.WAGRegistration{}, echo.NewHTTPError(http.StatusBadRequest, "supply exactly one JWKS or JWKS URL")
	}
	reg := repository.WAGRegistration{Policy: req.WAGPolicy, Enabled: req.WAGEnabled != nil && *req.WAGEnabled}
	if uri != "" {
		var err error
		keys, err = fetchWAGJWKS(ctx, issuer, uri)
		if err != nil {
			return repository.WAGRegistration{}, echo.NewHTTPError(http.StatusBadRequest, "registered HTTPS workload JWKS is unavailable")
		}
		reg.JWKSURI = &uri
	}
	if len(keys) > 64*1024 {
		return repository.WAGRegistration{}, echo.NewHTTPError(http.StatusBadRequest, "workload JWKS exceeds the accepted size")
	}
	if _, err := oidc.WAGJWKS(keys); err != nil {
		return repository.WAGRegistration{}, echo.NewHTTPError(http.StatusBadRequest, err.Error())
	}
	reg.JWKS = keys
	return reg, nil
}

func fetchWAGJWKS(ctx context.Context, issuer, uri string) (json.RawMessage, error) {
	if !workload.WAGHTTPSIdentifier(uri) {
		return nil, errors.New("invalid HTTPS JWKS URL")
	}
	origin, err := url.Parse(issuer)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(origin.Host, req.URL.Host) {
		return nil, errors.New("workload JWKS origin must match the issuer")
	}
	client := safehttp.Client(5*time.Second, false)
	defer client.CloseIdleConnections()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("registered workload JWKS rejected")
	}
	return io.ReadAll(io.LimitReader(resp.Body, 64*1024+1))
}

func wagRegistrationError(err error) error {
	var failure *pgconn.PgError
	if errors.As(err, &failure) {
		switch failure.Code {
		case "23505":
			return echo.NewHTTPError(http.StatusConflict, "issuer already registered with an incompatible profile")
		case "23514":
			return echo.NewHTTPError(http.StatusConflict, "workload registration limit or policy violated")
		}
	}
	return echo.ErrServiceUnavailable
}
