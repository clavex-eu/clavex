package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"

	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/federation"
	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
)

type OpenIDFederationAdmin struct {
	keys      *repository.SigningKeyRepository
	repo      *repository.FederationRepository
	bootstrap config.FederationConfig
}

func NewOpenIDFederationAdmin(pool *pgxpool.Pool, bootstrap config.FederationConfig) *OpenIDFederationAdmin {
	return &OpenIDFederationAdmin{repo: repository.NewFederationRepository(pool), keys: repository.NewSigningKeyRepository(pool), bootstrap: bootstrap}
}

func (h *OpenIDFederationAdmin) Authority(platform bool, write bool) echo.HandlerFunc {
	return func(c echo.Context) error {
		orgID := uuid.Nil
		if !platform {
			var err error
			orgID, err = fedUUIDParam(c, "org_id")
			if err != nil {
				return err
			}
			if orgID == uuid.Nil {
				return echo.ErrBadRequest
			}
		}
		ctx := c.Request().Context()
		current, err := h.repo.ReadOpenIDAuthority(ctx, orgID)
		if err != nil {
			return echo.ErrServiceUnavailable
		}
		if !write {
			bootstrap := federation.LegacyAuthority(h.bootstrap)
			shared := bootstrap.Anchors
			if len(current.Platform) != 0 {
				var settings federation.AuthoritySettings
				if err := json.Unmarshal(current.Platform, &settings); err != nil {
					return echo.ErrServiceUnavailable
				}
				shared = settings.Anchors
			}
			if !platform {
				bootstrap.Anchors = nil
				for _, anchor := range shared {
					bootstrap.SharedAnchors = append(bootstrap.SharedAnchors, anchor.EntityID)
				}
				if len(current.Platform) != 0 {
					if err := json.Unmarshal(current.Platform, &bootstrap); err != nil {
						return echo.ErrServiceUnavailable
					}
					bootstrap.Anchors = nil
					bootstrap.SigningCredentialID = nil
				}
			}
			c.Response().Header().Set("Cache-Control", "no-store")
			return c.JSON(http.StatusOK, map[string]any{"authority": current, "bootstrap_preview": bootstrap, "shared_anchors": shared})
		}
		var req struct {
			PlatformRevision *int64          `json:"platform_revision"`
			TenantRevision   *int64          `json:"tenant_revision"`
			Settings         json.RawMessage `json:"settings"`
			ImportBootstrap  bool            `json:"import_bootstrap"`
		}
		c.Request().Body = http.MaxBytesReader(c.Response(), c.Request().Body, 64*1024)
		if err := c.Bind(&req); err != nil || req.PlatformRevision == nil || req.TenantRevision == nil {
			return echo.NewHTTPError(http.StatusBadRequest, "both expected revisions are required")
		}
		if req.ImportBootstrap {
			if !platform || current.PlatformRevision != 0 || len(req.Settings) != 0 {
				return echo.ErrConflict
			}
			req.Settings, err = json.Marshal(federation.LegacyAuthority(h.bootstrap))
			if err != nil {
				return echo.ErrInternalServerError
			}
		} else if platform && current.PlatformRevision == 0 {
			return echo.NewHTTPError(http.StatusConflict, "import the existing platform settings before editing")
		} else if !platform && current.PlatformRevision == 0 {
			return echo.NewHTTPError(http.StatusConflict, "platform authority has not been imported")
		}
		settings, err := federation.ParseAuthoritySettings(req.Settings, platform)
		if err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, err.Error())
		}
		if platform && len(current.Platform) != 0 {
			previous, err := federation.ParseAuthoritySettings(current.Platform, true)
			if err != nil {
				return echo.ErrServiceUnavailable
			}
			for _, anchor := range previous.Anchors {
				if !slices.ContainsFunc(settings.Anchors, func(candidate federation.AnchorConfig) bool { return candidate.EntityID == anchor.EntityID }) {
					return echo.NewHTTPError(http.StatusBadRequest, "disable platform anchors to retain their revocation record")
				}
			}
		}
		if settings.Wallet != nil {
			candidate := current
			candidate.Tenant = req.Settings
			view, err := federation.EffectiveAuthority(candidate, h.bootstrap, "", false)
			if err != nil || !view.Config.Enabled || !slices.Contains(view.Config.TrustAnchors, settings.Wallet.Anchor) {
				return echo.NewHTTPError(http.StatusUnprocessableEntity, "select an enabled, trusted organization anchor for Wallet Federation")
			}
			for _, raw := range settings.Wallet.VerifierQueries {
				var dcql map[string]any
				if json.Unmarshal(raw, &dcql) != nil || !walletDCQLSupported(dcql) {
					return echo.NewHTTPError(http.StatusBadRequest, "Wallet Federation draft-06 requires bounded SD-JWT DCQL queries")
				}
			}
		}
		if settings.SigningCredentialID != nil {
			var owner *uuid.UUID
			if !platform {
				owner = &orgID
			}
			if owner != nil {
				ended, err := h.repo.OpenIDPublicationKeyEnded(ctx, orgID, *settings.SigningCredentialID)
				if err != nil {
					return echo.ErrServiceUnavailable
				}
				if ended {
					return echo.NewHTTPError(http.StatusUnprocessableEntity, "Historical federation keys cannot be reassigned")
				}
			}
			if _, err := h.keys.ResolveOpenIDFederationSigner(ctx, owner, *settings.SigningCredentialID); err != nil {
				return echo.NewHTTPError(http.StatusUnprocessableEntity, "signing credential unavailable for this owner and purpose")
			}
		}
		expected := repository.OpenIDFederationAuthority{PlatformRevision: *req.PlatformRevision, TenantRevision: *req.TenantRevision}
		result, err := h.repo.UpdateOpenIDAuthority(ctx, orgID, expected, req.Settings, middleware.ManagementActor(c))
		if errors.Is(err, repository.ErrOpenIDFederationRevision) {
			return echo.ErrConflict
		}
		if err != nil {
			c.Logger().Errorf("OpenID Federation authority update: %v", err)
			return echo.ErrServiceUnavailable
		}
		return c.JSON(http.StatusOK, result)
	}
}
