package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/clavex-eu/clavex/internal/federation"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"
)

func federationOwner(c echo.Context) (*uuid.UUID, error) {
	if c.Param("org_id") == "" {
		return nil, nil
	}
	id, err := swedenAdminOrg(c)
	return &id, err
}

func (h *OIDCHandler) federationKeys() *repository.SigningKeyRepository {
	return repository.NewSigningKeyRepository(h.pool)
}

func (h *OIDCHandler) ListFederationCredentials(c echo.Context) error {
	owner, err := federationOwner(c)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(c.Request().Context(), 2*time.Second)
	defer cancel()
	keys, err := h.federationKeys().ListFederationCredentials(ctx, owner, nil)
	if err != nil {
		return swedenDBErr(err)
	}
	return c.JSON(http.StatusOK, keys)
}

func (h *OIDCHandler) CreateFederationCredential(c echo.Context) error {
	owner, err := federationOwner(c)
	if err != nil {
		return err
	}
	actor, err := h.swedenActor(c)
	if err != nil {
		return err
	}
	var req struct {
		Purpose     repository.FederationKeyPurpose `json:"purpose"`
		Certificate []byte                          `json:"certificate_der"`
		Encrypted   []byte                          `json:"encrypted_pkcs8"`
	}
	if err := swedenDecode(c, &req); err != nil {
		return err
	}
	if req.Purpose == repository.SPIDPlatformCredential {
		return echo.NewHTTPError(http.StatusUnprocessableEntity, "import the existing credential from the SPID platform registration")
	}
	if req.Purpose == repository.BundIDLegacyPair {
		return echo.NewHTTPError(http.StatusUnprocessableEntity, "import the existing credential from its BundID SAML registration")
	}

	enc, err := federation.CredentialEncryptor(h.cfg.Auth.KeyEncryptionKey)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	var key repository.FederationCredential
	switch {
	case len(req.Certificate) == 0 && len(req.Encrypted) == 0:
		key, err = federation.GenerateCredential(enc, owner, req.Purpose)
	case len(req.Certificate) > 0 && len(req.Encrypted) > 0:
		priv, cert, openErr := federation.OpenCredential(enc, repository.FederationCredential{
			Purpose: req.Purpose, Certificate: req.Certificate, EncryptedKey: req.Encrypted,
		})
		if openErr != nil {
			return echo.NewHTTPError(http.StatusUnprocessableEntity, "encrypted credential material does not match its certificate or purpose")
		}
		key, err = federation.SealCredential(enc, owner, req.Purpose, "imported", priv, cert.Raw)
	default:
		return echo.ErrBadRequest
	}
	if err != nil {
		return echo.NewHTTPError(http.StatusUnprocessableEntity, "credential could not be created")
	}
	err = h.federationDB().Transaction(c.Request().Context(), func(ctx context.Context, _ pgx.Tx) error {
		if err := h.federationKeys().InsertFederationCredential(ctx, key); err != nil {
			return err
		}
		return h.federationCredentialAudit(ctx, owner, actor, key.ID, "created")
	})
	if err != nil {
		return swedenDBErr(err)
	}
	return c.JSON(http.StatusCreated, key)
}

func (h *OIDCHandler) federationCredentialAudit(ctx context.Context, owner *uuid.UUID, actor, id uuid.UUID, action string) error {
	kind, resource := "federation_credential", id.String()
	return repository.NewAuditRepository(h.pool).Record(ctx, &models.AuditLog{OrgID: owner, UserID: &actor,
		Action: "federation.credential." + action, ResourceType: &kind, ResourceID: &resource, Status: "success"})
}

func (h *OIDCHandler) TransitionFederationCredential(c echo.Context) error {
	owner, err := federationOwner(c)
	if err != nil {
		return err
	}
	actor, err := h.swedenActor(c)
	if err != nil {
		return err
	}
	id, err := uuid.Parse(c.Param("credential_id"))
	if err != nil {
		return echo.ErrBadRequest
	}
	var req struct {
		State  string `json:"state"`
		Reason string `json:"reason,omitempty"`
	}
	if err := swedenDecode(c, &req); err != nil {
		return err
	}
	if req.State != "revoked" && req.State != "retired" || req.Reason != "" && (req.Reason != "compromised" || req.State != "revoked") {
		return echo.ErrBadRequest
	}
	err = h.federationDB().Transaction(c.Request().Context(), func(ctx context.Context, tx pgx.Tx) error {
		// Optional overlap and staged key removal must invalidate matching
		// in-flight requests, even if the current keys are still usable.
		// Keep the same provider-then-credential ordering as issuance.
		if _, err := tx.Exec(ctx, `UPDATE federation_providers p SET revision=revision+1,security_epoch=security_epoch+1
			WHERE ($1::uuid IS NULL OR p.org_id=$1) AND EXISTS (
			  SELECT 1 FROM signing_keys k WHERE k.id=$2 AND k.org_id IS NOT DISTINCT FROM $1)
			  AND EXISTS (SELECT 1 FROM jsonb_each_text(p.configuration) v
			  WHERE v.key IN ('signing_ref','encryption_ref','previous_signing_ref','previous_encryption_ref','next_signing_ref','next_encryption_ref')
			  AND v.value='managed:'||$2::uuid::text)`, owner, id); err != nil {
			return err
		}
		if err := h.federationKeys().TransitionFederationCredential(ctx, owner, id, req.State, req.Reason); err != nil {
			return err
		}
		action := req.State
		if req.Reason == "compromised" {
			action = "revoked_compromised"
		}
		return h.federationCredentialAudit(ctx, owner, actor, id, action)
	})
	if err != nil {
		return swedenDBErr(err)
	}
	return c.NoContent(http.StatusNoContent)
}

func (h *OIDCHandler) SetFederationCredentialGrant(c echo.Context) error {
	actor, err := h.swedenActor(c)
	if err != nil {
		return err
	}
	id, err := uuid.Parse(c.Param("credential_id"))
	if err != nil {
		return echo.ErrBadRequest
	}
	var req struct {
		ProviderID uuid.UUID `json:"provider_id"`
		Allowed    *bool     `json:"allowed"`
	}
	if err := swedenDecode(c, &req); err != nil {
		return err
	}
	if req.ProviderID == uuid.Nil || req.Allowed == nil {
		return echo.ErrBadRequest
	}
	err = h.federationDB().Transaction(c.Request().Context(), func(ctx context.Context, tx pgx.Tx) error {
		var org uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT org_id FROM federation_providers WHERE id=$1 AND NOT tombstoned FOR UPDATE`, req.ProviderID).Scan(&org); err != nil {
			return err
		}
		var valid bool
		if err := tx.QueryRow(ctx, `SELECT federation_state='ready' AND certificate_not_after>clock_timestamp() FROM signing_keys
			WHERE id=$1 AND org_id IS NULL AND federation_state IS NOT NULL AND key_use<>$2 FOR SHARE`, id, repository.SPIDPlatformCredential).Scan(&valid); err != nil {
			return err
		}
		if *req.Allowed {
			if !valid {
				return echo.ErrConflict
			}
			if _, err := tx.Exec(ctx, `INSERT INTO federation_credential_grants VALUES($1,$2) ON CONFLICT DO NOTHING`, id, req.ProviderID); err != nil {
				return err
			}
		} else {
			if _, err := tx.Exec(ctx, `DELETE FROM federation_credential_grants WHERE credential_id=$1 AND provider_id=$2`, id, req.ProviderID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE federation_providers SET security_epoch=security_epoch+1,revision=revision+1 WHERE id=$1`, req.ProviderID); err != nil {
				return err
			}
		}
		action := "grant.removed"
		if *req.Allowed {
			action = "grant.created"
		}
		return h.federationCredentialAudit(ctx, &org, actor, id, action)
	})
	if err != nil {
		return swedenDBErr(err)
	}
	return c.NoContent(http.StatusNoContent)
}

func (h *OIDCHandler) FederationCredentialAudit(c echo.Context) error {
	owner, err := federationOwner(c)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(c.Request().Context(), 2*time.Second)
	defer cancel()
	var raw json.RawMessage
	err = h.pool.QueryRow(ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(e)),'[]') FROM (
		SELECT resource_id,action,created_at FROM audit.audit_logs
		WHERE org_id IS NOT DISTINCT FROM $1::uuid AND resource_type='federation_credential'
		ORDER BY created_at DESC LIMIT 50) e`, owner).Scan(&raw)
	if err != nil {
		return swedenDBErr(err)
	}
	return c.JSON(http.StatusOK, raw)
}
