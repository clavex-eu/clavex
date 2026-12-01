package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/clavex-eu/clavex/internal/federation"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"
)

// SwedenImportCredentials moves the exact current mounted keys inside the
// application. Neither certificate nor private key needs to cross the API.
func (h *OIDCHandler) SwedenImportCredentials(c echo.Context) error {
	p, err := h.swedenAdminProvider(c)
	if err != nil {
		return err
	}
	actor, err := h.swedenActor(c)
	if err != nil {
		return err
	}
	var req struct {
		ExpectedRevision int64 `json:"expected_revision"`
	}
	if err := swedenDecode(c, &req); err != nil {
		return err
	}
	var cfg swedenProviderConfig
	if json.Unmarshal(p.Configuration, &cfg) != nil || p.Revision != req.ExpectedRevision || p.Tombstoned || h.swedenConnect == nil ||
		cfg.SigningRef != swedenSigningRef || cfg.EncryptionRef != swedenEncryptionRef || cfg.NextSigningRef != "" || cfg.PreviousEncryptionRef != "" {
		return echo.ErrConflict
	}
	ctx := c.Request().Context()
	enc, err := federation.CredentialEncryptor(h.cfg.Auth.KeyEncryptionKey)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	legacy := h.swedenConnect
	sign := legacy.custody[cfg.SigningRef]
	decrypt := legacy.custody[cfg.EncryptionRef]
	if sign.cert == nil || decrypt.cert == nil || cfg.SigningFingerprint != certFingerprint(sign.cert.Raw) || cfg.EncryptionFingerprint != certFingerprint(decrypt.cert.Raw) {
		return echo.ErrConflict
	}
	signing, err := federation.SealCredential(enc, &p.OrgID, repository.SAMLRequestSigning, "imported", sign.key, sign.cert.Raw)
	if err != nil {
		return echo.ErrConflict
	}
	encryption, err := federation.SealCredential(enc, &p.OrgID, repository.SAMLDecryption, "imported", decrypt.key, decrypt.cert.Raw)
	if err != nil {
		return echo.ErrConflict
	}
	cfg.SigningRef, cfg.EncryptionRef = "managed:"+signing.ID.String(), "managed:"+encryption.ID.String()
	err = h.federationDB().Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := h.lockSwedenConfiguration(ctx, tx, p); err != nil {
			return err
		}
		for _, key := range []repository.FederationCredential{signing, encryption} {
			if err := h.federationKeys().InsertFederationCredential(ctx, key); err != nil {
				return err
			}
			if err := h.federationCredentialAudit(ctx, &p.OrgID, actor, key.ID, "imported"); err != nil {
				return err
			}
		}
		return h.commitSwedenCredentialConfig(ctx, tx, p, actor, cfg, "credentials.imported", nil, nil)
	})
	if err != nil {
		return swedenDBErr(err)
	}
	return h.SwedenProvider(c)
}

type swedenCredentialOperation struct {
	ExpectedRevision   int64                           `json:"expected_revision"`
	Purpose            repository.FederationKeyPurpose `json:"purpose"`
	CredentialID       uuid.UUID                       `json:"credential_id"`
	FederationAccepted bool                            `json:"federation_accepted"`
	OverlapSeconds     int                             `json:"overlap_seconds"`
}

func (h *OIDCHandler) SwedenRotateCredential(c echo.Context) error {
	p, err := h.swedenAdminProvider(c)
	if err != nil {
		return err
	}
	actor, err := h.swedenActor(c)
	if err != nil {
		return err
	}
	var req swedenCredentialOperation
	if err := swedenDecode(c, &req); err != nil {
		return err
	}
	var cfg swedenProviderConfig
	if json.Unmarshal(p.Configuration, &cfg) != nil || p.Tombstoned || req.ExpectedRevision != p.Revision {
		return echo.ErrConflict
	}
	if req.Purpose != repository.SAMLRequestSigning && req.Purpose != repository.SAMLDecryption || req.CredentialID == uuid.Nil {
		return echo.ErrBadRequest
	}
	action := c.Param("operation")
	if action != "stage" && action != "activate" {
		return echo.ErrNotFound
	}
	ctx := c.Request().Context()
	ref := "managed:" + req.CredentialID.String()
	replacement, err := h.swedenKey(ctx, p.OrgID, p.ID, ref, req.Purpose)
	if err != nil {
		return echo.ErrConflict
	}
	now := time.Now()
	fingerprint := certFingerprint(replacement.cert.Raw)
	active, activeFP, staged, previous, deadline := &cfg.SigningRef, &cfg.SigningFingerprint, &cfg.NextSigningRef, &cfg.PreviousSigningRef, &cfg.PreviousSigningRetireAt
	if req.Purpose == repository.SAMLDecryption {
		active, activeFP, staged, previous, deadline = &cfg.EncryptionRef, &cfg.EncryptionFingerprint, &cfg.NextEncryptionRef, &cfg.PreviousEncryptionRef, &cfg.PreviousEncryptionRetireAt
	}
	if *active == ref || *previous == ref && now.Before(*deadline) {
		return echo.ErrConflict
	}
	switch action {
	case "stage":
		*staged = ref
	case "activate":
		if *staged != ref || !req.FederationAccepted || req.OverlapSeconds < 0 || req.OverlapSeconds > 604800 {
			return echo.NewHTTPError(http.StatusConflict, "stage the replacement, confirm federation acceptance, and finish any existing overlap")
		}
		if *previous != "" && now.Before(*deadline) {
			if _, err := h.swedenKey(ctx, p.OrgID, p.ID, *previous, req.Purpose); !errors.Is(err, pgx.ErrNoRows) {
				return echo.NewHTTPError(http.StatusConflict, "finish or revoke the existing overlap before activating another replacement")
			}
		}
		if req.OverlapSeconds > 0 {
			old, err := h.swedenKey(ctx, p.OrgID, p.ID, *active, req.Purpose)
			if err != nil {
				return echo.ErrConflict
			}
			until := now.Add(time.Duration(req.OverlapSeconds) * time.Second)
			if until.After(old.cert.NotAfter) {
				return echo.ErrConflict
			}
			*previous, *deadline = *active, until
		} else {
			*previous, *deadline = "", time.Time{}
		}
		if req.Purpose == repository.SAMLRequestSigning {
			cfg.PreviousSigningFingerprint = ""
			if req.OverlapSeconds > 0 {
				cfg.PreviousSigningFingerprint = *activeFP
			}
		}
		*active, *activeFP, *staged = ref, fingerprint, ""
	}
	candidate, err := h.swedenCandidate(ctx, p.OrgID, p.ID, p.ClientID, cfg, p.Metadata, true)
	var prevFP *string
	var prevUntil *time.Time
	if err == nil {
		_, prevFP, prevUntil = swedenAuthorityKeys(candidate)
	} else if action != "stage" || !errors.Is(err, pgx.ErrNoRows) {
		return echo.NewHTTPError(http.StatusConflict, "candidate federation credential configuration is unavailable")
	}
	err = h.federationDB().Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := h.lockSwedenConfiguration(ctx, tx, p); err != nil {
			return err
		}
		ok, err := repository.LockFederationCredential(ctx, tx, p.OrgID, p.ID, req.CredentialID, req.Purpose, fingerprint)
		if err != nil {
			return err
		}
		if !ok {
			return echo.ErrConflict
		}
		return h.commitSwedenCredentialConfig(ctx, tx, p, actor, cfg, "credential."+action, prevFP, prevUntil)
	})
	if err != nil {
		return swedenDBErr(err)
	}
	return h.SwedenProvider(c)
}

func (h *OIDCHandler) SwedenEncryptionPreview(c echo.Context) error {
	p, err := h.swedenAdminProvider(c)
	if err != nil {
		return err
	}
	var cfg swedenProviderConfig
	if json.Unmarshal(p.Configuration, &cfg) != nil || p.Tombstoned || cfg.NextEncryptionRef == "" {
		return echo.ErrNotFound
	}
	ctx := c.Request().Context()
	key, err := h.swedenKey(ctx, p.OrgID, p.ID, cfg.NextEncryptionRef, repository.SAMLDecryption)
	if err != nil {
		return echo.ErrConflict
	}
	cfg.EncryptionRef, cfg.EncryptionFingerprint = cfg.NextEncryptionRef, certFingerprint(key.cert.Raw)
	cfg.NextEncryptionRef = ""
	cfg.PreviousEncryptionRef, cfg.PreviousEncryptionRetireAt = "", time.Time{}
	r, err := h.swedenCandidate(ctx, p.OrgID, p.ID, p.ClientID, cfg, p.Metadata, true)
	if err != nil {
		return echo.ErrConflict
	}
	xml, err := r.sp.Metadata(cfg.UI, swedenMetadataUntil(r.sp, 24*time.Hour))
	if err != nil {
		return echo.ErrConflict
	}
	c.Response().Header().Set("Cache-Control", "no-store")
	return c.Blob(http.StatusOK, "application/samlmetadata+xml", xml)
}

func (h *OIDCHandler) lockSwedenConfiguration(ctx context.Context, tx pgx.Tx, p *repository.FederationProvider) error {
	var revision int64
	err := tx.QueryRow(ctx, `SELECT revision FROM federation_providers WHERE id=$1 AND org_id=$2 AND NOT tombstoned FOR UPDATE`, p.ID, p.OrgID).Scan(&revision)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && revision != p.Revision {
		return echo.ErrConflict
	}
	return err
}

func (h *OIDCHandler) commitSwedenCredentialConfig(ctx context.Context, tx pgx.Tx, p *repository.FederationProvider, actor uuid.UUID, cfg swedenProviderConfig, action string, previousFP *string, previousUntil *time.Time) error {
	data, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE federation_providers SET configuration=$2,revision=revision+1,
		previous_encryption_fingerprint=CASE WHEN $5='credential.stage' THEN previous_encryption_fingerprint ELSE $3 END,
		previous_encryption_until=CASE WHEN $5='credential.stage' THEN previous_encryption_until ELSE $4 END
		WHERE id=$1`, p.ID, data, previousFP, previousUntil, action)
	if err != nil {
		return err
	}
	return h.federationDB().Audit(ctx, p.OrgID, actor, p.ID, action)
}
