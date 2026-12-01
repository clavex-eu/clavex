package handler

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"time"

	"github.com/clavex-eu/clavex/internal/bundidsaml"
	"github.com/clavex-eu/clavex/internal/federation"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"
)

func (h *BundIDSAMLHandler) spMaterial(ctx context.Context, cfg *models.BundIDSAMLConfig) (*x509.Certificate, *rsa.PrivateKey, error) {
	if cfg.SpCertPem == nil {
		return nil, nil, echo.ErrPreconditionFailed
	}
	if cfg.ManagedCredentialID == nil {
		if cfg.SpKeyPem == nil {
			return nil, nil, echo.ErrPreconditionFailed
		}
		return bundidsaml.ParseCertAndKey(*cfg.SpCertPem, *cfg.SpKeyPem)
	}
	cert, err := eidasCertificate(*cfg.SpCertPem)
	if err != nil || h.identities == nil {
		return nil, nil, echo.ErrServiceUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	record, err := h.identities.federationKeys().ResolveFederationCredential(ctx, cfg.OrgID,
		uuid.Nil, *cfg.ManagedCredentialID, repository.BundIDLegacyPair)
	if err != nil || record.OrgID == nil || *record.OrgID != cfg.OrgID || record.Fingerprint != certFingerprint(cert.Raw) {
		return nil, nil, echo.ErrServiceUnavailable
	}
	enc, err := federation.CredentialEncryptor(h.identities.cfg.Auth.KeyEncryptionKey)
	if err != nil {
		return nil, nil, echo.ErrServiceUnavailable
	}
	key, managedCert, err := federation.OpenCredential(enc, record)
	if err != nil || certFingerprint(managedCert.Raw) != certFingerprint(cert.Raw) {
		return nil, nil, echo.ErrServiceUnavailable
	}
	return managedCert, key, nil
}

func (h *BundIDSAMLHandler) ImportCredential(c echo.Context) error {
	if h.identities == nil {
		return echo.ErrServiceUnavailable
	}
	org, err := swedenAdminOrg(c)
	if err != nil {
		return err
	}
	actor, err := h.identities.swedenActor(c)
	if err != nil {
		return err
	}
	var req struct {
		ExpectedUpdatedAt time.Time `json:"expected_updated_at"`
	}
	if err := swedenDecode(c, &req); err != nil {
		return err
	}
	ctx := c.Request().Context()
	cfg, err := h.repo.GetConfig(ctx, org)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	if cfg == nil {
		return echo.ErrNotFound
	}
	if cfg.ManagedCredentialID != nil || !cfg.UpdatedAt.Equal(req.ExpectedUpdatedAt) {
		return echo.ErrConflict
	}
	cert, key, err := h.spMaterial(ctx, cfg)
	if err != nil {
		return echo.ErrConflict
	}
	enc, err := federation.CredentialEncryptor(h.identities.cfg.Auth.KeyEncryptionKey)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	version, err := federation.SealCredential(enc, &org, repository.BundIDLegacyPair, "imported", key, cert.Raw)
	if err != nil {
		return echo.ErrConflict
	}
	if err := h.repo.ImportManagedCredential(ctx, org, actor, cfg.UpdatedAt, version); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return echo.ErrConflict
		}
		return swedenDBErr(err)
	}
	return h.GetConfig(c)
}
