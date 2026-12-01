package handler

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"time"

	"github.com/clavex-eu/clavex/internal/federation"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/spid"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"
)

func (h *SPIDHandler) spidCredential(ctx context.Context, inst *models.SPIDInstanceConfig) (*x509.Certificate, *rsa.PrivateKey, error) {
	if inst.SpCertPem == nil {
		return nil, nil, echo.ErrPreconditionFailed
	}
	if inst.ManagedCredentialID == nil {
		if inst.SpKeyPem == nil {
			return nil, nil, echo.ErrPreconditionFailed
		}
		return spid.ParseCertAndKey(*inst.SpCertPem, *inst.SpKeyPem)
	}
	cert, err := eidasCertificate(*inst.SpCertPem)
	if err != nil || h.identityOIDC == nil {
		return nil, nil, echo.ErrServiceUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	record, err := h.identityOIDC.federationKeys().ResolveSPIDCredential(ctx, inst.ID, *inst.ManagedCredentialID)
	if err != nil || record.Fingerprint != certFingerprint(cert.Raw) {
		return nil, nil, echo.ErrServiceUnavailable
	}
	enc, err := federation.CredentialEncryptor(h.identityOIDC.cfg.Auth.KeyEncryptionKey)
	if err != nil {
		return nil, nil, echo.ErrServiceUnavailable
	}
	key, managedCert, err := federation.OpenCredential(enc, record)
	if err != nil || certFingerprint(managedCert.Raw) != record.Fingerprint {
		return nil, nil, echo.ErrServiceUnavailable
	}
	return managedCert, key, nil
}

func (h *SPIDHandler) ImportPlatformCredential(c echo.Context) error {
	if h.identityOIDC == nil {
		return echo.ErrServiceUnavailable
	}
	actor, err := h.identityOIDC.swedenActor(c)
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
	inst, err := h.repo.GetSPIDInstanceConfig(ctx)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	if inst == nil {
		return echo.ErrNotFound
	}
	if inst.ManagedCredentialID != nil || !inst.UpdatedAt.Equal(req.ExpectedUpdatedAt) {
		return echo.ErrConflict
	}
	cert, key, err := h.spidCredential(ctx, inst)
	if err != nil {
		return echo.ErrConflict
	}
	enc, err := federation.CredentialEncryptor(h.identityOIDC.cfg.Auth.KeyEncryptionKey)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	managed, err := federation.SealCredential(enc, nil, repository.SPIDPlatformCredential, "imported", key, cert.Raw)
	if err != nil {
		return echo.ErrUnprocessableEntity
	}
	err = h.repo.ImportSPIDCredential(ctx, inst.ID, actor, inst.UpdatedAt, managed)
	if errors.Is(err, pgx.ErrNoRows) {
		return echo.ErrConflict
	}
	if err != nil {
		return swedenDBErr(err)
	}
	// Re-read the committed revision used by subsequent requests.
	return h.GetInstanceConfig(c)
}
