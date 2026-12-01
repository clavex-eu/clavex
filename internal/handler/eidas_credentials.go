package handler

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"time"

	"github.com/clavex-eu/clavex/internal/federation"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"
)

func (h *EidasHandler) WithFederationCredentials(oidc *OIDCHandler) {
	h.credentials = oidc
}

func eidasCertificate(certPEM string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, echo.NewHTTPError(http.StatusPreconditionFailed, "SP certificate not configured")
	}
	return x509.ParseCertificate(block.Bytes)
}

func (h *EidasHandler) signingMaterial(ctx context.Context, cfg *models.EidasConfig) (*x509.Certificate, *rsa.PrivateKey, error) {
	cert, err := eidasCertificate(cfg.SpCertPem)
	if err != nil {
		return nil, nil, err
	}
	if cfg.ManagedSigningID == nil {
		key, err := parsePrivateKey([]byte(cfg.SpKeyPem))
		return cert, key, err
	}
	if h.credentials == nil {
		return nil, nil, echo.ErrServiceUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	// eIDAS registration is tenant-owned. Using no federation grant identifier
	// restricts resolution to keys belonging to this tenant.
	record, err := h.credentials.federationKeys().ResolveFederationCredential(ctx, cfg.OrgID,
		cfg.ID, *cfg.ManagedSigningID, repository.SAMLRequestSigning)
	if err != nil || record.OrgID == nil || *record.OrgID != cfg.OrgID || record.Fingerprint != certFingerprint(cert.Raw) {
		return nil, nil, echo.ErrServiceUnavailable
	}
	enc, err := federation.CredentialEncryptor(h.credentials.cfg.Auth.KeyEncryptionKey)
	if err != nil {
		return nil, nil, echo.ErrServiceUnavailable
	}
	key, managedCert, err := federation.OpenCredential(enc, record)
	if err != nil || certFingerprint(managedCert.Raw) != certFingerprint(cert.Raw) {
		return nil, nil, echo.ErrServiceUnavailable
	}
	return managedCert, key, nil
}

func (h *EidasHandler) ImportSigningCredential(c echo.Context) error {
	if h.credentials == nil {
		return echo.ErrServiceUnavailable
	}
	org, err := swedenAdminOrg(c)
	if err != nil {
		return err
	}
	actor, err := h.credentials.swedenActor(c)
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
	if cfg.ManagedSigningID != nil || !cfg.UpdatedAt.Equal(req.ExpectedUpdatedAt) {
		return echo.ErrConflict
	}
	cert, key, err := h.signingMaterial(ctx, cfg)
	if err != nil {
		return echo.ErrConflict
	}
	enc, err := federation.CredentialEncryptor(h.credentials.cfg.Auth.KeyEncryptionKey)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	version, err := federation.SealCredential(enc, &org, repository.SAMLRequestSigning, "imported", key, cert.Raw)
	if err != nil {
		return echo.ErrConflict
	}
	if err = h.repo.ImportManagedSigning(ctx, org, cfg.ID, actor, cfg.UpdatedAt, version); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return echo.ErrConflict
		}
		return swedenDBErr(err)
	}
	return h.GetConfig(c)
}
