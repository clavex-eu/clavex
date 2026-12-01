package handler

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/safehttp"
	"github.com/clavex-eu/clavex/internal/swedenconnect"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
)

var enterpriseMetadataHTTP = func() *http.Client {
	client := safehttp.Client(8*time.Second, false)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return client
}()

func enterpriseReadMetadata(ctx context.Context, source string) ([]byte, error) {
	if _, err := safehttp.ValidateURL(source, false); err != nil {
		return nil, err
	}
	u, ok := brokerHTTPS(source)
	if !ok || u.Port() != "" && u.Port() != "443" {
		return nil, repository.ErrFederationAuthority
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return nil, err
	}
	res, err := enterpriseMetadataHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, swedenconnect.MetadataLimit+1))
	if err != nil || res.StatusCode != 200 || len(raw) > swedenconnect.MetadataLimit {
		return nil, repository.ErrFederationAuthority
	}
	return raw, nil
}

func (h *OIDCHandler) EnterpriseSAMLList(c echo.Context) error {
	org, err := swedenAdminOrg(c)
	if err != nil {
		return err
	}
	items, err := h.federationDB().EnterpriseSAMLProviders(c.Request().Context(), org, "")
	if err != nil {
		return swedenDBErr(err)
	}
	return c.JSON(http.StatusOK, items)
}

func (h *OIDCHandler) enterpriseSAMLAdminProvider(c echo.Context) (*repository.FederationProvider, error) {
	org, err := swedenAdminOrg(c)
	if err != nil {
		return nil, err
	}
	id, err := uuidParam(c, "provider_id")
	if err != nil {
		return nil, err
	}
	p, err := h.federationDB().EnterpriseSAMLProvider(c.Request().Context(), org, id)
	if err != nil {
		return nil, swedenDBErr(err)
	}
	if p == nil {
		return nil, echo.ErrNotFound
	}
	return p, nil
}

func (h *OIDCHandler) EnterpriseSAMLConfig(c echo.Context) error {
	p, err := h.enterpriseSAMLAdminProvider(c)
	if err != nil {
		return err
	}
	return h.enterpriseSAMLConfigResponse(c, p)
}

func (h *OIDCHandler) enterpriseSAMLConfigResponse(c echo.Context, p *repository.FederationProvider) error {
	org, err := h.orgs.GetByID(c.Request().Context(), p.OrgID)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	base := h.accountIssuerBase() + enterpriseSAMLPath(org.Slug, p.ID)
	return c.JSON(http.StatusOK, map[string]any{"id": p.ID, "client_id": p.ClientID, "enabled": p.Enabled, "revision": p.Revision,
		"security_epoch": p.SecurityEpoch, "settings": p.Configuration, "metadata_url": base + "/metadata", "entity_id": base + "/metadata", "acs": base + "/callback",
		"valid_until": p.ValidUntil})
}

func (h *OIDCHandler) EnterpriseSAMLChange(c echo.Context) error {
	actor, err := h.swedenActor(c)
	if err != nil {
		return err
	}
	orgID, err := swedenAdminOrg(c)
	if err != nil {
		return err
	}
	var req struct {
		ClientID          string                          `json:"client_id"`
		Enabled           bool                            `json:"enabled"`
		ExpectedRevision  int64                           `json:"expected_revision"`
		Settings          repository.EnterpriseSAMLConfig `json:"settings"`
		MetadataXML       string                          `json:"metadata_xml"`
		RequireEncryption *bool                           `json:"require_encryption"`
	}
	if err := swedenDecode(c, &req); err != nil {
		return err
	}
	cfg := req.Settings
	cfg.RequireEncryption = req.RequireEncryption == nil || *req.RequireEncryption
	cfg.Name = strings.TrimSpace(cfg.Name)
	if cfg.Policy == "" {
		cfg.Policy = repository.FederationBindingOnly
	}
	if cfg.Name == "" || len(cfg.Name) > 128 || len(cfg.Issuer) > 1024 || cfg.AuthnContext == "" || len(cfg.AuthnContext) > 512 ||
		len(cfg.MetadataPin) != 64 || !cfg.Policy.Valid() || len(cfg.AttributeMappings) > 16 {
		return echo.ErrBadRequest
	}
	destinations := map[string]bool{}
	for source, target := range cfg.AttributeMappings {
		if source == "" || len(source) > 512 || !strings.HasPrefix(target, "urn:clavex:enterprise-saml:attr:") ||
			len(target) <= len("urn:clavex:enterprise-saml:attr:") || len(target) > 128 || destinations[target] {
			return echo.ErrBadRequest
		}
		destinations[target] = true
	}
	ctx := c.Request().Context()
	org, err := h.orgs.GetByID(ctx, orgID)
	if err != nil {
		return echo.ErrNotFound
	}
	var p *repository.FederationProvider
	if c.Param("provider_id") == "" {
		id := uuid.New()
		key := h.federationDigestKey()
		if len(key) == 0 || req.ExpectedRevision != 0 {
			return echo.ErrConflict
		}
		p = &repository.FederationProvider{ID: id, OrgID: orgID, ClientID: req.ClientID, Selector: repository.EnterpriseSAMLSelector(orgID, id),
			DigestKeyCheck: federationMAC(key, []byte("clavex/federated-subject/key-check/v1"))}
	} else {
		p, err = h.enterpriseSAMLAdminProvider(c)
		if err != nil {
			return err
		}
		if req.ClientID != p.ClientID || req.ExpectedRevision != p.Revision {
			return echo.ErrConflict
		}
	}
	client, err := h.clients.GetForOrg(ctx, p.ClientID, p.OrgID)
	if err != nil || client == nil || !client.IsActive || !client.RequirePKCE || client.MFARequired {
		return echo.ErrUnprocessableEntity
	}
	if cfg.MetadataURL != "" {
		if req.MetadataXML != "" {
			return echo.ErrBadRequest
		}
		p.Metadata, err = enterpriseReadMetadata(ctx, cfg.MetadataURL)
		if err != nil {
			return echo.NewHTTPError(http.StatusUnprocessableEntity, "could not retrieve redirect-free public HTTPS metadata")
		}
	} else if req.MetadataXML != "" {
		p.Metadata = []byte(req.MetadataXML)
	}
	cfg.SigningFingerprint, cfg.EncryptionFingerprint = "", ""
	p.ValidUntil = time.Time{}
	r, err := h.enterpriseSAMLRuntime(ctx, org.Slug, p, cfg)
	if err != nil {
		return echo.NewHTTPError(http.StatusUnprocessableEntity, "invalid pinned metadata or purpose-bound tenant credentials")
	}
	p.Enabled, p.ValidUntil = req.Enabled, r.trust.ValidUntil
	signers := make([]string, 0, len(r.trust.SigningCertificates))
	for _, cert := range r.trust.SigningCertificates {
		if time.Now().Before(cert.NotBefore) || !time.Now().Before(cert.NotAfter) {
			continue
		}
		if cert.NotAfter.Before(p.ValidUntil) {
			p.ValidUntil = cert.NotAfter
		}
		signers = append(signers, certFingerprint(cert.Raw))
	}
	if len(signers) == 0 || !p.ValidUntil.After(time.Now()) {
		return echo.ErrUnprocessableEntity
	}
	if _, err := r.sp.Metadata(swedenconnect.MetadataUI{}, swedenMetadataUntil(r.sp, 24*time.Hour)); err != nil {
		return echo.ErrUnprocessableEntity
	}
	if err = h.federationDB().PutEnterpriseSAML(ctx, p, r.config, actor, signers); err != nil {
		return swedenDBErr(err)
	}
	p, err = h.federationDB().EnterpriseSAMLProvider(ctx, p.OrgID, p.ID)
	if err != nil || p == nil {
		return echo.ErrServiceUnavailable
	}
	return h.enterpriseSAMLConfigResponse(c, p)
}

func (h *OIDCHandler) EnterpriseSAMLDisable(c echo.Context) error {
	p, err := h.enterpriseSAMLAdminProvider(c)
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
	if err = swedenDecode(c, &req); err != nil {
		return err
	}
	if err = h.federationDB().DisableEnterpriseSAML(c.Request().Context(), p, actor, req.ExpectedRevision); err != nil {
		return swedenDBErr(err)
	}
	return c.NoContent(http.StatusNoContent)
}

func (h *OIDCHandler) EnterpriseSAMLAdminMetadata(c echo.Context) error {
	p, err := h.enterpriseSAMLAdminProvider(c)
	if err != nil {
		return err
	}
	ctx := c.Request().Context()
	org, err := h.orgs.GetByID(ctx, p.OrgID)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	var cfg repository.EnterpriseSAMLConfig
	if json.Unmarshal(p.Configuration, &cfg) != nil {
		return echo.ErrServiceUnavailable
	}
	r, err := h.enterpriseSAMLRuntime(ctx, org.Slug, p, cfg)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	return serveEnterpriseSAMLMetadata(c, r)
}

func (h *OIDCHandler) EnterpriseSAMLEnroll(c echo.Context) error {
	p, err := h.enterpriseSAMLAdminProvider(c)
	if err != nil {
		return err
	}
	org, err := h.orgs.GetByID(c.Request().Context(), p.OrgID)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	return h.federationEnrollment(c, p, h.accountIssuerBase()+enterpriseSAMLPath(org.Slug, p.ID)+"/start")
}
func (h *OIDCHandler) EnterpriseSAMLEnrollmentStatus(c echo.Context) error {
	p, err := h.enterpriseSAMLAdminProvider(c)
	if err != nil {
		return err
	}
	return h.federationEnrollmentStatus(c, p)
}
func (h *OIDCHandler) EnterpriseSAMLDecide(c echo.Context) error {
	p, err := h.enterpriseSAMLAdminProvider(c)
	if err != nil {
		return err
	}
	return h.federationDecide(c, p)
}
func (h *OIDCHandler) EnterpriseSAMLRevoke(c echo.Context) error {
	p, err := h.enterpriseSAMLAdminProvider(c)
	if err != nil {
		return err
	}
	return h.federationRevoke(c, p)
}
