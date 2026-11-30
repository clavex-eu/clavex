package handler

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/capability"
	"github.com/clavex-eu/clavex/internal/config"
	"github.com/clavex-eu/clavex/internal/crypto"
	"github.com/clavex-eu/clavex/internal/customdomain"
	"github.com/clavex-eu/clavex/internal/domainverify"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
)

// CustomDomainHandler manages CRUD for per-org custom domains.
type CustomDomainHandler struct {
	repo        *repository.CustomDomainRepository
	enc         *crypto.Encryptor
	resolver    domainverify.Resolver
	policy      capability.Policy
	invalidate  func(context.Context, string)
	cfg         *config.Config
	orgs        *repository.OrgRepository
	cnameTarget string // expected CNAME target, e.g. "ingress.cloud.clavex.eu"
}

func NewCustomDomainHandler(pool *pgxpool.Pool, enc *crypto.Encryptor, policies ...capability.Policy) *CustomDomainHandler {
	var policy capability.Policy
	if len(policies) > 0 {
		policy = policies[0]
	}
	return &CustomDomainHandler{
		repo:   repository.NewCustomDomainRepository(pool),
		policy: policy, orgs: repository.NewOrgRepository(pool),
		enc:         enc,
		resolver:    net.DefaultResolver,
		cnameTarget: strings.TrimSuffix(os.Getenv("CLAVEX_CLOUD_CNAME_TARGET"), "."),
	}
}

// List returns all custom domains for an org.
// GET /api/v1/organizations/:org_id/custom-domains
func (h *CustomDomainHandler) List(c echo.Context) error {
	orgID, err := uuidParam(c, "org_id")
	if err != nil {
		return err
	}
	domains, err := h.repo.ListByOrg(c.Request().Context(), orgID)
	if err != nil {
		return err
	}
	if domains == nil {
		domains = []*repository.CustomDomain{}
	}
	return c.JSON(http.StatusOK, domains)
}

// Create registers a new custom domain for an org (status=pending).
// POST /api/v1/organizations/:org_id/custom-domains
func (h *CustomDomainHandler) Create(c echo.Context) error {
	org, err := uuidParam(c, "org_id")
	if err != nil {
		return err
	}
	var body struct {
		Domain string `json:"domain"`
	}
	if err := c.Bind(&body); err != nil {
		return echo.NewHTTPError(400, "invalid request body")
	}
	d, err := h.service().Create(c.Request().Context(), org, body.Domain)
	if err != nil {
		return domainError(c, err)
	}
	return c.JSON(http.StatusCreated, d)
}

// Delete removes a custom domain.
// DELETE /api/v1/organizations/:org_id/custom-domains/:domain_id
func (h *CustomDomainHandler) Delete(c echo.Context) error {
	org, err := uuidParam(c, "org_id")
	if err != nil {
		return err
	}
	id, err := uuidParam(c, "domain_id")
	if err != nil {
		return err
	}
	// Compute the known canonical fallback outside the row lock. The header is an
	// explicit operator acknowledgement, not a commercial exemption or IAM grant.
	fallback := ""
	if h.cfg != nil {
		if tenant, err := h.orgs.GetByID(c.Request().Context(), org); err == nil && tenant.IsActive {
			fallback = h.cfg.HTTP.IssuerURLFromBase(h.cfg.Auth.IssuerBase, tenant.Slug)
		}
	}
	err = h.service().Delete(c.Request().Context(), org, id, func(d *repository.CustomDomain) error {
		u, e := url.Parse(fallback)
		if e != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || strings.EqualFold(u.Hostname(), d.Domain) || c.Request().Header.Get("X-Clavex-Confirm-Fallback") != fallback {
			return customdomain.ErrFallbackRequired
		}
		return nil
	})
	if err != nil {
		return domainError(c, err)
	}
	return c.NoContent(http.StatusNoContent)
}

// Verify checks that the customer's domain CNAMEs to the Clavex target and, on
// success, marks it active so the ingress reconciler picks it up. On failure it
// records the failed status and returns the expected target for the UI to show.
// POST /api/v1/organizations/:org_id/custom-domains/:domain_id/verify
func (h *CustomDomainHandler) Verify(c echo.Context) error {
	org, err := uuidParam(c, "org_id")
	if err != nil {
		return err
	}
	id, err := uuidParam(c, "domain_id")
	if err != nil {
		return err
	}
	d, err := h.service().Verify(c.Request().Context(), org, id)
	if errors.Is(err, customdomain.ErrOwnership) && d != nil {
		return c.JSON(http.StatusOK, map[string]any{"status": "failed", "expected_cname": h.cnameTarget, "message": "domain ownership verification failed"})
	}
	if err != nil {
		return domainError(c, err)
	}
	return c.JSON(http.StatusOK, map[string]any{"status": "active", "message": "domain verified — TLS will be provisioned shortly"})
}

type uploadCertRequest struct {
	CertPEM string `json:"cert_pem"` // leaf + intermediate chain
	KeyPEM  string `json:"key_pem"`  // private key (PKCS#8/PKCS#1/EC)
}

// validateBYOCert checks that cert+key form a valid pair, the leaf covers the
// domain, and the cert is currently within its validity window. Returns the
// certificate expiry (NotAfter). Pure — no I/O — so it is unit-testable.
func validateBYOCert(certPEM, keyPEM, domain string) (time.Time, error) {
	return customdomain.ValidateCertificate(certPEM, keyPEM, domain)
}

// UploadCert stores a customer-supplied TLS certificate for a domain (BYO).
// POST /api/v1/organizations/:org_id/custom-domains/:domain_id/certificate
func (h *CustomDomainHandler) UploadCert(c echo.Context) error {
	org, err := uuidParam(c, "org_id")
	if err != nil {
		return err
	}
	id, err := uuidParam(c, "domain_id")
	if err != nil {
		return err
	}
	// Resolve ownership before parsing TLS input or evaluating commercial status.
	if _, err := h.repo.GetForOrg(c.Request().Context(), id, org); err != nil {
		return domainError(c, err)
	}
	var req uploadCertRequest
	if err := c.Bind(&req); err != nil {
		return echo.NewHTTPError(400, "invalid JSON")
	}
	if h.enc == nil {
		return echo.ErrInternalServerError
	}
	expiry, err := h.service().StoreCertificate(c.Request().Context(), org, id, req.CertPEM, req.KeyPEM, h.enc)
	if err != nil {
		return domainError(c, err)
	}
	return c.JSON(http.StatusOK, map[string]any{"message": "certificate stored; ingress will apply it shortly", "cert_source": "byo", "cert_expiry": expiry})
}

// RevertCert removes a BYO certificate and returns the domain to ACME issuance.
// DELETE /api/v1/organizations/:org_id/custom-domains/:domain_id/certificate
func (h *CustomDomainHandler) RevertCert(c echo.Context) error {
	org, err := uuidParam(c, "org_id")
	if err != nil {
		return err
	}
	id, err := uuidParam(c, "domain_id")
	if err != nil {
		return err
	}
	if err := h.service().RevertCertificate(c.Request().Context(), org, id); err != nil {
		return domainError(c, err)
	}
	return c.NoContent(http.StatusNoContent)
}

// WithRuntime binds existing server dependencies, never request-provided policy.
func (h *CustomDomainHandler) WithRuntime(cfg *config.Config, invalidate func(context.Context, string)) *CustomDomainHandler {
	h.cfg = cfg
	h.invalidate = invalidate
	return h
}
func (h *CustomDomainHandler) service() *customdomain.Service {
	return customdomain.New(h.repo, h.policy, h.resolver, h.cnameTarget, h.invalidate)
}
func domainError(c echo.Context, err error) error {
	switch {
	case errors.Is(err, customdomain.ErrBusinessRequired):
		return c.JSON(http.StatusPaymentRequired, map[string]string{"error": "business_entitlement_required", "code": "business_entitlement_required", "capability": "custom_domain", "message": "A current Business or Enterprise licence is required for this custom-domain operation."})
	case errors.Is(err, pgx.ErrNoRows):
		return echo.NewHTTPError(404, "custom domain not found")
	case errors.Is(err, customdomain.ErrHostname), errors.Is(err, customdomain.ErrCertificate):
		return echo.NewHTTPError(400, err.Error())
	case errors.Is(err, customdomain.ErrFallbackRequired):
		return echo.NewHTTPError(409, err.Error())
	case errors.Is(err, customdomain.ErrVerificationNotConfigured), errors.Is(err, customdomain.ErrOwnershipUnavailable):
		return echo.NewHTTPError(503, err.Error())
	case errors.Is(err, customdomain.ErrOwnership):
		return echo.NewHTTPError(400, "domain ownership verification failed")
	}
	if strings.Contains(err.Error(), "unique") || strings.Contains(err.Error(), "duplicate") {
		return echo.NewHTTPError(409, "domain is already registered")
	}
	return err
}
