package handler

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"

	"github.com/clavex-eu/clavex/internal/bundidsaml"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"
)

const bundidSAMLScheme = "bundid-saml"

func (h *BundIDSAMLHandler) WithFederationIdentity(oidc *OIDCHandler) { h.identities = oidc }

func (h *BundIDSAMLHandler) identityProvider(ctx context.Context, org uuid.UUID) (*repository.FederationProvider, repository.NationalSAMLPolicy, error) {
	if h.identities == nil {
		return nil, repository.NationalSAMLPolicy{}, nil
	}
	return h.identities.federationDB().NationalSAMLProvider(ctx, org, bundidSAMLScheme)
}

func (h *BundIDSAMLHandler) IdentityPolicy(c echo.Context) error {
	return h.identities.nationalSAMLPolicy(c, bundidSAMLScheme)
}
func (h *BundIDSAMLHandler) ChangeIdentityPolicy(c echo.Context) error {
	return h.identities.changeNationalSAMLPolicy(c, bundidSAMLScheme)
}
func (h *BundIDSAMLHandler) adminProvider(c echo.Context) (*repository.FederationProvider, error) {
	org, err := swedenAdminOrg(c)
	if err != nil {
		return nil, err
	}
	p, _, err := h.identityProvider(c.Request().Context(), org)
	if err != nil {
		return nil, swedenDBErr(err)
	}
	if p == nil {
		return nil, echo.ErrNotFound
	}
	return p, nil
}
func (h *BundIDSAMLHandler) IdentityEnroll(c echo.Context) error {
	p, err := h.adminProvider(c)
	if err != nil {
		return err
	}
	org, err := h.orgs.GetByID(c.Request().Context(), p.OrgID)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	base, err := url.Parse(h.identities.accountIssuerBase())
	if err != nil || base.Scheme != "https" || base.Host == "" {
		return echo.ErrServiceUnavailable
	}
	return h.identities.federationEnrollment(c, p, base.String()+"/"+url.PathEscape(org.Slug)+"/bundidsaml/enrollment/start")
}
func (h *BundIDSAMLHandler) IdentityEnrollmentStatus(c echo.Context) error {
	p, err := h.adminProvider(c)
	if err != nil {
		return err
	}
	return h.identities.federationEnrollmentStatus(c, p)
}
func (h *BundIDSAMLHandler) IdentityDecide(c echo.Context) error {
	p, err := h.adminProvider(c)
	if err != nil {
		return err
	}
	return h.identities.federationDecide(c, p)
}
func (h *BundIDSAMLHandler) IdentityRevoke(c echo.Context) error {
	p, err := h.adminProvider(c)
	if err != nil {
		return err
	}
	return h.identities.federationRevoke(c, p)
}

func (h *BundIDSAMLHandler) IdentityEnrollmentStart(c echo.Context) error {
	req := c.Request()
	req.Body = http.MaxBytesReader(c.Response().Writer, req.Body, 1024)
	if req.URL.RawQuery != "" || req.ParseForm() != nil || len(req.PostForm) != 1 || len(req.PostForm["challenge"]) != 1 {
		return echo.ErrBadRequest
	}
	org, err := h.orgs.GetBySlug(req.Context(), c.Param("org_slug"))
	if err != nil || !org.IsActive {
		return echo.ErrNotFound
	}
	cfg, err := h.repo.GetConfig(req.Context(), org.ID)
	if err != nil || cfg == nil || !cfg.IsActive {
		return echo.ErrForbidden
	}
	p, policy, err := h.identityProvider(req.Context(), org.ID)
	if err != nil || p == nil || !p.Enabled || !h.identities.validDigestKey(p) {
		return echo.ErrForbidden
	}
	return h.launch(c, cfg, org.Slug, "", req.PostForm.Get("challenge"), p, policy)
}

func (h *BundIDSAMLHandler) bindBrowser(c echo.Context, relay string, state *session.BundIDSAMLState, cfg *models.BundIDSAMLConfig, p *repository.FederationProvider) {
	marker := rand.Text()
	hash := sha256.Sum256([]byte(marker))
	state.BrowserDigest, state.SettingsAt = hash[:], cfg.UpdatedAt
	if p != nil {
		state.Epoch = p.SecurityEpoch
	}
	setSPIDSessionCookie(c, "__Host-clavex-bundidsaml-"+relay, marker, 300, http.SameSiteNoneMode)
}

func bundidBrowserBound(c echo.Context, relay string, state *session.BundIDSAMLState, cfg *models.BundIDSAMLConfig, p *repository.FederationProvider) bool {
	ck, err := c.Cookie("__Host-clavex-bundidsaml-" + relay)
	if err != nil || !state.SettingsAt.Equal(cfg.UpdatedAt) ||
		(p == nil && state.Epoch != 0) || (p != nil && (!p.Enabled || p.Tombstoned || state.Epoch != p.SecurityEpoch)) {
		return false
	}
	sum := sha256.Sum256([]byte(ck.Value))
	return subtle.ConstantTimeCompare(state.BrowserDigest, sum[:]) == 1
}

func (h *BundIDSAMLHandler) verifiedIdentity(p *repository.FederationProvider, cfg *models.BundIDSAMLConfig, issuer string, identity *bundidsaml.BundIDIdentity) (repository.VerifiedFederatedIdentity, error) {
	id := identity.Verified
	if id == nil || !h.identities.validDigestKey(p) {
		return repository.VerifiedFederatedIdentity{}, echo.ErrForbidden
	}
	i := repository.VerifiedFederatedIdentity{Issuer: issuer, Protocol: "bundid-saml2", Format: id.Format, Scope: cfg.EntityID,
		NameQualifier: id.NameQualifier, SPNameQualifier: id.SPNameQualifier, Assurance: id.Assurance, AuthenticatedAt: id.AuthenticatedAt}
	if err := i.DigestSubject(h.identities.federationDigestKey(), p.OrgID, p.ID, id.Subject); err != nil {
		return i, echo.ErrForbidden
	}
	return i, nil
}

// resolveNationalBinding is the signed-adapter handoff. Compatibility is
// permitted only when a binding has never existed for this verified subject.
func (h *OIDCHandler) resolveNationalBinding(ctx context.Context, p *repository.FederationProvider,
	policy repository.FederatedIdentityPolicy, id repository.VerifiedFederatedIdentity) (repository.FederatedBinding, error) {
	binding, err := h.federationDB().ResolveBinding(ctx, p, id)
	if errors.Is(err, pgx.ErrNoRows) && policy == repository.FederationCompatibility {
		return repository.FederatedBinding{}, nil
	}
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, repository.ErrFederationAuthority) {
		return repository.FederatedBinding{}, echo.ErrForbidden
	}
	if err != nil {
		return repository.FederatedBinding{}, echo.ErrServiceUnavailable
	}
	return binding, nil
}
