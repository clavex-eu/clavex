package handler

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/clavex-eu/clavex/internal/eidas"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
)

func (h *EidasHandler) identityProvider(ctx context.Context, org uuid.UUID) (*repository.FederationProvider, repository.NationalSAMLPolicy, error) {
	if h.credentials == nil {
		return nil, repository.NationalSAMLPolicy{}, nil
	}
	return h.credentials.federationDB().EidasProvider(ctx, org)
}

func (h *EidasHandler) IdentityPolicy(c echo.Context) error {
	return h.credentials.nationalSAMLPolicy(c, "eidas")
}

func (h *OIDCHandler) nationalSAMLPolicy(c echo.Context, scheme string) error {
	org, err := swedenAdminOrg(c)
	if err != nil {
		return err
	}
	p, policy, err := h.federationDB().NationalSAMLProvider(c.Request().Context(), org, scheme)
	if err != nil {
		return swedenDBErr(err)
	}
	if p == nil {
		return c.JSON(http.StatusOK, map[string]any{"revision": 0, "settings": policy})
	}
	return c.JSON(http.StatusOK, map[string]any{"id": p.ID, "revision": p.Revision, "settings": policy, "enabled": p.Enabled})
}

func (h *EidasHandler) ChangeIdentityPolicy(c echo.Context) error {
	return h.credentials.changeNationalSAMLPolicy(c, "eidas")
}

func (h *OIDCHandler) changeNationalSAMLPolicy(c echo.Context, scheme string) error {
	org, err := swedenAdminOrg(c)
	if err != nil {
		return err
	}
	actor, err := h.swedenActor(c)
	if err != nil {
		return err
	}
	var req struct {
		ExpectedRevision int64                         `json:"expected_revision"`
		Settings         repository.NationalSAMLPolicy `json:"settings"`
	}
	if err := swedenDecode(c, &req); err != nil {
		return err
	}
	if scheme == "eidas" && req.Settings.IdpSigningFingerprint != "" ||
		scheme == "bundid-saml" && !validCertificateFingerprint(req.Settings.IdpSigningFingerprint) {
		return echo.ErrBadRequest
	}
	issuer, err := url.Parse(req.Settings.Issuer)
	if err != nil || len(req.Settings.Issuer) > 1024 || (issuer.Scheme != "https" && issuer.Scheme != "urn") ||
		(issuer.Scheme == "https" && (issuer.Host == "" || issuer.User != nil)) ||
		(issuer.Scheme == "urn" && issuer.Opaque == "") || issuer.Fragment != "" || strings.TrimSpace(req.Settings.Issuer) != req.Settings.Issuer ||
		(req.Settings.Policy != repository.FederationCompatibility && req.Settings.Policy != repository.FederationBindingOnly) {
		return echo.ErrBadRequest
	}
	key := h.federationDigestKey()
	if len(key) == 0 {
		return echo.ErrServiceUnavailable
	}
	if err := h.federationDB().ConfigureNationalSAMLProvider(c.Request().Context(), org, actor, scheme, req.ExpectedRevision,
		req.Settings, federationMAC(key, []byte("clavex/federated-subject/key-check/v1"))); err != nil {
		return swedenDBErr(err)
	}
	return h.nationalSAMLPolicy(c, scheme)
}

func validCertificateFingerprint(v string) bool {
	decoded, err := hex.DecodeString(v)
	return err == nil && len(decoded) == sha256.Size && v == strings.ToLower(v)
}

func (h *EidasHandler) adminProvider(c echo.Context) (*repository.FederationProvider, error) {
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

func (h *EidasHandler) IdentityEnroll(c echo.Context) error {
	p, err := h.adminProvider(c)
	if err != nil {
		return err
	}
	org, err := h.orgs.GetByID(c.Request().Context(), p.OrgID)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	base, err := url.Parse(h.credentials.accountIssuerBase())
	if err != nil || base.Scheme != "https" || base.Host == "" {
		return echo.ErrServiceUnavailable
	}
	return h.credentials.federationEnrollment(c, p, base.String()+"/"+url.PathEscape(org.Slug)+"/eidas/enrollment/start")
}

func (h *EidasHandler) IdentityEnrollmentStatus(c echo.Context) error {
	p, err := h.adminProvider(c)
	if err != nil {
		return err
	}
	return h.credentials.federationEnrollmentStatus(c, p)
}

func (h *EidasHandler) IdentityDecide(c echo.Context) error {
	p, err := h.adminProvider(c)
	if err != nil {
		return err
	}
	return h.credentials.federationDecide(c, p)
}

func (h *EidasHandler) IdentityRevoke(c echo.Context) error {
	p, err := h.adminProvider(c)
	if err != nil {
		return err
	}
	return h.credentials.federationRevoke(c, p)
}

func (h *EidasHandler) IdentityEnrollmentStart(c echo.Context) error {
	req := c.Request()
	req.Body = http.MaxBytesReader(c.Response().Writer, req.Body, 1024)
	if req.URL.RawQuery != "" || req.ParseForm() != nil || len(req.PostForm) != 1 || len(req.PostForm["challenge"]) != 1 {
		return echo.ErrBadRequest
	}
	ctx := req.Context()
	org, err := h.orgs.GetBySlug(ctx, c.Param("org_slug"))
	if err != nil || !org.IsActive {
		return echo.ErrNotFound
	}
	cfg, err := h.repo.GetConfig(ctx, org.ID)
	if err != nil || cfg == nil || !cfg.IsActive {
		return echo.ErrForbidden
	}
	p, _, err := h.identityProvider(ctx, org.ID)
	if err != nil || p == nil || !p.Enabled || !h.credentials.validDigestKey(p) {
		return echo.ErrForbidden
	}
	return h.eidasLaunch(c, cfg, org.Slug, "", req.PostForm.Get("challenge"), p)
}

func (h *EidasHandler) eidasLaunch(c echo.Context, cfg *models.EidasConfig, slug, login, challenge string, p *repository.FederationProvider) error {
	ctx := c.Request().Context()
	sp, err := h.buildSP(ctx, cfg)
	if err != nil {
		return err
	}
	relay, err := randomHex(16)
	if err != nil {
		return echo.ErrInternalServerError
	}
	redirect, request, err := sp.BuildAuthnRequestURL(relay)
	if err != nil {
		return echo.ErrInternalServerError
	}
	state := &session.EidasState{LoginSessionID: login, OrgSlug: slug, OrgID: cfg.OrgID.String(), RequestID: request}
	if p != nil || cfg.ManagedSigningID != nil {
		if p != nil && (!p.Enabled || p.Tombstoned) {
			return echo.ErrForbidden
		}
		if p != nil {
			state.Epoch = p.SecurityEpoch
		}
		marker := rand.Text()
		proof := sha256.Sum256([]byte(marker))
		state.BrowserDigest, state.SettingsAt = proof[:], cfg.UpdatedAt
		setSPIDSessionCookie(c, "__Host-clavex-eidas-"+relay, marker, 300, http.SameSiteNoneMode)
	}
	if challenge != "" {
		if p == nil {
			return echo.ErrForbidden
		}
		state.EnrollmentID, err = h.credentials.federationDB().StartEnrollment(ctx, p, request, challenge, h.credentials.browserLinkProof(c, cfg.OrgID))
		if err != nil {
			return swedenDBErr(err)
		}
	}
	if err = h.store.SaveEidasState(ctx, relay, state); err != nil {
		return echo.ErrServiceUnavailable
	}
	return c.Redirect(http.StatusFound, redirect)
}

func eidasBrowserBound(c echo.Context, s *session.EidasState, relay string, cfg *models.EidasConfig, p *repository.FederationProvider) bool {
	ck, err := c.Cookie("__Host-clavex-eidas-" + relay)
	if err != nil || !s.SettingsAt.Equal(cfg.UpdatedAt) || (p == nil && s.Epoch != 0) ||
		(p != nil && (!p.Enabled || p.Tombstoned || p.SecurityEpoch != s.Epoch)) {
		return false
	}
	sum := sha256.Sum256([]byte(ck.Value))
	return subtle.ConstantTimeCompare(s.BrowserDigest, sum[:]) == 1
}

func (h *EidasHandler) verifiedIdentity(p *repository.FederationProvider, cfg *models.EidasConfig, policy repository.NationalSAMLPolicy, id *eidas.EidasIdentity) (repository.VerifiedFederatedIdentity, error) {
	if id.Verified == nil || id.Verified.Issuer != policy.Issuer || !h.credentials.validDigestKey(p) {
		return repository.VerifiedFederatedIdentity{}, echo.ErrForbidden
	}
	i := repository.VerifiedFederatedIdentity{Issuer: id.Verified.Issuer, Protocol: "eidas-saml2", Format: eidas.AttrPersonIdentifier,
		Scope: cfg.EntityID, Assurance: id.Verified.Assurance, AuthenticatedAt: id.Verified.AuthenticatedAt}
	if err := i.DigestSubject(h.credentials.federationDigestKey(), p.OrgID, p.ID, id.Verified.PersonIdentifier); err != nil {
		return i, echo.ErrForbidden
	}
	return i, nil
}

func eidasTrustProof(cfg *models.EidasConfig, issuer string) (*models.NationalSAMLCodeAuthority, error) {
	cert, err := eidasCertificate(cfg.SpCertPem)
	if err != nil {
		return nil, err
	}
	return &models.NationalSAMLCodeAuthority{Scheme: "eidas", RegistrationID: cfg.ID, SigningID: cfg.ManagedSigningID,
		SigningFingerprint: certFingerprint(cert.Raw), SettingsAt: cfg.UpdatedAt, Issuer: issuer, EntityID: cfg.EntityID}, nil
}

func (h *EidasHandler) resolveManagedIdentity(c echo.Context, p *repository.FederationProvider, cfg *models.EidasConfig,
	policy repository.NationalSAMLPolicy, id *eidas.EidasIdentity, login *session.LoginSession) (*models.User, error) {
	i, err := h.verifiedIdentity(p, cfg, policy, id)
	if err != nil {
		return nil, err
	}
	ctx := c.Request().Context()
	binding, err := h.credentials.resolveNationalBinding(ctx, p, policy.Policy, i)
	if err != nil || binding.ID == uuid.Nil {
		return nil, err
	}

	user, err := h.users.GetForOrg(ctx, binding.UserID, cfg.OrgID)
	if err != nil {
		return nil, echo.ErrForbidden
	}
	if err := h.recordNationalSAMLAuthority(c, cfg, p, binding.ID, i.Issuer, login); err != nil {
		return nil, err
	}
	login.AuthTime = i.AuthenticatedAt.Unix()
	return user, nil
}

func (h *EidasHandler) recordNationalSAMLAuthority(c echo.Context, cfg *models.EidasConfig, p *repository.FederationProvider, binding uuid.UUID, issuer string, login *session.LoginSession) error {
	trust, err := eidasTrustProof(cfg, issuer)
	if err != nil {
		return err
	}
	return h.credentials.recordNationalSAMLAuthority(c, cfg.OrgID, p, binding, trust, login)
}

func (h *OIDCHandler) recordNationalSAMLAuthority(c echo.Context, org uuid.UUID, p *repository.FederationProvider,
	binding uuid.UUID, trust *models.NationalSAMLCodeAuthority, login *session.LoginSession) error {
	clientProvider := trust.Scheme
	if clientProvider == "bundid-saml" {
		clientProvider = "bundidsaml"
	}
	return h.recordNationalAuthority(c, org, clientProvider, p, &models.FederatedCodeProvenance{BindingID: binding, NationalSAML: trust}, login)
}

func (h *OIDCHandler) recordNationalAuthority(c echo.Context, org uuid.UUID, clientProvider string, p *repository.FederationProvider,
	auth *models.FederatedCodeProvenance, login *session.LoginSession) error {
	ctx := c.Request().Context()
	app, err := h.clients.GetForOrg(ctx, login.ClientID, org)
	if err != nil || !app.IsActive || app.MFARequired || login.ResponseType != "code" ||
		!slices.Contains(app.RedirectURIs, login.RedirectURI) ||
		(len(app.EnabledLoginProviders) != 0 && !slices.Contains(app.EnabledLoginProviders, clientProvider)) ||
		login.ForceMFA || login.MFAPending || login.EmailOTPPending || login.PhoneOTPPending || login.OID4VPPending || login.RequiredCIEUpgrade ||
		login.UserID != "" {
		return echo.ErrForbidden
	}
	auth.ClientCreatedAt = app.CreatedAt
	if p != nil {
		auth.ProviderID, auth.SecurityEpoch = p.ID, p.SecurityEpoch
	}
	marker := rand.Text()
	sum := sha256.Sum256([]byte(marker))
	login.NationalSAMLAuthority, login.NationalSAMLResumeProof = auth, sum[:]
	setSPIDSessionCookie(c, "__Host-clavex-national-resume-"+login.ID, marker, 120, http.SameSiteLaxMode)
	return nil
}

func nationalSAMLResumeBound(c echo.Context, login *session.LoginSession) bool {
	ck, err := c.Cookie("__Host-clavex-national-resume-" + login.ID)
	if err != nil || c.Param("org_slug") != login.OrgSlug {
		return false
	}
	sum := sha256.Sum256([]byte(ck.Value))
	return subtle.ConstantTimeCompare(login.NationalSAMLResumeProof, sum[:]) == 1
}

func (h *OIDCHandler) accountIssuerBase() string {
	return strings.TrimRight(h.cfg.Auth.IssuerBase, "/")
}
