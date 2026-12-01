package handler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/clavex-eu/clavex/internal/spid"
	crewsaml "github.com/crewjam/saml"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"
)

func (h *SPIDHandler) UseFederatedIdentity(oidc *OIDCHandler) { h.identityOIDC = oidc }

func (h *SPIDHandler) resolveManagedSPID(c echo.Context, provider *repository.FederationProvider,
	policy repository.FederatedIdentityPolicy, cfg *models.SPIDConfig, inst *models.SPIDInstanceConfig,
	idp *models.SPIDIdP, identity *spid.SPIDIdentity, login *session.LoginSession,
) (uuid.UUID, *models.FederatedCodeProvenance, error) {
	if idp.MetadataXML == nil || !idp.IsActive || !validManagedSPIDAssurance(identity, cfg.AuthnLevel) ||
		!h.identityOIDC.validDigestKey(provider) {
		return uuid.Nil, nil, echo.ErrForbidden
	}
	verified, err := h.signedSPIDIdentity(provider, inst.EntityID, idp.EntityID, identity)
	if err != nil {
		return uuid.Nil, nil, err
	}
	ctx := c.Request().Context()
	binding, err := h.identityOIDC.federationDB().ResolveBinding(ctx, provider, verified)
	if errors.Is(err, pgx.ErrNoRows) && len(verified.VerifiedAttributeDigest) != 0 {
		binding, err = h.identityOIDC.federationDB().ResolveVerifiedAttribute(ctx, provider, verified)
	}
	if errors.Is(err, pgx.ErrNoRows) && policy == repository.FederationCompatibility {
		return uuid.Nil, nil, nil
	}
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, repository.ErrFederationAuthority) {
		return uuid.Nil, nil, echo.ErrForbidden
	}
	if err != nil {
		return uuid.Nil, nil, echo.ErrServiceUnavailable
	}
	app, err := h.identityOIDC.clients.GetForOrg(ctx, login.ClientID, provider.OrgID)
	if err != nil || !app.IsActive || app.MFARequired || login.ResponseType != "code" ||
		!slices.Contains(app.RedirectURIs, login.RedirectURI) ||
		(len(app.EnabledLoginProviders) != 0 && !slices.Contains(app.EnabledLoginProviders, "spid")) ||
		login.ForceMFA || login.MFAPending || login.EmailOTPPending || login.PhoneOTPPending || login.OID4VPPending || login.RequiredCIEUpgrade {
		return uuid.Nil, nil, echo.ErrForbidden
	}
	return binding.UserID, &models.FederatedCodeProvenance{
		ProviderID: provider.ID, BindingID: binding.ID, ClientCreatedAt: app.CreatedAt, SecurityEpoch: provider.SecurityEpoch,
		SPID: spidTrustProof(cfg, inst, idp),
	}, nil
}

func (h *SPIDHandler) signedSPIDIdentity(p *repository.FederationProvider, audience, issuer string, identity *spid.SPIDIdentity) (repository.VerifiedFederatedIdentity, error) {
	verified := repository.VerifiedFederatedIdentity{Issuer: issuer, Protocol: "spid-saml2", Format: "spid:spidCode",
		Scope: audience, Assurance: identity.VerifiedAuthnContext, AuthenticatedAt: identity.VerifiedAuthTime}
	if err := verified.DigestSubject(h.identityOIDC.federationDigestKey(), p.OrgID, p.ID, identity.VerifiedSPIDCode); err != nil {
		return verified, echo.ErrForbidden
	}
	var settings repository.FederationResolutionSettings
	if json.Unmarshal(p.Configuration, &settings) != nil {
		return verified, echo.ErrServiceUnavailable
	}
	fiscal := strings.ToUpper(identity.VerifiedFiscalNumber)
	if settings.VerifiedAttributeMatching && strings.HasPrefix(fiscal, "TINIT-") && len(fiscal) == 22 &&
		!strings.ContainsFunc(fiscal[6:], func(c rune) bool { return !(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') }) {
		attr := repository.VerifiedFederatedIdentity{Issuer: issuer, Scope: audience, Protocol: verified.Protocol, Format: "spid:fiscalNumber"}
		if err := attr.DigestSubject(h.identityOIDC.federationDigestKey(), p.OrgID, p.ID, fiscal); err != nil {
			return verified, echo.ErrForbidden
		}
		verified.VerifiedAttributeDigest = attr.Digest
	}
	return verified, nil
}

func (h *SPIDHandler) SPIDIdentityPolicy(c echo.Context) error {
	org, err := swedenAdminOrg(c)
	if err != nil {
		return err
	}
	if h.identityOIDC == nil {
		return echo.ErrServiceUnavailable
	}
	p, policy, err := h.identityOIDC.federationDB().SPIDProvider(c.Request().Context(), org)
	if err != nil {
		return swedenDBErr(err)
	}
	if p == nil {
		return c.JSON(http.StatusOK, map[string]any{"policy": policy, "revision": 0})
	}
	var cfg repository.FederationResolutionSettings
	if err := json.Unmarshal(p.Configuration, &cfg); err != nil {
		return echo.ErrServiceUnavailable
	}
	return c.JSON(http.StatusOK, map[string]any{"id": p.ID, "policy": policy, "revision": p.Revision, "security_epoch": p.SecurityEpoch,
		"self_service_linking": cfg.SelfService, "verified_attribute_matching": cfg.VerifiedAttributeMatching})

}

func (h *SPIDHandler) ChangeSPIDIdentityPolicy(c echo.Context) error {
	org, err := swedenAdminOrg(c)
	if err != nil {
		return err
	}
	if h.identityOIDC == nil {
		return echo.ErrServiceUnavailable
	}
	actor, err := h.identityOIDC.swedenActor(c)
	if err != nil {
		return err
	}
	var req struct {
		Policy          repository.FederatedIdentityPolicy `json:"policy"`
		Revision        int64                              `json:"expected_revision"`
		SelfService     bool                               `json:"self_service_linking"`
		VerifyAttribute bool                               `json:"verified_attribute_matching"`
	}
	if err := swedenDecode(c, &req); err != nil {
		return err
	}
	if req.Policy != repository.FederationCompatibility && req.Policy != repository.FederationBindingOnly {
		return echo.ErrBadRequest
	}
	key := h.identityOIDC.federationDigestKey()
	if len(key) == 0 {
		return echo.ErrServiceUnavailable
	}
	err = h.identityOIDC.federationDB().ConfigureSPIDProvider(c.Request().Context(), org, actor, req.Revision, repository.FederationResolutionSettings{IdentityPolicy: req.Policy, SelfService: req.SelfService, VerifiedAttributeMatching: req.VerifyAttribute},
		federationMAC(key, []byte("clavex/federated-subject/key-check/v1")))
	if errors.Is(err, pgx.ErrNoRows) {
		return echo.ErrConflict
	}
	if err != nil {
		return swedenDBErr(err)
	}
	return h.SPIDIdentityPolicy(c)
}

func (h *SPIDHandler) hasSPIDManagedAccount(ctx context.Context, p *repository.FederationProvider, user uuid.UUID) error {
	if p == nil {
		return nil
	}
	exists, err := h.identityOIDC.federationDB().HasProviderBinding(ctx, p.OrgID, p.ID, user)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	if exists {
		return echo.ErrForbidden
	}
	return nil
}

func spidTrustProof(cfg *models.SPIDConfig, inst *models.SPIDInstanceConfig, idp *models.SPIDIdP) *models.SPIDCodeAuthority {
	digest := sha256.Sum256([]byte(*idp.MetadataXML))
	return &models.SPIDCodeAuthority{Issuer: idp.EntityID, EntityID: inst.EntityID, MetadataSHA256: hex.EncodeToString(digest[:]), SettingsAt: cfg.UpdatedAt, RegistrationAt: inst.UpdatedAt, CredentialID: inst.ManagedCredentialID}
}

func (h *SPIDHandler) identityAdminProvider(c echo.Context) (*repository.FederationProvider, error) {
	org, err := swedenAdminOrg(c)
	if err != nil {
		return nil, err
	}
	p, _, err := h.identityOIDC.federationDB().SPIDProvider(c.Request().Context(), org)
	if err != nil {
		return nil, swedenDBErr(err)
	}
	if p == nil {
		return nil, echo.ErrNotFound
	}
	return p, nil
}
func (h *SPIDHandler) IdentityEnrollmentStatus(c echo.Context) error {
	p, err := h.identityAdminProvider(c)
	if err != nil {
		return err
	}
	return h.identityOIDC.federationEnrollmentStatus(c, p)
}
func (h *SPIDHandler) IdentityEnroll(c echo.Context) error {
	p, err := h.identityAdminProvider(c)
	if err != nil {
		return err
	}
	org, err := h.orgs.GetByID(c.Request().Context(), p.OrgID)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	start := strings.TrimRight(h.baseURL, "/") + "/" + url.PathEscape(org.Slug) + "/spid/enrollment/start"
	return h.identityOIDC.federationEnrollment(c, p, start)
}
func (h *SPIDHandler) IdentityDecide(c echo.Context) error {
	p, err := h.identityAdminProvider(c)
	if err != nil {
		return err
	}
	return h.identityOIDC.federationDecide(c, p)
}
func (h *SPIDHandler) IdentityRevoke(c echo.Context) error {
	p, err := h.identityAdminProvider(c)
	if err != nil {
		return err
	}
	return h.identityOIDC.federationRevoke(c, p)
}

// Enrollment launches a SPID request independently of the OAuth login state.
// The verified callback therefore has no path to an authorization code.
func (h *SPIDHandler) IdentityEnrollmentStart(c echo.Context) error {
	req := c.Request()
	req.Body = http.MaxBytesReader(c.Response().Writer, req.Body, 1024)
	if req.URL.RawQuery != "" || req.ParseForm() != nil ||
		len(req.PostForm["challenge"]) != 1 {
		return echo.ErrBadRequest
	}
	idpSelector := c.Param("idp_id")
	if idpSelector == "" && len(req.PostForm["idp_id"]) == 1 {
		idpSelector = req.PostForm.Get("idp_id")
	}
	idpID, err := uuid.Parse(idpSelector)
	if err != nil || len(req.PostForm) > 2 {
		return echo.ErrBadRequest
	}
	ctx := req.Context()
	org, err := h.orgs.GetBySlug(ctx, c.Param("org_slug"))
	if err != nil || !org.IsActive {
		return echo.ErrNotFound
	}
	p, _, err := h.identityOIDC.federationDB().SPIDProvider(ctx, org.ID)
	if err != nil || p == nil || !p.Enabled || !h.identityOIDC.validDigestKey(p) {
		return echo.ErrForbidden
	}
	cfg, err := h.repo.GetSPIDConfig(ctx, org.ID)
	if err != nil || cfg == nil || !cfg.IsActive {
		return echo.ErrForbidden
	}
	inst, err := h.repo.GetSPIDInstanceConfig(ctx)
	if err != nil || inst == nil {
		return echo.ErrServiceUnavailable
	}
	idp, err := h.repo.GetIdPByID(ctx, idpID)
	if err != nil || !idp.IsActive || idp.MetadataXML == nil {
		return echo.ErrForbidden
	}
	var signed crewsaml.EntityDescriptor
	if err := xml.Unmarshal([]byte(*idp.MetadataXML), &signed); err != nil || signed.EntityID != idp.EntityID {
		return echo.ErrServiceUnavailable
	}
	sso, err := spid.ExtractIDPSSOURL(&signed)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	sp, err := h.buildSPFromInstance(ctx, inst, cfg.AuthnLevel, cfg.AttributeSet)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	relay := newRandomToken()
	request, html, err := sp.MakeAuthnRequest(ctx, sso, relay, middleware.GetCSPNonce(c))
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	localProof := h.identityOIDC.browserLinkProof(c, p.OrgID)
	if idp.IsTest && len(localProof) != 0 {
		return echo.ErrForbidden
	}
	enrollment, err := h.identityOIDC.federationDB().StartEnrollment(ctx, p, request, req.PostForm.Get("challenge"), localProof)
	if err != nil {
		return swedenDBErr(err)
	}
	state := &session.SPIDState{OrgID: org.ID.String(), OrgSlug: org.Slug, RequestID: request, IdPEntityID: idp.EntityID, IdentityEnrollment: enrollment}
	if err := h.spidIdentityBrowserStart(c, state, org.ID, relay); err != nil {
		return err
	}
	if err := h.store.SaveSPIDState(ctx, relay, state); err != nil {
		return echo.ErrServiceUnavailable
	}
	return c.HTMLBlob(http.StatusOK, html)
}

func validManagedSPIDAssurance(id *spid.SPIDIdentity, required int) bool {
	if id.VerifiedAuthTime.IsZero() || id.VerifiedAuthTime.After(time.Now()) || id.Level < required {
		return false
	}
	switch id.VerifiedAuthnContext {
	case spid.SpidL1, spid.SpidL2, spid.SpidL3:
		return true
	default:
		return false
	}
}
