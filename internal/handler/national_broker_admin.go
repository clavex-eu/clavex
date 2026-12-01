package handler

import (
	"context"
	"github.com/clavex-eu/clavex/internal/middleware"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/labstack/echo/v4"
)

func (h *OIDCHandler) brokerRegistration(ctx context.Context, org, id uuid.UUID, scheme string) (*models.IdentityProvider, error) {
	registration, err := repository.NewIDPRepository(h.pool).GetForOrg(ctx, id, org)
	if err != nil || registration == nil || !brokerIdentityScheme(registration.ProviderType) || (scheme != "" && registration.ProviderType != scheme) {
		return nil, echo.ErrNotFound
	}
	return registration, nil
}

func (h *OIDCHandler) adminBrokerRegistration(c echo.Context) (*models.IdentityProvider, error) {
	org, err := swedenAdminOrg(c)
	if err != nil {
		return nil, err
	}
	id, err := uuidParam(c, "registration_id")
	if err != nil {
		return nil, err
	}
	return h.brokerRegistration(c.Request().Context(), org, id, "")
}

func (h *OIDCHandler) BrokerIdentityPolicy(c echo.Context) error {
	r, err := h.adminBrokerRegistration(c)
	if err != nil {
		return err
	}
	p, policy, err := h.federationDB().BrokerProvider(c.Request().Context(), r.OrgID, r.ID, r.ProviderType)
	if err != nil {
		return swedenDBErr(err)
	}
	mode := "oidc"
	if account, ok := oauthAccounts[r.ProviderType]; ok {
		mode = "oauth2"
		if p == nil {
			policy.Issuer = account.issuer
		}
	}
	if policy.Federation != nil {
		mode = "federation"
	}
	if p == nil {
		return c.JSON(http.StatusOK, map[string]any{"revision": 0, "settings": policy, "enabled": false, "verification_mode": mode})
	}
	return c.JSON(http.StatusOK, map[string]any{"id": p.ID, "revision": p.Revision, "settings": policy, "enabled": p.Enabled, "verification_mode": mode})
}

func (h *OIDCHandler) ChangeBrokerIdentityPolicy(c echo.Context) error {
	r, err := h.adminBrokerRegistration(c)
	if err != nil {
		return err
	}
	actor, err := h.swedenActor(c)
	if err != nil {
		return err
	}
	var req struct {
		ExpectedRevision int64                           `json:"expected_revision"`
		Settings         repository.NationalBrokerPolicy `json:"settings"`
	}
	if err := swedenDecode(c, &req); err != nil {
		return err
	}
	policy := req.Settings
	previous, configured, err := h.federationDB().BrokerProvider(c.Request().Context(), r.OrgID, r.ID, r.ProviderType)
	if err != nil {
		return swedenDBErr(err)
	}
	if previous != nil && configured.Federation != nil &&
		(policy.Federation == nil || configured.Issuer != policy.Issuer || configured.Federation.Mode != policy.Federation.Mode) {
		return echo.NewHTTPError(http.StatusConflict, "changing the registered federation issuer or mode requires a separate provider")
	}

	account, oauthOnly := oauthAccounts[r.ProviderType]
	if policy.MapRoles && (oauthOnly || !enterpriseBrokerScheme(r.ProviderType) || !slices.Contains(middleware.EffectivePermissions(middleware.GetClaims(c)), middleware.PermRolesWrite)) {
		return echo.ErrForbidden
	}

	if oauthOnly && policy.Issuer == "" {
		policy.Issuer = account.issuer
	}
	if _, ok := brokerHTTPS(policy.Issuer); !ok || len(policy.Issuer) > 1024 ||
		(policy.Policy != repository.FederationCompatibility && !policy.Policy.Valid()) ||
		(policy.VerifiedAttributeMatching && r.ProviderType != "cie") ||
		len(policy.RequiredACR) > 512 || strings.ContainsFunc(policy.RequiredACR, unicode.IsSpace) ||
		len(policy.PublicKeyPEM) > 8192 || !brokerAssuranceCompatible(r, policy) || !brokerTrustCompatible(r, policy) {
		return echo.ErrBadRequest
	}
	if policy.Federation != nil {
		if err := h.validateUpstreamRPPolicy(c.Request().Context(), r, policy); err != nil {
			return err
		}
	} else {
		if _, err := brokerSigningKey(policy); !oauthOnly && (err != nil || r.ProviderType != "apple" && !slices.Contains(strings.Fields(r.Scopes), "openid")) {
			return echo.NewHTTPError(http.StatusUnprocessableEntity, "a supported public signing key and algorithm are required")
		}
		auth, valid := brokerHTTPS(r.AuthorizationURL)
		if !valid || auth.RawQuery != "" || (r.UserinfoURL == nil && r.ProviderType != "apple" && r.ProviderType != "notion") {
			return echo.NewHTTPError(http.StatusUnprocessableEntity, "register HTTPS authorization, token and UserInfo endpoints")
		}
		if _, ok := brokerHTTPS(r.TokenURL); !ok {
			return echo.ErrUnprocessableEntity
		}
		if r.UserinfoURL != nil {
			if _, ok := brokerHTTPS(*r.UserinfoURL); !ok {
				return echo.ErrUnprocessableEntity
			}
		}
	}

	key := h.federationDigestKey()
	if len(key) == 0 {
		return echo.ErrServiceUnavailable
	}
	err = h.federationDB().ConfigureBrokerProvider(c.Request().Context(), r.OrgID, r.ID, actor, r.ProviderType, req.ExpectedRevision,
		policy, federationMAC(key, []byte("clavex/federated-subject/key-check/v1")))
	if err != nil {
		return swedenDBErr(err)
	}
	return h.BrokerIdentityPolicy(c)
}

func (h *OIDCHandler) brokerAdminProvider(c echo.Context) (*repository.FederationProvider, *models.IdentityProvider, error) {
	r, err := h.adminBrokerRegistration(c)
	if err != nil {
		return nil, nil, err
	}
	p, _, err := h.federationDB().BrokerProvider(c.Request().Context(), r.OrgID, r.ID, r.ProviderType)
	if err != nil {
		return nil, nil, swedenDBErr(err)
	}
	if p == nil {
		return nil, nil, echo.ErrNotFound
	}
	return p, r, nil
}

func (h *OIDCHandler) BrokerIdentityEnrollmentStatus(c echo.Context) error {
	p, _, err := h.brokerAdminProvider(c)
	if err != nil {
		return err
	}
	return h.federationEnrollmentStatus(c, p)
}

func (h *OIDCHandler) BrokerIdentityEnroll(c echo.Context) error {
	p, r, err := h.brokerAdminProvider(c)
	if err != nil {
		return err
	}
	org, err := h.orgs.GetByID(c.Request().Context(), p.OrgID)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	base, ok := brokerHTTPS(h.accountIssuerBase())
	if !ok || base.RawQuery != "" || base.Path != "" {
		return echo.ErrServiceUnavailable
	}
	return h.federationEnrollment(c, p, base.String()+brokerEnrollmentPath(org.Slug, r.ProviderType, r.ID))
}

func (h *OIDCHandler) BrokerIdentityDecide(c echo.Context) error {
	p, _, err := h.brokerAdminProvider(c)
	if err != nil {
		return err
	}
	return h.federationDecide(c, p)
}

func (h *OIDCHandler) BrokerIdentityRevoke(c echo.Context) error {
	p, _, err := h.brokerAdminProvider(c)
	if err != nil {
		return err
	}
	return h.federationRevoke(c, p)
}

func brokerEnrollmentPath(slug, scheme string, id uuid.UUID) string {
	route := "/national-broker/"
	if enterpriseBrokerScheme(scheme) {
		route = "/external-provider/"
	}
	return "/" + url.PathEscape(slug) + route + scheme + "/" + id.String() + "/enrollment/start"
}

func (h *OIDCHandler) BrokerIdentityEnrollmentStart(c echo.Context) error {
	req := c.Request()
	req.Body = http.MaxBytesReader(c.Response().Writer, req.Body, 1024)
	if req.URL.RawQuery != "" || req.ParseForm() != nil || len(req.PostForm) != 1 || len(req.PostForm["challenge"]) != 1 || req.PostForm.Get("challenge") == "" {
		return echo.ErrBadRequest
	}
	scheme := c.Param("scheme")
	id, err := uuidParam(c, "id")
	if err != nil || !brokerIdentityScheme(scheme) {
		return echo.ErrNotFound
	}
	ctx := req.Context()
	org, err := h.orgs.GetBySlug(ctx, c.Param("org_slug"))
	if err != nil || !org.IsActive {
		return echo.ErrNotFound
	}
	r, err := h.brokerRegistration(ctx, org.ID, id, scheme)
	if err != nil {
		return err
	}
	p, policy, err := h.federationDB().BrokerProvider(ctx, org.ID, id, scheme)
	if err != nil {
		return swedenDBErr(err)
	}
	if p == nil {
		return echo.ErrNotFound
	}
	return h.launchNationalBroker(c, r, org.Slug, "", req.PostForm.Get("challenge"), p, policy)
}
