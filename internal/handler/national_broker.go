package handler

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/bundid"
	"github.com/clavex-eu/clavex/internal/cie"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"
)

func brokerScheme(scheme string) bool { return scheme == "cie" || scheme == "bundid" }

func brokerAssuranceCompatible(r *models.IdentityProvider, policy repository.NationalBrokerPolicy) bool {
	required := r.RoleClaimMappings["__assurance_level__"]
	return r.ProviderType != "bundid" || required == "" || required == policy.RequiredACR
}

func (h *OIDCHandler) managedBrokerStart(c echo.Context, registration *models.IdentityProvider, login *session.LoginSession) (bool, error) {
	p, policy, err := h.federationDB().BrokerProvider(c.Request().Context(), registration.OrgID, registration.ID, registration.ProviderType)
	if err != nil {
		return true, echo.ErrServiceUnavailable
	}
	if p == nil {
		return false, nil
	}
	if login.OrgID != registration.OrgID.String() || login.OrgSlug != c.Param("org_slug") {
		return true, echo.ErrForbidden
	}
	return true, h.launchNationalBroker(c, registration, login.OrgSlug, login.ID, "", p, policy)
}

func (h *OIDCHandler) fenceLegacyBrokerCallback(ctx context.Context, registration *models.IdentityProvider) error {
	p, _, err := h.federationDB().BrokerProvider(ctx, registration.OrgID, registration.ID, registration.ProviderType)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	if p != nil {
		return echo.ErrForbidden
	}
	return nil
}

func (h *OIDCHandler) brokerCallbackURL(slug string, p *models.IdentityProvider) (string, error) {
	base, ok := brokerHTTPS(h.accountIssuerBase())
	if !ok || base.RawQuery != "" || base.Path != "" || !brokerIdentityScheme(p.ProviderType) {
		return "", errNationalBrokerProof
	}
	route := p.ProviderType
	if enterpriseBrokerScheme(route) {
		route = "idp"
	}
	return base.String() + "/" + url.PathEscape(slug) + "/" + route + "/" + p.ID.String() + "/callback", nil
}

func (h *OIDCHandler) launchNationalBroker(c echo.Context, registration *models.IdentityProvider, slug, login, challenge string,
	p *repository.FederationProvider, policy repository.NationalBrokerPolicy) error {
	if !p.Enabled || p.Tombstoned || !registration.IsActive || !h.validDigestKey(p) || !brokerAssuranceCompatible(registration, policy) || !brokerTrustCompatible(registration, policy) {
		return echo.ErrForbidden
	}
	redirect, err := h.brokerCallbackURL(slug, registration)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	expected, _ := url.Parse(redirect)
	if expected.Host != c.Request().Host {
		return echo.ErrForbidden
	}
	ctx := c.Request().Context()
	var upstream *upstreamFederationRuntime
	var dest *url.URL
	var ok bool
	wireID := registration.ClientID
	cs := strings.Fields(registration.Scopes)
	_, oauthOnly := oauthAccounts[registration.ProviderType]
	if policy.Federation != nil {
		upstream, err = h.prepareUpstreamFederation(ctx, registration, slug, p, policy, true)
		if err != nil {
			return echo.ErrServiceUnavailable
		}
		wireID, cs = upstream.proof.ClientID, strings.Fields(upstream.scope)
	} else {
		dest, ok = brokerHTTPS(registration.AuthorizationURL)
		if !ok || dest.RawQuery != "" {
			return echo.ErrServiceUnavailable
		}
		if !oauthOnly {
			if _, err := brokerSigningKey(policy); err != nil || registration.ProviderType != "apple" && !slices.Contains(cs, "openid") {
				return echo.ErrServiceUnavailable
			}
		}
	}

	state, nonce, verifier, marker := rand.Text(), rand.Text(), rand.Text()+rand.Text(), rand.Text()
	codeChallenge := sha256.Sum256([]byte(verifier))
	query := url.Values{"response_type": {"code"}, "response_mode": {"query"}, "client_id": {wireID}, "redirect_uri": {redirect},
		"state": {state}, "nonce": {nonce}, "scope": {strings.Join(cs, " ")}, "code_challenge": {base64.RawURLEncoding.EncodeToString(codeChallenge[:])}, "code_challenge_method": {"S256"}}
	if oauthOnly {
		query.Del("nonce")
		query.Del("response_mode")
	}

	if registration.ProviderType == "apple" {
		query.Set("response_mode", "form_post")
	}
	if registration.ProviderType == "notion" {
		query.Set("owner", "user")
	}

	if policy.RequiredACR != "" {
		query.Set("acr_values", policy.RequiredACR)
	}
	hash := sha256.Sum256([]byte(marker))
	stored := &session.IDPState{ProviderID: registration.ID.String(), LoginSessionID: login, OrgSlug: slug, CodeVerifier: verifier, Nonce: nonce,
		OrgID: registration.OrgID, ManagedProviderID: p.ID, Epoch: p.SecurityEpoch, RegistrationAt: registration.UpdatedAt,
		StartedAt: time.Now(), BrowserDigest: hash[:], RedirectURI: redirect}
	if challenge != "" {
		if !oauthOnly && registration.ProviderType != "apple" {
			query.Set("max_age", "0")
			query.Set("prompt", "login")
		}
		stored.EnrollmentID, err = h.federationDB().StartEnrollment(ctx, p, state, challenge, h.browserLinkProof(c, p.OrgID))
		if err != nil {
			return swedenDBErr(err)
		}
	}
	location := ""
	if upstream != nil {
		location, err = upstream.authorize(ctx, query)
		if err != nil {
			return echo.ErrServiceUnavailable
		}
		stored.UpstreamFederation = &upstream.proof
	} else {
		dest.RawQuery = query.Encode()
		location = dest.String()
	}

	if err := h.store.SaveIDPState(ctx, state, stored); err != nil {
		return echo.ErrServiceUnavailable
	}
	setSPIDSessionCookie(c, "__Host-clavex-national-broker-"+state, marker, 600, brokerCookieMode(registration.ProviderType))
	c.Response().Header().Set("Cache-Control", "no-store")
	c.Response().Header().Set("Referrer-Policy", "no-referrer")
	return c.Redirect(http.StatusSeeOther, location)
}

func (h *OIDCHandler) managedBrokerCallback(c echo.Context, registrations *repository.IDPRepository, scheme, state, code string,
	data *session.IDPState, registration *models.IdentityProvider) error {
	ctx := c.Request().Context()
	p, policy, err := h.federationDB().BrokerProvider(ctx, registration.OrgID, registration.ID, scheme)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	if p == nil || !p.Enabled || !brokerAssuranceCompatible(registration, policy) || !brokerTrustCompatible(registration, policy) || p.ID != data.ManagedProviderID || p.SecurityEpoch != data.Epoch || !h.validDigestKey(p) ||
		registration.OrgID != data.OrgID || !registration.UpdatedAt.Equal(data.RegistrationAt) {
		return echo.ErrForbidden
	}
	query := c.QueryParams()
	if scheme == "apple" && c.Request().Method == http.MethodPost {
		query = c.Request().PostForm
	} else if c.Request().Method != http.MethodGet {
		return echo.ErrBadRequest
	}
	if len(query["state"]) != 1 || len(query["code"]) != 1 {
		return echo.ErrBadRequest
	}
	if issuers, exists := query["iss"]; exists && (len(issuers) != 1 || issuers[0] != policy.Issuer) {
		return echo.ErrForbidden
	}

	cookie, err := c.Cookie("__Host-clavex-national-broker-" + state)
	if err != nil {
		return echo.ErrForbidden
	}
	setSPIDSessionCookie(c, "__Host-clavex-national-broker-"+state, "", -1, brokerCookieMode(scheme))
	hash := sha256.Sum256([]byte(cookie.Value))
	if subtle.ConstantTimeCompare(hash[:], data.BrowserDigest) != 1 {
		return echo.ErrForbidden
	}
	redirect, err := h.brokerCallbackURL(data.OrgSlug, registration)
	if err != nil || redirect != data.RedirectURI {
		return echo.ErrForbidden
	}
	expected, _ := url.Parse(redirect)
	if c.Request().Host != expected.Host {
		return echo.ErrForbidden
	}
	var upstream *upstreamFederationRuntime
	var secret string
	if policy.Federation != nil {
		if data.UpstreamFederation == nil || !data.UpstreamFederation.ExpiresAt.After(time.Now()) {
			return echo.ErrForbidden
		}
		upstream, err = h.prepareUpstreamFederation(ctx, registration, data.OrgSlug, p, policy, false)
		if err != nil || !equivalentUpstreamProof(upstream.proof, *data.UpstreamFederation) {
			return echo.ErrForbidden
		}
		if data.UpstreamFederation.ExpiresAt.Before(upstream.proof.ExpiresAt) {
			upstream.proof.ExpiresAt = data.UpstreamFederation.ExpiresAt
		}
	} else {
		if data.UpstreamFederation != nil {
			return echo.ErrForbidden
		}
		secret, err = registrations.NationalBrokerSecret(ctx, registration.OrgID, registration.ID, registration.UpdatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return echo.ErrForbidden
		}
		if err != nil {
			return echo.ErrServiceUnavailable
		}
		if scheme == "apple" {
			team, keyID, key, err := registrations.AppleBrokerMaterial(ctx, registration)
			if err != nil {
				return echo.ErrServiceUnavailable
			}
			secret, err = generateAppleClientSecret(registration.ClientID, team, keyID, key)
			if err != nil {
				return echo.ErrServiceUnavailable
			}
		}

	}

	protocol, format := "oidc", "sub"
	var claims nationalBrokerClaims
	var profile map[string]any
	if upstream != nil {
		claims, profile, err = upstream.exchange(ctx, registration, policy, code, redirect, data)
	} else if account, ok := oauthAccounts[scheme]; ok {
		protocol, format = "oauth2", "account_id"
		claims, profile, err = authenticateOAuthAccount(ctx, upstreamHTTPClient, registration, account, code, secret, redirect, data.CodeVerifier)
	} else {
		claims, profile, err = verifiedNationalBrokerResponse(ctx, upstreamHTTPClient, registration, policy, code, secret,
			redirect, data.CodeVerifier, data.Nonce, data.StartedAt, data.EnrollmentID != uuid.Nil && scheme != "apple")
	}
	if err != nil || !brokerTenantClaimMatches(scheme, policy.Issuer, claims.TenantID) {
		return echo.ErrUnauthorized
	}
	proof := &models.BrokerCodeAuthority{RegistrationID: registration.ID, Scheme: scheme, SettingsAt: registration.UpdatedAt,
		Issuer: claims.Issuer, Audience: registration.ClientID}
	if upstream != nil {
		proof.Federation = &upstream.proof
	}
	if protocol != "oidc" {
		proof.Protocol = protocol
	}
	identity := repository.VerifiedFederatedIdentity{Issuer: claims.Issuer, Protocol: protocol, Format: format, Scope: registration.ClientID,
		Assurance: claims.ACR, BrokerTrust: proof}
	if claims.AuthenticatedAt != nil {
		identity.AuthenticatedAt = claims.AuthenticatedAt.Time
	}
	if err := identity.DigestSubject(h.federationDigestKey(), p.OrgID, p.ID, claims.Subject); err != nil {
		return echo.ErrForbidden
	}
	if scheme == "cie" && policy.VerifiedAttributeMatching {
		fiscal := strings.ToUpper(claims.FiscalNumber)
		if strings.HasPrefix(fiscal, "TINIT-") && len(fiscal) == 22 &&
			!strings.ContainsFunc(fiscal[6:], func(c rune) bool { return !(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') }) {
			attr := repository.VerifiedFederatedIdentity{Issuer: identity.Issuer, Protocol: identity.Protocol, Format: "cie:fiscal_number", Scope: identity.Scope}
			if err := attr.DigestSubject(h.federationDigestKey(), p.OrgID, p.ID, fiscal); err != nil {
				return echo.ErrForbidden
			}
			identity.VerifiedAttributeDigest = attr.Digest
		}
	}

	if data.EnrollmentID != uuid.Nil {
		return h.finishFederationEnrollment(c, p, data.EnrollmentID, state, data.OrgSlug, scheme+":"+registration.ID.String(), identity)
	}
	login, err := h.store.GetLoginSession(ctx, data.LoginSessionID)
	if err != nil || login == nil || login.OrgID != p.OrgID.String() || login.OrgSlug != data.OrgSlug {
		return echo.ErrForbidden
	}
	binding, err := h.federationDB().ResolveBinding(ctx, p, identity)
	if errors.Is(err, pgx.ErrNoRows) && len(identity.VerifiedAttributeDigest) != 0 {
		binding, err = h.federationDB().ResolveVerifiedAttribute(ctx, p, identity)
	}
	provision := errors.Is(err, pgx.ErrNoRows) && policy.Policy == repository.FederationJIT && !login.RequiredCIEUpgrade

	if err != nil && !provision && !(errors.Is(err, pgx.ErrNoRows) && policy.Policy == repository.FederationCompatibility) {
		if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, repository.ErrFederationAuthority) {
			return echo.ErrForbidden
		}
		return echo.ErrServiceUnavailable
	}

	if login.RequiredCIEUpgrade {
		if scheme != "cie" || binding.ID == uuid.Nil || login.UserID != binding.UserID.String() || policy.RequiredACR == "" {
			return echo.ErrForbidden
		}
		login.UserID, login.RequiredCIEUpgrade = "", false
	}
	if login.AcrValues != "" && (claims.ACR == "" || !slices.Contains(strings.Fields(login.AcrValues), claims.ACR)) {
		return echo.ErrForbidden
	}
	if login.MaxAge > 0 && (claims.AuthenticatedAt == nil || time.Since(identity.AuthenticatedAt) > time.Duration(login.MaxAge)*time.Second) {
		return echo.ErrForbidden
	}
	auth := &models.FederatedCodeProvenance{Broker: proof, BindingID: binding.ID}
	if err := h.recordNationalAuthority(c, p.OrgID, scheme, p, auth, login); err != nil {
		return err
	}
	user := binding.UserID
	switch {
	case provision:
		legacyAlias, _, _ := brokerLegacyProfile(scheme, profile)
		if enterpriseBrokerScheme(scheme) {
			legacyAlias = brokerProfileEmail(registration, profile)
			if legacyAlias == "" && registration.ProviderType == "apple" {
				legacyAlias = brokerProfileEmail(registration, claims.Signed)
			}
		}
		binding, err = h.federationDB().ProvisionBrokerBinding(ctx, p, identity, legacyAlias)
		if err != nil {
			return swedenDBErr(err)
		}
		user, auth.BindingID = binding.UserID, binding.ID
	case binding.ID == uuid.Nil:
		if enterpriseBrokerScheme(scheme) {
			user, err = h.enterpriseCompatibilityUser(ctx, p, registration, profile, claims)
			if err != nil {
				if errors.Is(err, repository.ErrFederationAuthority) {
					return echo.ErrForbidden
				}
				return echo.ErrServiceUnavailable
			}
		} else {
			user, err = h.brokerCompatibilityUser(ctx, p, registration, profile)
		}
		if err != nil {
			return err
		}
	}
	if enterpriseBrokerScheme(scheme) && policy.MapRoles && protocol == "oidc" && binding.ID != uuid.Nil && !provision {
		auth.Broker.RoleNames = brokerMappedRoles(registration, claims.Signed)
	}

	if scheme == "cie" {
		login.LastCIEProviderID = registration.ID.String()
	}
	login.UserID = user.String()
	login.AcrValues = claims.ACR
	if !identity.AuthenticatedAt.IsZero() {
		login.AuthTime = identity.AuthenticatedAt.Unix()
	}
	if err := h.store.SaveLoginSession(ctx, login, 5*time.Minute); err != nil {
		return echo.ErrServiceUnavailable
	}
	return c.Redirect(http.StatusSeeOther, "/"+url.PathEscape(login.OrgSlug)+"/authorize/resume?login_session_id="+url.QueryEscape(data.LoginSessionID))
}

func brokerLegacyProfile(scheme string, raw map[string]interface{}) (email, first, last string) {
	switch scheme {
	case "cie":
		v := cie.ParseUserInfo(raw)
		return v.Email, v.FirstName, v.LastName
	case "bundid":
		v := bundid.ParseUserInfo(raw)
		return v.Email, v.FirstName, v.LastName
	}
	return "", "", ""
}

func (h *OIDCHandler) brokerCompatibilityUser(ctx context.Context, p *repository.FederationProvider, registration *models.IdentityProvider, raw map[string]interface{}) (uuid.UUID, error) {
	email, first, last := brokerLegacyProfile(registration.ProviderType, raw)
	if email == "" {
		return uuid.Nil, echo.ErrForbidden
	}
	user, err := h.users.GetByEmail(ctx, p.OrgID, email)
	switch {
	case err == nil:
		exists, err := h.federationDB().HasProviderBinding(ctx, p.OrgID, p.ID, user.ID)
		if err != nil {
			return uuid.Nil, echo.ErrServiceUnavailable
		}
		if exists || !user.IsActive {
			return uuid.Nil, echo.ErrForbidden
		}
	case errors.Is(err, pgx.ErrNoRows) && registration.AllowJIT:
		user, err = h.users.Create(ctx, p.OrgID, email, &first, &last)
		if err != nil {
			return uuid.Nil, swedenDBErr(err)
		}
		applyAutoEnrollRole(ctx, h.orgs, h.users, p.OrgID, user)
	case errors.Is(err, pgx.ErrNoRows):
		return uuid.Nil, echo.ErrForbidden
	default:
		return uuid.Nil, echo.ErrServiceUnavailable
	}
	return user.ID, nil
}

func brokerCookieMode(scheme string) http.SameSite {
	if scheme == "apple" {
		return http.SameSiteNoneMode
	}
	return http.SameSiteLaxMode
}

func equivalentUpstreamProof(a, b models.UpstreamFederationProof) bool {
	a.ExpiresAt, b.ExpiresAt = time.Time{}, time.Time{}
	return a == b
}
