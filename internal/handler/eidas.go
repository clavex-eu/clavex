package handler

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/eidas"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/clavex-eu/clavex/internal/tracing"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
	"github.com/rs/zerolog/log"
	"go.opentelemetry.io/otel/attribute"
	otelcodes "go.opentelemetry.io/otel/codes"
)

// EidasHandler manages the eIDAS node integration — SP config and SSO flow.
type EidasHandler struct {
	credentials *OIDCHandler
	repo        *repository.EidasRepository
	users       *repository.UserRepository
	orgs        *repository.OrgRepository
	store       *session.Store
}

func NewEidasHandler(pool *pgxpool.Pool, store *session.Store) *EidasHandler {
	return &EidasHandler{
		repo:  repository.NewEidasRepository(pool),
		users: repository.NewUserRepository(pool),
		orgs:  repository.NewOrgRepository(pool),
		store: store,
	}
}

// ── Admin CRUD ─────────────────────────────────────────────────────────────────

type upsertEidasConfigRequest struct {
	EntityID       string `json:"entity_id"        validate:"required"`
	EidasNodeURL   string `json:"eidas_node_url"   validate:"required,url"`
	ACSURL         string `json:"acs_url"          validate:"required,url"`
	IdpCertPem     string `json:"idp_cert_pem"` // eIDAS Node certificate (PEM)
	SpCertPem      string `json:"sp_cert_pem"`  // leave empty to auto-generate
	SpKeyPem       string `json:"sp_key_pem"`   // leave empty to auto-generate
	RequestedLoA   string `json:"requested_loa"`
	OrgName        string `json:"org_name"         validate:"required"`
	OrgDisplayName string `json:"org_display_name" validate:"required"`
	OrgURL         string `json:"org_url"          validate:"required,url"`
	ContactEmail   string `json:"contact_email"    validate:"required,email"`
	IsActive       bool   `json:"is_active"`
}

// GetConfig returns the eIDAS config for the org (key material is omitted).
// GET /api/v1/organizations/:org_id/eidas
func (h *EidasHandler) GetConfig(c echo.Context) error {
	orgID, err := uuidParam(c, "org_id")
	if err != nil {
		return err
	}
	cfg, err := h.repo.GetConfig(c.Request().Context(), orgID)
	if err != nil {
		return echo.ErrInternalServerError
	}
	if cfg == nil {
		return echo.NewHTTPError(http.StatusNotFound, "eIDAS not configured for this organization")
	}
	return c.JSON(http.StatusOK, cfg)
}

// UpsertConfig creates or updates the eIDAS SP config.
// If sp_cert_pem / sp_key_pem are empty, a fresh self-signed certificate is generated.
// PUT /api/v1/organizations/:org_id/eidas
func (h *EidasHandler) UpsertConfig(c echo.Context) error {
	ctx := c.Request().Context()
	orgID, err := uuidParam(c, "org_id")
	if err != nil {
		return err
	}
	var req upsertEidasConfigRequest
	if err := bindAndValidate(c, &req); err != nil {
		return err
	}
	if req.RequestedLoA == "" {
		req.RequestedLoA = eidas.LoASubstantial
	}

	existing, err := h.repo.GetConfig(ctx, orgID)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	if existing == nil && req.IdpCertPem == "" {
		return echo.NewHTTPError(http.StatusBadRequest, "IdP certificate is required")
	}
	certPEM, keyPEM := req.SpCertPem, req.SpKeyPem
	if existing != nil && keyPEM == "" && (certPEM == "" || existing.SpCertPem == certPEM) {
		certPEM = ""
	}
	if existing != nil && existing.ManagedSigningID != nil && (certPEM != "" || keyPEM != "") {
		return echo.NewHTTPError(http.StatusConflict, "the signing credential uses managed custody")
	}
	if (certPEM == "") != (keyPEM == "") {
		return echo.NewHTTPError(http.StatusBadRequest, "both SP certificate and key are required for replacement")
	}
	if existing == nil && certPEM == "" {
		newCert, newKey, err := eidas.GenerateSelfSignedCert(req.OrgName)
		if err != nil {
			return echo.ErrInternalServerError
		}
		certPEM, keyPEM = string(newCert), string(newKey)
	}
	if certPEM != "" {
		cert, err := eidasCertificate(certPEM)
		key, keyErr := parsePrivateKey([]byte(keyPEM))
		if err != nil || keyErr != nil || !key.PublicKey.Equal(cert.PublicKey) {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid SP certificate and key pair")
		}
	}

	saved, err := h.repo.Upsert(ctx, &models.EidasConfig{
		OrgID:          orgID,
		EntityID:       req.EntityID,
		EidasNodeURL:   req.EidasNodeURL,
		ACSURL:         req.ACSURL,
		IdpCertPem:     req.IdpCertPem,
		SpCertPem:      certPEM,
		SpKeyPem:       keyPEM,
		RequestedLoA:   req.RequestedLoA,
		OrgName:        req.OrgName,
		OrgDisplayName: req.OrgDisplayName,
		OrgURL:         req.OrgURL,
		ContactEmail:   req.ContactEmail,
		IsActive:       req.IsActive,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return echo.ErrConflict
	}
	if err != nil {
		log.Error().Err(err).Str("org_id", orgID.String()).Msg("eidas: upsert config failed")
		return echo.ErrInternalServerError
	}
	return c.JSON(http.StatusOK, saved)
}

// Metadata serves SAML 2.0 SP metadata XML for submission to the eIDAS node operator.
// GET /api/v1/organizations/:org_id/eidas/metadata
func (h *EidasHandler) Metadata(c echo.Context) error {
	ctx := c.Request().Context()
	orgID, err := uuidParam(c, "org_id")
	if err != nil {
		return err
	}
	cfg, err := h.repo.GetConfig(ctx, orgID)
	if err != nil || cfg == nil {
		return echo.NewHTTPError(http.StatusNotFound, "eIDAS not configured")
	}
	sp, buildErr := h.buildSP(ctx, cfg)
	if buildErr != nil {
		return buildErr
	}
	xmlBytes, err := sp.MetadataXML()
	if err != nil {
		return echo.ErrInternalServerError
	}
	return c.Blob(http.StatusOK, "application/xml; charset=utf-8", xmlBytes)
}

// ── SSO flow ───────────────────────────────────────────────────────────────────

// StartSSO initiates the eIDAS authentication flow by redirecting the browser
// to the national eIDAS Connector/Node with a signed AuthnRequest.
// GET /:org_slug/eidas/sso
func (h *EidasHandler) StartSSO(c echo.Context) error {
	ctx := c.Request().Context()
	orgSlug := c.Param("org_slug")
	ctx, span := tracing.Tracer("clavex/handler").Start(ctx, "handler.eidas.start_sso")
	defer span.End()
	span.SetAttributes(attribute.String("org_slug", orgSlug))

	loginSessionID := c.QueryParam("login_session_id")
	if loginSessionID == "" {
		span.SetStatus(otelcodes.Error, "login_session_id required")
		return echo.NewHTTPError(http.StatusBadRequest, "login_session_id required")
	}

	org, err := h.orgs.GetBySlug(ctx, orgSlug)
	if err != nil || org == nil {
		return echo.NewHTTPError(http.StatusNotFound, "organization not found")
	}
	cfg, err := h.repo.GetConfig(ctx, org.ID)
	if err != nil {
		return echo.ErrInternalServerError
	}
	if cfg == nil || !cfg.IsActive {
		return echo.NewHTTPError(http.StatusNotFound, "eIDAS not configured for this organization")
	}

	p, _, err := h.identityProvider(ctx, org.ID)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	if p != nil || cfg.ManagedSigningID != nil {
		login, err := h.store.GetLoginSession(ctx, loginSessionID)
		if err != nil || login == nil || login.OrgID != org.ID.String() || login.OrgSlug != orgSlug {
			return echo.ErrForbidden
		}
	}
	return h.eidasLaunch(c, cfg, orgSlug, loginSessionID, "", p)

}

// CallbackSSO handles the HTTP-POST from the eIDAS node with the signed SAMLResponse.
// POST /:org_slug/eidas/callback
func (h *EidasHandler) CallbackSSO(c echo.Context) error {
	ctx := c.Request().Context()
	ctx, span := tracing.Tracer("clavex/handler").Start(ctx, "handler.eidas.callback_sso")
	defer span.End()

	samlResponse := c.FormValue("SAMLResponse")
	relayState := c.FormValue("RelayState")
	if samlResponse == "" || relayState == "" {
		span.SetStatus(otelcodes.Error, "missing SAMLResponse or RelayState")
		return echo.NewHTTPError(http.StatusBadRequest, "SAMLResponse and RelayState are required")
	}

	state, err := h.store.GetEidasState(ctx, relayState)
	if err != nil || state == nil {
		span.SetStatus(otelcodes.Error, "eIDAS session expired or invalid")
		return echo.NewHTTPError(http.StatusBadRequest, "eIDAS session expired or invalid — please try again")
	}

	orgID, err := uuid.Parse(state.OrgID)
	if err != nil || state.OrgSlug != c.Param("org_slug") {
		return echo.ErrForbidden
	}
	cfg, err := h.repo.GetConfig(ctx, orgID)
	if err != nil || cfg == nil {
		return echo.ErrServiceUnavailable
	}
	p, policy, err := h.identityProvider(ctx, orgID)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	managed := p != nil || cfg.ManagedSigningID != nil
	if managed && (!cfg.IsActive || !eidasBrowserBound(c, state, relayState, cfg, p)) {
		return echo.ErrForbidden
	}
	var loginSess *session.LoginSession
	if state.EnrollmentID == uuid.Nil {
		loginSess, err = h.store.GetLoginSession(ctx, state.LoginSessionID)
		if err != nil || loginSess == nil || loginSess.OrgID != state.OrgID || loginSess.OrgSlug != state.OrgSlug {
			return echo.ErrForbidden
		}
	}

	sp, buildErr := h.buildSP(ctx, cfg)
	if buildErr != nil {
		return buildErr
	}

	identity, err := sp.ParseAssertion(samlResponse, state.RequestID, []byte(cfg.IdpCertPem))
	if err != nil {
		log.Warn().Err(err).Str("org_id", state.OrgID).Msg("eidas: assertion validation failed")
		return echo.NewHTTPError(http.StatusUnauthorized, "eIDAS authentication failed")
	}

	if state.EnrollmentID != uuid.Nil {
		if p == nil {
			return echo.ErrForbidden
		}
		verified, err := h.verifiedIdentity(p, cfg, policy, identity)
		if err != nil {
			return err
		}
		if time.Since(verified.AuthenticatedAt) > 5*time.Minute {
			return echo.ErrForbidden
		}
		verified.NationalSAMLTrust, err = eidasTrustProof(cfg, verified.Issuer)
		if err != nil {
			return err
		}
		return h.credentials.finishFederationEnrollment(c, p, state.EnrollmentID, state.RequestID, state.OrgSlug, "eidas", verified)
	}

	var user *models.User
	if p != nil {
		user, err = h.resolveManagedIdentity(c, p, cfg, policy, identity, loginSess)
		if err != nil {
			return err
		}
	}

	// Determine the email to use.
	// eIDAS does not mandate email — we synthesise a stable address from PersonIdentifier.
	org, err := h.orgs.GetBySlug(ctx, state.OrgSlug)
	if err != nil || org == nil {
		return echo.ErrInternalServerError
	}
	if p != nil {
		// The managed path only uses claims from the selected, validated
		// assertion, including when compatibility lookup is permitted.
		identity.PersonIdentifier = identity.Verified.PersonIdentifier
		identity.LevelOfAssurance = identity.Verified.Assurance
		identity.CitizenCountry = strings.ToUpper(strings.SplitN(identity.PersonIdentifier, "/", 2)[0])
	}
	email := identity.SynthesiseEmail(org.Slug + ".eidas")

	if user == nil {
		user, err = h.users.GetByEmail(ctx, orgID, email)
		if err == nil && p != nil {
			has, err := h.credentials.federationDB().HasProviderBinding(ctx, orgID, p.ID, user.ID)
			if err != nil {
				return echo.ErrServiceUnavailable
			}
			if has {
				return echo.ErrForbidden
			}
		}
		if err != nil {
			if managed && !errors.Is(err, pgx.ErrNoRows) {
				return echo.ErrServiceUnavailable
			}
			fn, ln := identity.FirstName, identity.FamilyName
			user, err = h.users.Create(ctx, orgID, email, &fn, &ln)
			if err != nil {
				return echo.NewHTTPError(http.StatusInternalServerError, "user provisioning failed")
			}
			applyAutoEnrollRole(ctx, h.orgs, h.users, orgID, user)
		}
		if managed {
			if err := h.recordNationalSAMLAuthority(c, cfg, p, uuid.Nil, policy.Issuer, loginSess); err != nil {
				return err
			}
		}
	}

	if !user.IsActive {
		return echo.NewHTTPError(http.StatusForbidden, "account disabled")
	}

	// OpenID Connect for Identity Assurance 1.0: store eIDAS verification evidence.
	storeIDAMetadata(h.users, user.ID, eidasIDAMetadata(identity.LevelOfAssurance, identity.CitizenCountry))

	// Update the login session and resume the OIDC authorize flow.
	loginSess.UserID = user.ID.String()
	loginSess.MFAPending = false
	if err := h.store.SaveLoginSession(ctx, loginSess, 5*time.Minute); err != nil {
		return echo.ErrInternalServerError
	}

	resumeURL := "/" + state.OrgSlug + "/authorize/resume?login_session_id=" + state.LoginSessionID
	return c.Redirect(http.StatusFound, resumeURL)
}

// ── Private helpers ────────────────────────────────────────────────────────────

// buildSP constructs an eidas.ServiceProvider from a stored EidasConfig.
func (h *EidasHandler) buildSP(ctx context.Context, cfg *models.EidasConfig) (*eidas.ServiceProvider, error) {
	cert, key, err := h.signingMaterial(ctx, cfg)
	if err != nil {
		return nil, err
	}

	sp := eidas.New(eidas.SPConfig{
		EntityID:                    cfg.EntityID,
		AssertionConsumerServiceURL: cfg.ACSURL,
		OrgName:                     cfg.OrgName,
		OrgDisplayName:              cfg.OrgDisplayName,
		OrgURL:                      cfg.OrgURL,
		ContactEmail:                cfg.ContactEmail,
		Certificate:                 cert,
		PrivateKey:                  key,
		EidasNodeURL:                cfg.EidasNodeURL,
		RequestedLoA:                cfg.RequestedLoA,
	})
	return sp, nil
}

// randomHex returns n cryptographically random bytes as a lower-case hex string.
func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// parsePrivateKey parses a PKCS#1 RSA private key from PEM.
func parsePrivateKey(keyPEM []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, echo.NewHTTPError(http.StatusPreconditionFailed, "SP private key not configured")
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}
