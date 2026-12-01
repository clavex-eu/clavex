package handler

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/federation"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/clavex-eu/clavex/internal/swedenconnect"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"
)

const enterpriseSAML = "enterprise-saml"

func enterpriseSAMLPath(slug string, id uuid.UUID) string {
	return "/" + url.PathEscape(slug) + "/enterprise-saml/" + id.String()
}

type enterpriseSAMLRuntime struct {
	provider *repository.FederationProvider
	config   repository.EnterpriseSAMLConfig
	sp       swedenconnect.SP
	trust    swedenconnect.IdPTrust
	host     string
}

func (h *OIDCHandler) enterpriseSAMLRuntime(ctx context.Context, orgSlug string, p *repository.FederationProvider, cfg repository.EnterpriseSAMLConfig) (*enterpriseSAMLRuntime, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	base, ok := brokerHTTPS(h.accountIssuerBase())
	pin, err := hex.DecodeString(cfg.MetadataPin)
	if !ok || base.Path != "" || base.RawQuery != "" || err != nil || len(pin) != sha256.Size || !h.validDigestKey(p) {
		return nil, repository.ErrFederationAuthority
	}
	trust, err := swedenconnect.VerifyPinnedDescriptor(p.Metadata, [32]byte(pin), cfg.Issuer, time.Now())
	if err != nil {
		return nil, err
	}
	enc, err := federation.CredentialEncryptor(h.cfg.Auth.KeyEncryptionKey)
	if err != nil {
		return nil, err
	}
	signID, signOK := repository.ManagedCredentialID(cfg.SigningRef)
	encID, encOK := repository.ManagedCredentialID(cfg.EncryptionRef)
	if !signOK || !encOK || signID == encID {
		return nil, repository.ErrFederationAuthority
	}
	signing, err := h.federationKeys().ResolveFederationCredential(ctx, p.OrgID, p.ID, signID, repository.SAMLRequestSigning)
	if err != nil {
		return nil, err
	}
	decryption, err := h.federationKeys().ResolveFederationCredential(ctx, p.OrgID, p.ID, encID, repository.SAMLDecryption)
	if err != nil {
		return nil, err
	}
	if signing.OrgID == nil || decryption.OrgID == nil || *signing.OrgID != p.OrgID || *decryption.OrgID != p.OrgID {
		return nil, repository.ErrFederationAuthority
	}
	skey, scert, err := federation.OpenCredential(enc, signing)
	if err != nil {
		return nil, err
	}
	ekey, ecert, err := federation.OpenCredential(enc, decryption)
	if err != nil {
		return nil, err
	}
	if cfg.SigningFingerprint != "" && cfg.SigningFingerprint != signing.Fingerprint || cfg.EncryptionFingerprint != "" && cfg.EncryptionFingerprint != decryption.Fingerprint {
		return nil, repository.ErrFederationAuthority
	}
	cfg.SigningFingerprint, cfg.EncryptionFingerprint = signing.Fingerprint, decryption.Fingerprint
	path := base.String() + enterpriseSAMLPath(orgSlug, p.ID)
	sp := swedenconnect.SP{Enterprise: true, RequireEncryption: cfg.RequireEncryption, Tenant: p.OrgID.String(), Application: p.ClientID, EntityID: path + "/metadata", ACS: path + "/callback",
		SigningKey: skey, SigningCertificate: scert, EncryptionKey: ekey, EncryptionCertificate: ecert, WantAssertionsSigned: true}
	if !p.ValidUntil.IsZero() {
		trust.ValidUntil = p.ValidUntil
	}
	return &enterpriseSAMLRuntime{provider: p, config: cfg, sp: sp, trust: trust, host: base.Host}, nil
}

func (h *OIDCHandler) enterpriseSAMLPublic(c echo.Context) (*enterpriseSAMLRuntime, error) {
	ctx := c.Request().Context()
	org, err := h.orgs.GetBySlug(ctx, c.Param("org_slug"))
	if err != nil || !org.IsActive {
		return nil, echo.ErrNotFound
	}
	id, err := uuidParam(c, "id")
	if err != nil {
		return nil, err
	}
	p, err := h.federationDB().EnterpriseSAMLProvider(ctx, org.ID, id)
	if err != nil {
		return nil, echo.ErrServiceUnavailable
	}
	if p == nil || !p.Enabled || p.Tombstoned || !p.ValidUntil.After(time.Now()) {
		return nil, echo.ErrNotFound
	}
	var cfg repository.EnterpriseSAMLConfig
	if json.Unmarshal(p.Configuration, &cfg) != nil {
		return nil, echo.ErrServiceUnavailable
	}
	r, err := h.enterpriseSAMLRuntime(ctx, org.Slug, p, cfg)
	if err != nil {
		return nil, echo.ErrServiceUnavailable
	}
	if c.Request().Host != r.host {
		return nil, echo.ErrNotFound
	}
	return r, nil
}

func (h *OIDCHandler) EnterpriseSAMLMetadata(c echo.Context) error {
	r, err := h.enterpriseSAMLPublic(c)
	if err != nil {
		return err
	}
	return serveEnterpriseSAMLMetadata(c, r)
}

func serveEnterpriseSAMLMetadata(c echo.Context, r *enterpriseSAMLRuntime) error {
	metadata, err := r.sp.Metadata(swedenconnect.MetadataUI{}, swedenMetadataUntil(r.sp, 24*time.Hour))
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	c.Response().Header().Set("Cache-Control", "no-store")
	return c.Blob(http.StatusOK, "application/samlmetadata+xml", metadata)
}

func (h *OIDCHandler) EnterpriseSAMLStart(c echo.Context) error {
	r, err := h.enterpriseSAMLPublic(c)
	if err != nil {
		return err
	}
	ctx := c.Request().Context()
	if c.Request().Method == http.MethodPost {
		req := c.Request()
		req.Body = http.MaxBytesReader(c.Response().Writer, req.Body, 1024)
		if req.URL.RawQuery != "" || req.ParseForm() != nil || len(req.PostForm) != 1 || len(req.PostForm["challenge"]) != 1 {
			return echo.ErrBadRequest
		}
		return h.launchEnterpriseSAML(c, r, nil, req.PostForm.Get("challenge"))
	}
	login, err := h.store.GetLoginSession(ctx, c.QueryParam("login_session_id"))
	if err != nil || login == nil || login.OrgID != r.provider.OrgID.String() || login.OrgSlug != c.Param("org_slug") ||
		login.ClientID != r.provider.ClientID || login.ResponseType != "code" || login.PKCEChallenge == "" || login.PKCEMethod != "S256" ||
		login.AcrValues != "" || login.ClaimsParam != "" || len(login.AuthorizationDetails) != 0 ||
		login.Prompt != "" && login.Prompt != "login" || login.LoginHint != "" {
		return echo.ErrForbidden
	}
	return h.launchEnterpriseSAML(c, r, login, "")
}

func (h *OIDCHandler) launchEnterpriseSAML(c echo.Context, r *enterpriseSAMLRuntime, login *session.LoginSession, challenge string) error {
	ctx := c.Request().Context()
	p := r.provider
	client, err := h.clients.GetForOrg(ctx, p.ClientID, p.OrgID)
	if err != nil || !client.IsActive || !client.RequirePKCE || client.MFARequired ||
		len(client.EnabledLoginProviders) != 0 && !slices.Contains(client.EnabledLoginProviders, enterpriseSAML) {
		return echo.ErrForbidden
	}
	if login != nil {
		if err := h.checkSwedenLoginPolicy(ctx, c.RealIP(), login, client.CreatedAt); err != nil {
			return err
		}
	}
	relay, browser := rand.Text(), rand.Text()
	dest, request, err := r.sp.RedirectRequest(r.trust, r.config.AuthnContext, swedenconnect.PersistentNameID, relay)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	tx := swedenTransaction{Request: request, ClientCreatedAt: client.CreatedAt, ProviderID: p.ID, Epoch: p.SecurityEpoch,
		SigningFingerprint: r.config.SigningFingerprint, BrowserDigest: sha256.Sum256([]byte(browser))}
	if login != nil {
		tx.LoginID = login.ID
	} else {
		tx.LoginID = relay
		tx.EnrollmentID, err = h.federationDB().StartEnrollment(ctx, p, relay, challenge, h.browserLinkProof(c, p.OrgID))
		if err != nil {
			return swedenDBErr(err)
		}
	}
	raw, err := json.Marshal(tx)
	if err != nil {
		return echo.ErrInternalServerError
	}
	ok, err := h.rdb.SetNX(ctx, "clavex:enterprise-saml:state:"+relay, raw, swedenStateTTL).Result()
	if err != nil || !ok {
		return echo.ErrServiceUnavailable
	}
	setSPIDSessionCookie(c, "__Host-clavex-enterprise-saml-"+relay, browser, int(swedenStateTTL/time.Second), http.SameSiteNoneMode)
	c.Response().Header().Set("Cache-Control", "no-store")
	c.Response().Header().Set("Referrer-Policy", "no-referrer")
	return c.Redirect(http.StatusSeeOther, dest.String())
}

func (h *OIDCHandler) EnterpriseSAMLACS(c echo.Context) error {
	r, err := h.enterpriseSAMLPublic(c)
	if err != nil {
		return err
	}
	c.Response().Header().Set("Cache-Control", "no-store")
	c.Response().Header().Set("Referrer-Policy", "no-referrer")
	req := c.Request()
	kind, _, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if err != nil || kind != "application/x-www-form-urlencoded" || req.URL.RawQuery != "" {
		return echo.ErrBadRequest
	}
	req.Body = http.MaxBytesReader(c.Response().Writer, req.Body, 1<<20)
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return echo.ErrBadRequest
	}
	defer clear(body)
	form, err := url.ParseQuery(string(body))
	if err != nil || len(form) != 2 || len(form["RelayState"]) != 1 || len(form["SAMLResponse"]) != 1 {
		return echo.ErrBadRequest
	}
	relay := form.Get("RelayState")
	if len(relay) != 26 || strings.ContainsFunc(relay, func(r rune) bool { return !(r >= 'A' && r <= 'Z' || r >= '2' && r <= '7') }) {
		return echo.ErrBadRequest
	}
	cookie, err := c.Cookie("__Host-clavex-enterprise-saml-" + relay)
	if err != nil {
		return echo.ErrForbidden
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(form.Get("SAMLResponse"))
	if err != nil {
		return echo.ErrBadRequest
	}
	defer clear(raw)
	ctx := req.Context()
	stateKey := "clavex:enterprise-saml:state:" + relay
	saved, err := h.rdb.Get(ctx, stateKey).Bytes()
	var tx swedenTransaction
	p := r.provider
	marker := sha256.Sum256([]byte(cookie.Value))
	if err != nil || json.Unmarshal(saved, &tx) != nil || subtle.ConstantTimeCompare(marker[:], tx.BrowserDigest[:]) != 1 ||
		tx.ProviderID != p.ID || tx.Epoch != p.SecurityEpoch {
		return echo.ErrForbidden
	}
	result, err := r.sp.VerifyResponse(ctx, raw, tx.Request, r.sp.ACS, r.trust, swedenconnect.RedisReplayStore{Client: h.rdb})
	if err != nil {
		return echo.ErrForbidden
	}
	if err = h.rdb.Del(ctx, stateKey).Err(); err != nil {
		return echo.ErrServiceUnavailable
	}
	setSPIDSessionCookie(c, "__Host-clavex-enterprise-saml-"+relay, "", -1, http.SameSiteNoneMode)
	proof := models.EnterpriseSAMLTrust{Issuer: r.config.Issuer, ResponseSigner: result.ResponseSigner, AssertionSigner: result.AssertionSigner,
		SigningFingerprint: tx.SigningFingerprint, EncryptionFingerprint: r.config.EncryptionFingerprint}
	identity := repository.VerifiedFederatedIdentity{Issuer: r.config.Issuer, Protocol: "enterprise-saml2", Format: result.NameIDFormat,
		Scope: r.sp.EntityID, NameQualifier: r.config.Issuer, SPNameQualifier: r.sp.EntityID, Assurance: result.Context, AuthenticatedAt: result.AuthenticationTime,
		EnterpriseSAMLTrust: &proof}
	if result.NameIDFormat != swedenconnect.PersistentNameID || identity.DigestSubject(h.federationDigestKey(), p.OrgID, p.ID, result.NameID) != nil {
		return echo.ErrForbidden
	}
	if tx.EnrollmentID != uuid.Nil {
		return h.finishFederationEnrollment(c, p, tx.EnrollmentID, relay, c.Param("org_slug"), enterpriseSAML+":"+p.ID.String(), identity)
	}
	login, err := h.store.ConsumeLoginSession(ctx, tx.LoginID)
	if err != nil || login == nil || login.OrgSlug != c.Param("org_slug") || login.OrgID != p.OrgID.String() || login.ClientID != p.ClientID ||
		login.UserID != "" || login.MFAPending || login.ForceMFA || login.RequiredSPIDLevel != 0 || login.RequiredCIEUpgrade ||
		login.OID4VPPending || login.EmailOTPPending || login.PhoneOTPPending ||
		login.MaxAge > 0 && time.Since(result.AuthenticationTime) > time.Duration(login.MaxAge)*time.Second {
		return echo.ErrForbidden
	}
	if err := h.checkSwedenLoginPolicy(ctx, c.RealIP(), login, tx.ClientCreatedAt); err != nil {
		return err
	}
	binding, err := h.federationDB().ResolveBinding(ctx, p, identity)
	if errors.Is(err, pgx.ErrNoRows) && r.config.Policy == repository.FederationJIT {
		binding, err = h.federationDB().ProvisionBinding(ctx, p, identity)
	}
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, repository.ErrFederationAuthority) {
		return echo.ErrForbidden
	}
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	user, err := h.admitSwedenUser(ctx, c.RealIP(), login, tx.ClientCreatedAt, binding.UserID)
	if err != nil {
		return err
	}
	login.UserID = user.ID.String()
	login.AuthTime = result.AuthenticationTime.Unix()
	if result.Attributes != nil && len(r.config.AttributeMappings) > 0 {
		login.ExtraClaims = make(map[string]any)
		for source, target := range r.config.AttributeMappings {
			if values := result.Attributes.Values[source]; len(values) > 0 {
				login.ExtraClaims[target] = values
			}
		}
	}
	ctx = repository.WithFederatedCode(ctx, repository.FederatedCodeProvenance{
		ProviderID: p.ID, BindingID: binding.ID, SecurityEpoch: p.SecurityEpoch, ClientCreatedAt: tx.ClientCreatedAt,
		SigningFingerprint: proof.SigningFingerprint, EncryptionFingerprint: proof.EncryptionFingerprint,
		IdPSigningFingerprint: proof.ResponseSigner, IdPAssertionFingerprint: proof.AssertionSigner,
	})
	c.SetRequest(req.WithContext(ctx))
	return h.completeAuthorizedLogin(c, login, &user.ID, "login.success.enterprise_saml", result.Context)
}
