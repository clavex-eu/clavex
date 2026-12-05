package handler

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/clavex-eu/clavex/internal/swedenconnect"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"
)

const (
	swedenEnrollmentCookie = "__Host-clavex-sweden-enrollment"
	swedenStateTTL         = 4 * time.Minute
	swedenCookiePrefix     = "__Host-clavex-sweden-"
	swedenACS              = "/swedenconnect/callback"
	swedenMetadata         = "/swedenconnect/metadata"
)

// SwedenConnectConfig is an opt-in operator file for one dedicated tenant/RP.
// PEM paths refer to independently provisioned files under existing QA custody.
type SwedenConnectConfig struct {
	ManagedCredentialsOnly                                                     bool
	TenantID, ClientID, EntityID, ExternalBase                                 string
	SigningCertFile, SigningKeyFile, EncryptionCertFile, EncryptionKeyFile     string
	NextSigningCertFile, PreviousEncryptionCertFile, PreviousEncryptionKeyFile string
	PreviousEncryptionRetireAt                                                 time.Time
	FeedFile, AnchorFile, AnchorSHA256, IdP, AuthnContext                      string
	EnrolledNameID, EnrolledUserID                                             string
	WantAssertionsSigned                                                       bool
	UI                                                                         *swedenconnect.MetadataUI
	Custody                                                                    map[string]SwedenConnectCredential
	TrustAnchors                                                               map[string]string
}

// SwedenConnectCredential assigns an opaque, tenant-bound reference to an
// already mounted certificate and key. The configuration API sees the reference.
type SwedenConnectCredential struct {
	Purpose, CertificateFile, KeyFile string
}

type swedenProvisionedKey struct {
	purpose string
	key     *rsa.PrivateKey
	cert    *x509.Certificate
}

type swedenConnectRuntime struct {
	managedCredentials bool
	identityPolicy     repository.FederatedIdentityPolicy
	custody            map[string]swedenProvisionedKey
	provider           *repository.FederationProvider
	config             SwedenConnectConfig
	sp                 swedenconnect.SP
	origin             *url.URL
	anchor             *x509.Certificate
	anchors            map[string]*x509.Certificate
	mu                 sync.Mutex
	cached             swedenconnect.IdPTrust
	digest             [sha256.Size]byte
}

type swedenTransaction struct {
	SigningFingerprint string
	Request            swedenconnect.Request
	LoginID            string
	ClientCreatedAt    time.Time
	BrowserDigest      [sha256.Size]byte
	ProviderID         uuid.UUID
	Epoch              int64
	EnrollmentID       uuid.UUID
}

func readSwedenFile(name string, max int64) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(b)) > max {
		return nil, errors.New("invalid Sweden Connect file size")
	}
	return b, nil
}

func swedenCredential(certPath, keyPath string) (*rsa.PrivateKey, *x509.Certificate, error) {
	bad := errors.New("invalid Sweden Connect credential")
	certPEM, err := readSwedenFile(certPath, 32768)
	if err != nil {
		return nil, nil, bad
	}
	keyPEM, err := readSwedenFile(keyPath, 32768)
	if err != nil {
		return nil, nil, bad
	}
	defer clear(keyPEM)
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, nil, bad
	}
	key, ok := pair.PrivateKey.(*rsa.PrivateKey)
	if !ok {
		return nil, nil, bad
	}
	return key, pair.Leaf, nil
}

func swedenTrustAnchor(path, pin string) (*x509.Certificate, error) {
	raw, err := readSwedenFile(path, 32768)
	if err != nil {
		return nil, errors.New("Sweden Connect trust anchor unavailable") //nolint:staticcheck // ST1005: Sweden Connect is the proper name of the upstream federation.
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || strings.TrimSpace(string(rest)) != "" {
		return nil, errors.New("invalid Sweden Connect trust anchor")
	}
	fingerprint := sha256.Sum256(block.Bytes)
	if pin != hex.EncodeToString(fingerprint[:]) {
		return nil, errors.New("Sweden Connect anchor pin mismatch") //nolint:staticcheck // ST1005: Sweden Connect is the proper name of the upstream federation.
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, errors.New("invalid Sweden Connect trust certificate")
	}
	return cert, nil
}
func (h *OIDCHandler) EnableSwedenConnect(file string) error {
	raw, err := readSwedenFile(file, 65536)
	if err != nil {
		return errors.New("Sweden Connect configuration unavailable") //nolint:staticcheck // ST1005: Sweden Connect is the proper name of the upstream federation.
	}
	defer clear(raw)
	var c SwedenConnectConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&c) != nil || dec.Decode(new(any)) != io.EOF {
		return errors.New("invalid Sweden Connect configuration")
	}
	origin, err := url.Parse(c.ExternalBase)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil ||
		origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" ||
		c.ExternalBase != "https://"+origin.Host || c.ClientID == "" || c.AuthnContext == "" ||
		(c.EnrolledNameID == "") != (c.EnrolledUserID == "") || len(c.EnrolledNameID) > 1024 {
		return errors.New("incomplete Sweden Connect integration")
	}
	uids := []string{c.TenantID}
	if c.EnrolledUserID != "" {
		uids = append(uids, c.EnrolledUserID)
	}
	for _, value := range uids {
		if u, err := uuid.Parse(value); err != nil || u == uuid.Nil || u.String() != value {
			return errors.New("Sweden Connect identity UUID must be canonical") //nolint:staticcheck // ST1005: Sweden Connect is the proper name of the upstream federation.
		}
	}

	var sk, ek *rsa.PrivateKey
	var sc, ec *x509.Certificate
	if !c.ManagedCredentialsOnly {
		sk, sc, err = swedenCredential(c.SigningCertFile, c.SigningKeyFile)
		if err != nil {
			return err
		}
		ek, ec, err = swedenCredential(c.EncryptionCertFile, c.EncryptionKeyFile)
		if err != nil {
			return err
		}
	} else {
		c.EnrolledNameID, c.EnrolledUserID = "", ""
	}

	anchor, err := swedenTrustAnchor(c.AnchorFile, c.AnchorSHA256)
	if err != nil {
		return err
	}

	runtime := &swedenConnectRuntime{config: c, origin: origin, anchor: anchor, sp: swedenconnect.SP{
		Tenant: c.TenantID, Application: c.ClientID, EntityID: c.EntityID, ACS: c.ExternalBase + swedenACS,
		SigningKey: sk, SigningCertificate: sc, EncryptionKey: ek, EncryptionCertificate: ec,
		WantAssertionsSigned: c.WantAssertionsSigned,
	}}
	if !c.ManagedCredentialsOnly && c.NextSigningCertFile != "" {
		raw, err := readSwedenFile(c.NextSigningCertFile, 32768)
		if err != nil {
			return errors.New("staged Sweden Connect certificate unavailable")
		}
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" || len(strings.TrimSpace(string(rest))) != 0 {
			return errors.New("invalid staged Sweden Connect certificate")
		}
		runtime.sp.NextSigningCertificate, err = x509.ParseCertificate(block.Bytes)
		if err != nil {
			return errors.New("invalid staged Sweden Connect certificate")
		}
	}
	if !c.ManagedCredentialsOnly && (c.PreviousEncryptionCertFile != "" || c.PreviousEncryptionKeyFile != "" || !c.PreviousEncryptionRetireAt.IsZero()) {
		pk, pc, err := swedenCredential(c.PreviousEncryptionCertFile, c.PreviousEncryptionKeyFile)
		if err != nil {
			return err
		}
		runtime.sp.PreviousEncryptionKey, runtime.sp.PreviousEncryptionCertificate = pk, pc
		runtime.sp.PreviousEncryptionRetireAt = c.PreviousEncryptionRetireAt
	}

	runtime.anchors = map[string]*x509.Certificate{c.AnchorSHA256: anchor}
	for pin, path := range c.TrustAnchors {
		if _, exists := runtime.anchors[pin]; exists {
			return errors.New("duplicate Sweden Connect trust anchor")
		}
		cert, err := swedenTrustAnchor(path, pin)
		if err != nil {
			return err
		}
		runtime.anchors[pin] = cert
	}

	if c.ManagedCredentialsOnly {
		h.swedenConnect = runtime
		return nil
	}

	runtime.custody = map[string]swedenProvisionedKey{
		swedenSigningRef: {"signing", sk, sc}, swedenEncryptionRef: {"encryption", ek, ec},
	}
	for ref, slot := range c.Custody {
		if !strings.HasPrefix(ref, "sweden-connect:") || len(ref) > 100 || ref == swedenSigningRef || ref == swedenEncryptionRef ||
			slot.Purpose != "signing" && slot.Purpose != "encryption" {
			return errors.New("invalid Sweden Connect custody reference")
		}
		key, cert, err := swedenCredential(slot.CertificateFile, slot.KeyFile)
		if err != nil {
			return err
		}
		runtime.custody[ref] = swedenProvisionedKey{slot.Purpose, key, cert}
	}
	h.swedenConnect = runtime
	trust, err := runtime.trust()
	if err != nil {
		return err
	}
	if _, _, err := runtime.sp.RedirectRequest(trust, c.AuthnContext, swedenconnect.PersistentNameID, "configuration-check-only"); err != nil {
		return errors.New("invalid Sweden Connect SP configuration")
	}
	return nil
}

func (r *swedenConnectRuntime) trust() (swedenconnect.IdPTrust, error) {
	if r.provider != nil {
		if !time.Now().Before(r.cached.ValidUntil) || !time.Now().Before(r.anchor.NotAfter) {
			return swedenconnect.IdPTrust{}, errors.New("verified Sweden Connect trust unavailable")
		}
		return r.cached, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	raw, err := readSwedenFile(r.config.FeedFile, swedenconnect.MetadataLimit)
	if err == nil {
		digest := sha256.Sum256(raw)
		if digest != r.digest {
			if trust, verifyErr := swedenconnect.VerifyFeed(raw, r.anchor, r.config.IdP, time.Now()); verifyErr == nil &&
				!trust.ValidUntil.Before(r.cached.ValidUntil) {
				r.cached = trust
			}
			r.digest = digest
		}
	}
	if !time.Now().Before(r.cached.ValidUntil) || !time.Now().Before(r.anchor.NotAfter) {
		return swedenconnect.IdPTrust{}, errors.New("verified Sweden Connect trust unavailable")
	}
	return r.cached, nil
}

// Start is reached only after the normal OAuth authorization request is
// admitted. No public endpoint can nominate an existing login transaction.
func (h *OIDCHandler) startSwedenConnect(c echo.Context, s *session.LoginSession) error {
	r, err := h.resolveSweden(c.Request().Context())
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	if r == nil {
		return echo.ErrForbidden
	}
	if c.Request().Host != r.origin.Host || s.PKCEChallenge == "" || s.PKCEMethod != "S256" ||
		s.ResponseType != "code" || s.ResponseMode != "" && s.ResponseMode != "query" ||
		s.AcrValues != "" || s.ClaimsParam != "" || len(s.AuthorizationDetails) != 0 ||
		s.Prompt != "" && s.Prompt != "login" || s.LoginHint != "" {
		return echo.NewHTTPError(http.StatusBadRequest, "unsupported Sweden Connect authorization request")
	}
	ctx := c.Request().Context()
	client, err := h.clients.GetForOrg(ctx, s.ClientID, uuid.MustParse(s.OrgID))
	if err != nil || !client.IsActive || !client.RequirePKCE ||
		!slices.Contains(client.RedirectURIs, s.RedirectURI) {
		return echo.NewHTTPError(http.StatusForbidden, "Sweden Connect application unavailable")
	}
	trust, err := r.trust()
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	relay, browser := rand.Text(), rand.Text()
	destination, request, err := r.sp.RedirectRequest(trust, r.config.AuthnContext, swedenconnect.PersistentNameID, relay)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	transaction := swedenTransaction{Request: request, LoginID: s.ID, ClientCreatedAt: client.CreatedAt, BrowserDigest: sha256.Sum256([]byte(browser))}
	if r.provider != nil {
		transaction.ProviderID, transaction.Epoch = r.provider.ID, r.provider.SecurityEpoch
		transaction.SigningFingerprint = certFingerprint(r.sp.SigningCertificate.Raw)
	}
	if flow, exists := c.QueryParams()["federation_enrollment"]; exists {
		if r.provider == nil || len(flow) != 1 || flow[0] != "1" {
			return echo.ErrForbidden
		}
		var challenge string
		for _, cookie := range c.Request().Cookies() {
			if cookie.Name == swedenEnrollmentCookie {
				if challenge != "" || cookie.Value == "" {
					return echo.ErrForbidden
				}
				challenge = cookie.Value
			}
		}
		c.SetCookie(&http.Cookie{Name: swedenEnrollmentCookie, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1})
		transaction.EnrollmentID, err = h.federationDB().StartEnrollment(ctx, r.provider, s.ID, challenge, h.browserLinkProof(c, r.provider.OrgID))
		if err != nil {
			return swedenDBErr(err)
		}
	}

	state, err := json.Marshal(transaction)
	if err != nil {
		return echo.ErrInternalServerError
	}
	saved, err := h.rdb.SetNX(ctx, "clavex:sweden:state:"+relay, state, swedenStateTTL).Result()
	if err != nil || !saved {
		return echo.ErrServiceUnavailable
	}
	setSwedenCookie(c, relay, browser, int(swedenStateTTL/time.Second))
	c.Response().Header().Set("Cache-Control", "no-store")
	c.Response().Header().Set("Referrer-Policy", "no-referrer")
	return c.Redirect(http.StatusFound, destination.String())
}

func setSwedenCookie(c echo.Context, relay, browser string, age int) {
	c.SetCookie(&http.Cookie{Name: swedenCookiePrefix + relay, Value: browser, Path: "/", MaxAge: age,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteNoneMode})
}

func swedenMetadataUntil(sp swedenconnect.SP, duration time.Duration) time.Time {
	until := time.Now().Add(duration)
	for _, cert := range []*x509.Certificate{sp.SigningCertificate, sp.EncryptionCertificate, sp.NextSigningCertificate} {
		if cert != nil && cert.NotAfter.Before(until) {
			until = cert.NotAfter
		}
	}
	return until
}

func (h *OIDCHandler) SwedenConnectMetadata(c echo.Context) error {
	r, err := h.resolveSweden(c.Request().Context())
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	if r == nil || c.Request().Host != r.origin.Host || r.config.UI == nil {
		return echo.ErrNotFound
	}
	b, err := r.sp.Metadata(*r.config.UI, swedenMetadataUntil(r.sp, 7*24*time.Hour))
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	return c.Blob(http.StatusOK, "application/samlmetadata+xml", b)
}

func (h *OIDCHandler) SwedenConnectACS(c echo.Context) error {
	r, err := h.resolveSweden(c.Request().Context())
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	if r == nil || c.Request().Host != r.origin.Host {
		return echo.ErrNotFound
	}
	c.Response().Header().Set("Cache-Control", "no-store")
	c.Response().Header().Set("Referrer-Policy", "no-referrer")
	req := c.Request()
	invalid := echo.NewHTTPError(http.StatusBadRequest, "invalid Sweden Connect callback")
	kind, _, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if err != nil || kind != "application/x-www-form-urlencoded" || req.URL.RawQuery != "" {
		return invalid
	}
	req.Body = http.MaxBytesReader(c.Response().Writer, req.Body, 1024*1024)
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return invalid
	}
	defer clear(body)
	form, err := url.ParseQuery(string(body))
	if err != nil || len(form) != 2 || len(form["SAMLResponse"]) != 1 || len(form["RelayState"]) != 1 {
		return invalid
	}
	relay := form.Get("RelayState")
	if len(relay) != 26 || strings.ContainsFunc(relay, func(r rune) bool { return (r < 'A' || r > 'Z') && (r < '2' || r > '7') }) {
		return invalid
	}
	var browser string
	for _, cookie := range req.Cookies() {
		if cookie.Name == swedenCookiePrefix+relay {
			if browser != "" || cookie.Value == "" {
				return invalid
			}
			browser = cookie.Value
		}
	}
	if browser == "" {
		return invalid
	}
	encoded := form.Get("SAMLResponse")
	if len(encoded) > base64.StdEncoding.EncodedLen(256<<10) {
		return invalid
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return invalid
	}
	defer clear(raw)
	ctx := req.Context()
	stateKey := "clavex:sweden:state:" + relay
	stored, err := h.rdb.Get(ctx, stateKey).Bytes()
	if err != nil {
		return invalid
	}
	var tx swedenTransaction
	dig := sha256.Sum256([]byte(browser))
	if json.Unmarshal(stored, &tx) != nil || subtle.ConstantTimeCompare(dig[:], tx.BrowserDigest[:]) != 1 {
		return invalid
	}
	if r.provider == nil && tx.ProviderID != uuid.Nil ||
		r.provider != nil && (tx.ProviderID != r.provider.ID || tx.Epoch != r.provider.SecurityEpoch) {
		return echo.ErrForbidden
	}
	trust, err := r.trust()
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	result, err := r.sp.VerifyResponse(ctx, raw, tx.Request, r.sp.ACS, trust, swedenconnect.RedisReplayStore{Client: h.rdb})
	if err != nil {
		return invalid
	}
	setSwedenCookie(c, relay, "", -1)
	if err := h.rdb.Del(ctx, stateKey).Err(); err != nil {
		return echo.ErrServiceUnavailable
	}
	login, err := h.store.ConsumeLoginSession(ctx, tx.LoginID)
	if err != nil || login == nil || login.OrgID != r.config.TenantID || login.ClientID != r.config.ClientID ||
		login.UserID != "" || login.MFAPending || login.ForceMFA || login.RequiredSPIDLevel != 0 ||
		login.RequiredCIEUpgrade || login.OID4VPPending || login.EmailOTPPending || login.PhoneOTPPending {
		return invalid
	}
	var userID uuid.UUID
	if r.provider == nil {
		if subtle.ConstantTimeCompare([]byte(result.NameID), []byte(r.config.EnrolledNameID)) != 1 {
			return echo.ErrForbidden
		}
		userID = uuid.MustParse(r.config.EnrolledUserID)
		ctx = repository.WithLegacyFederation(ctx)
	} else {
		identity, err := h.swedenIdentity(r.provider, r, result)
		if err != nil {
			return echo.ErrForbidden
		}
		if tx.EnrollmentID != uuid.Nil {
			return h.finishFederationEnrollment(c, r.provider, tx.EnrollmentID, tx.LoginID, login.OrgSlug, "sweden-connect", identity)
		}
		identities := h.federationDB()
		binding, err := identities.ResolveBinding(ctx, r.provider, identity)
		if errors.Is(err, pgx.ErrNoRows) && r.identityPolicy == repository.FederationJIT {
			if login.MaxAge > 0 && time.Now().Unix()-result.AuthenticationTime.Unix() > int64(login.MaxAge) {
				return echo.ErrForbidden
			}
			if err := h.checkSwedenLoginPolicy(ctx, c.RealIP(), login, tx.ClientCreatedAt); err != nil {
				return err
			}
			binding, err = identities.ProvisionBinding(ctx, r.provider, identity)
		}
		if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, repository.ErrFederationAuthority) {
			return echo.ErrForbidden
		}
		if err != nil {
			return echo.ErrServiceUnavailable
		}
		userID = binding.UserID
		encryptionCertificate := r.sp.EncryptionCertificate
		if result.UsedPreviousDecryption {
			encryptionCertificate = r.sp.PreviousEncryptionCertificate
		}
		signingFingerprint := tx.SigningFingerprint
		if signingFingerprint == "" {
			signingFingerprint = certFingerprint(r.sp.SigningCertificate.Raw)
		}
		ctx = repository.WithFederatedCode(ctx, repository.FederatedCodeProvenance{
			ProviderID: r.provider.ID, BindingID: binding.ID, SecurityEpoch: r.provider.SecurityEpoch, ClientCreatedAt: tx.ClientCreatedAt,
			SigningFingerprint:      signingFingerprint,
			EncryptionFingerprint:   certFingerprint(encryptionCertificate.Raw),
			IdPSigningFingerprint:   result.ResponseSigner,
			IdPAssertionFingerprint: result.AssertionSigner,
		})
	}
	c.SetRequest(req.WithContext(ctx))
	user, err := h.admitSwedenUser(ctx, c.RealIP(), login, tx.ClientCreatedAt, userID)
	if err != nil {
		return err
	}
	login.UserID = user.ID.String()
	login.AuthTime = result.AuthenticationTime.Unix()
	// Preserve the verified context in the existing audit trail without
	// translating it into MFA, acr, a privilege, or a reusable SSO cookie.
	return h.completeAuthorizedLogin(c, login, &user.ID, "login.success.swedenconnect", result.Context)
}

func (h *OIDCHandler) admitSwedenUser(ctx context.Context, ip string, login *session.LoginSession, created time.Time, userID uuid.UUID) (*models.User, error) {
	if err := h.checkSwedenLoginPolicy(ctx, ip, login, created); err != nil {
		return nil, err
	}
	tenant := uuid.MustParse(login.OrgID)
	user, err := h.users.GetByID(ctx, userID)
	if err != nil || user == nil || user.OrgID != tenant || !user.IsActive || user.MFARequired || len(user.RequiredActions) != 0 {
		return nil, echo.ErrForbidden
	}
	roles, err := h.users.FlattenRoleNames(ctx, user.ID)
	if err != nil || len(roles) != 0 {
		return nil, echo.ErrForbidden
	}
	if h.guard != nil {
		if _, locked := h.guard.IsLocked(ctx, login.OrgID, user.Email); locked {
			return nil, echo.ErrForbidden
		}
	}
	return user, nil
}

func (h *OIDCHandler) checkSwedenLoginPolicy(ctx context.Context, ip string, login *session.LoginSession, created time.Time) error {
	tenant := uuid.MustParse(login.OrgID)
	org, err := h.orgs.GetBySlug(ctx, login.OrgSlug)
	if err != nil || org == nil || org.ID != tenant || !org.IsActive || org.MFARequired {
		return echo.ErrForbidden
	}
	client, err := h.clients.GetForOrg(ctx, login.ClientID, tenant)
	if err != nil || !client.IsActive || !client.CreatedAt.Equal(created) || !client.RequirePKCE ||
		client.MFARequired || !slices.Contains(client.RedirectURIs, login.RedirectURI) {
		return echo.ErrForbidden
	}
	return h.checkFederationInteractivePolicy(ctx, ip, tenant)
}

func (h *OIDCHandler) checkFederationInteractivePolicy(ctx context.Context, ip string, tenant uuid.UUID) error {
	captcha, err := h.captchaRepo.Get(ctx, tenant)
	if err != nil || captcha != nil && captcha.IsActive {
		return echo.ErrForbidden
	}
	rule, err := h.ipRules.CheckIP(ctx, tenant, ip)
	if err != nil || rule == "deny" {
		return echo.ErrForbidden
	}
	policy, err := h.policies.LoadPolicy(ctx, tenant, nil)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	for _, rule := range policy.Rules {
		if rule.Enabled {
			return echo.ErrForbidden
		}
	}
	flows, err := repository.NewLoginFlowRepository(h.pool).ListByOrg(ctx, tenant)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	for _, flow := range flows {
		if flow.IsActive {
			return echo.ErrForbidden
		}
	}
	return nil
}
