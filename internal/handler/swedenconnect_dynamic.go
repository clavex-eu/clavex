package handler

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/federation"
	"github.com/clavex-eu/clavex/internal/middleware"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/safehttp"
	"github.com/clavex-eu/clavex/internal/swedenconnect"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"
)

const (
	swedenOfficialFeed    = "https://md.sandbox.swedenconnect.se/metadata/mdx/role/idp.xml"
	swedenSigningRef      = "sweden-connect:signing"
	swedenEncryptionRef   = "sweden-connect:encryption"
	swedenMountedTrustRef = "sweden-connect:mounted-feed"
	swedenPrivateSector   = "http://id.elegnamnden.se/st/1.0/private-sector-sp"
	swedenPublicSector    = "http://id.elegnamnden.se/st/1.0/public-sector-sp"
)

type swedenProviderConfig struct {
	Version                    int       `json:"version"`
	EntityID                   string    `json:"entity_id"`
	ACS                        string    `json:"acs"`
	Issuer                     string    `json:"issuer"`
	MetadataSource             string    `json:"metadata_source"`
	TrustPin                   string    `json:"trust_pin"`
	SigningRef                 string    `json:"signing_ref"`
	EncryptionRef              string    `json:"encryption_ref"`
	SigningFingerprint         string    `json:"signing_sha256"`
	EncryptionFingerprint      string    `json:"encryption_sha256"`
	PreviousEncryptionRetireAt time.Time `json:"previous_encryption_retire_at,omitempty"`

	NextEncryptionRef          string    `json:"next_encryption_ref,omitempty"`
	PreviousSigningRef         string    `json:"previous_signing_ref,omitempty"`
	PreviousSigningFingerprint string    `json:"previous_signing_sha256,omitempty"`
	PreviousSigningRetireAt    time.Time `json:"previous_signing_retire_at,omitempty"`

	PreviousEncryptionRef string                   `json:"previous_encryption_ref,omitempty"`
	NextSigningRef        string                   `json:"next_signing_ref,omitempty"`
	AuthnContext          string                   `json:"authn_context"`
	IdentityPolicy        string                   `json:"identity_policy"`
	Sector                string                   `json:"sector"`
	EntityCategories      []string                 `json:"entity_categories"`
	WantAssertionsSigned  bool                     `json:"want_assertions_signed"`
	UI                    swedenconnect.MetadataUI `json:"ui"`
}

func (h *OIDCHandler) federationDB() *repository.FederatedIdentityRepository {
	return repository.NewFederatedIdentityRepository(h.pool)
}

func (h *OIDCHandler) legacySwedenProvider() (swedenProviderConfig, error) {
	r := h.swedenConnect
	if r == nil || r.config.UI == nil {
		return swedenProviderConfig{}, echo.ErrNotFound
	}
	p := swedenProviderConfig{
		Version: 1, EntityID: r.sp.EntityID, ACS: r.sp.ACS, Issuer: r.config.IdP,
		MetadataSource: swedenMountedTrustRef, TrustPin: r.config.AnchorSHA256,
		SigningRef: swedenSigningRef, EncryptionRef: swedenEncryptionRef,
		AuthnContext: r.config.AuthnContext, IdentityPolicy: "binding-only",
		SigningFingerprint: certFingerprint(r.sp.SigningCertificate.Raw), EncryptionFingerprint: certFingerprint(r.sp.EncryptionCertificate.Raw),
		PreviousEncryptionRetireAt: r.sp.PreviousEncryptionRetireAt,
		Sector:                     swedenPrivateSector, WantAssertionsSigned: r.sp.WantAssertionsSigned, UI: *r.config.UI,
	}
	if r.sp.NextSigningCertificate != nil {
		p.NextSigningRef = "sweden-connect:next-signing"
	}
	if r.sp.PreviousEncryptionKey != nil {
		p.PreviousEncryptionRef = "sweden-connect:previous-encryption"
	}
	return p, nil
}

func (h *OIDCHandler) swedenCandidate(ctx context.Context, org, provider uuid.UUID, client string, cfg swedenProviderConfig, feed []byte, runtime bool) (*swedenConnectRuntime, error) {
	return h.swedenCandidateWithTrust(ctx, org, provider, client, cfg, feed, runtime, nil)
}

func (h *OIDCHandler) swedenCandidateWithTrust(ctx context.Context, org, provider uuid.UUID, client string, cfg swedenProviderConfig, feed []byte, runtime bool, cachedTrust *swedenconnect.IdPTrust) (*swedenConnectRuntime, error) {
	legacy := h.swedenConnect
	if legacy == nil || org.String() != legacy.config.TenantID || client != legacy.config.ClientID {
		return nil, errors.New("Sweden Connect custody is unavailable for this tenant and client")
	}
	if cfg.Version != 1 || cfg.IdentityPolicy != "binding-only" || cfg.EntityID != legacy.sp.EntityID || cfg.ACS != legacy.sp.ACS ||
		(cfg.MetadataSource != swedenMountedTrustRef && cfg.MetadataSource != swedenOfficialFeed) || legacy.anchors[cfg.TrustPin] == nil {
		return nil, errors.New("unsupported Sweden Connect configuration or custody reference")
	}
	if cfg.Sector != swedenPrivateSector && cfg.Sector != swedenPublicSector {
		return nil, errors.New("unsupported Sweden Connect service sector")
	}
	if len(cfg.EntityCategories) != 0 {
		return nil, errors.New("only the pseudonymous profile without requested attributes is supported")
	}
	// The mounted Sandbox provider supports Sweden Connect assurance URIs.
	switch cfg.AuthnContext {
	case legacy.config.AuthnContext, "http://id.elegnamnden.se/loa/1.0/loa2", "http://id.elegnamnden.se/loa/1.0/loa3":
	default:
		return nil, errors.New("unsupported authentication context")
	}

	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	sign, err := h.swedenKey(ctx, org, provider, cfg.SigningRef, repository.SAMLRequestSigning)
	if err != nil {
		return nil, err
	}
	enc, err := h.swedenKey(ctx, org, provider, cfg.EncryptionRef, repository.SAMLDecryption)
	if err != nil {
		return nil, err
	}
	if cfg.SigningFingerprint != certFingerprint(sign.cert.Raw) || cfg.EncryptionFingerprint != certFingerprint(enc.cert.Raw) {
		return nil, errors.New("credential certificate fingerprint mismatch")
	}
	sp := legacy.sp
	sp.SigningKey, sp.SigningCertificate = sign.key, sign.cert
	sp.EncryptionKey, sp.EncryptionCertificate = enc.key, enc.cert
	sp.EntityCategories = []string{cfg.Sector}
	sp.WantAssertionsSigned = cfg.WantAssertionsSigned
	sp.NextSigningCertificate = nil
	if cfg.NextSigningRef != "" {
		next, err := h.swedenKey(ctx, org, provider, cfg.NextSigningRef, repository.SAMLRequestSigning)
		if err != nil && (!runtime || !errors.Is(err, pgx.ErrNoRows)) {
			return nil, err
		}
		if err == nil {
			sp.NextSigningCertificate = next.cert
		}
	}
	if cfg.NextEncryptionRef != "" && !runtime {
		if _, err := h.swedenKey(ctx, org, provider, cfg.NextEncryptionRef, repository.SAMLDecryption); err != nil {
			return nil, err
		}
	}
	sp.PreviousEncryptionKey, sp.PreviousEncryptionCertificate = nil, nil
	sp.PreviousEncryptionRetireAt = time.Time{}
	if cfg.PreviousEncryptionRef == "sweden-connect:previous-encryption" && cfg.PreviousEncryptionRetireAt.After(legacy.sp.PreviousEncryptionRetireAt) {
		return nil, errors.New("invalid mounted overlap deadline")
	}
	if cfg.PreviousEncryptionRef != "" && time.Now().Before(cfg.PreviousEncryptionRetireAt) {
		previous, err := h.swedenKey(ctx, org, provider, cfg.PreviousEncryptionRef, repository.SAMLDecryption)
		if err != nil && (!runtime || !errors.Is(err, pgx.ErrNoRows)) {
			return nil, err
		}
		if err == nil {
			sp.PreviousEncryptionKey, sp.PreviousEncryptionCertificate = previous.key, previous.cert
			sp.PreviousEncryptionRetireAt = cfg.PreviousEncryptionRetireAt
		}
	}

	r := &swedenConnectRuntime{
		origin: legacy.origin, sp: sp, managedCredentials: cfg.hasManagedKeys(), anchor: legacy.anchors[cfg.TrustPin],
		config: SwedenConnectConfig{TenantID: org.String(), ClientID: client, EntityID: cfg.EntityID, IdP: cfg.Issuer, AuthnContext: cfg.AuthnContext, UI: &cfg.UI},
	}
	if cachedTrust != nil {
		r.cached = *cachedTrust
	} else {
		trust, err := swedenconnect.VerifyFeed(feed, r.anchor, cfg.Issuer, time.Now())
		if err != nil {
			return nil, errors.New("Sweden Connect metadata verification failed")
		}
		r.cached = trust
	}

	if _, err = sp.Metadata(cfg.UI, swedenMetadataUntil(sp, 24*time.Hour)); err != nil {
		return nil, err
	}
	return r, nil
}

func (h *OIDCHandler) resolveSweden(ctx context.Context) (*swedenConnectRuntime, error) {
	if h.swedenConnect == nil {
		return nil, nil
	}
	h.swedenDynamicMu.Lock()
	cached := h.swedenDynamic
	h.swedenDynamicMu.Unlock()
	var prior *repository.FederationProvider
	if cached != nil {
		prior = cached.provider
	}
	active, p, err := h.federationDB().RuntimeWithCache(ctx, prior)
	if err != nil {
		return nil, err
	}
	if !active {
		if h.swedenConnect.config.EnrolledNameID == "" {
			return nil, nil
		}
		return h.swedenConnect, nil
	}
	if p == nil || !p.Enabled || p.Tombstoned {
		return nil, nil
	}
	if !time.Now().Before(p.ValidUntil) || !h.validDigestKey(p) {
		return nil, repository.ErrFederationAuthority
	}
	var cachedTrust *swedenconnect.IdPTrust
	if cached != nil && cached.provider.ID == p.ID && cached.provider.Revision == p.Revision &&
		cached.provider.MetadataRevision == p.MetadataRevision && bytes.Equal(cached.provider.MetadataDigest, p.MetadataDigest) {
		if !cached.managedCredentials {
			return cached, nil
		}
		if time.Now().Before(cached.cached.ValidUntil) && time.Now().Before(cached.anchor.NotAfter) {
			cachedTrust = &cached.cached
		}
	}

	digest := sha256.Sum256(p.Metadata)
	if !bytes.Equal(digest[:], p.MetadataDigest) {
		return nil, repository.ErrFederationAuthority
	}
	var cfg swedenProviderConfig
	if err := json.Unmarshal(p.Configuration, &cfg); err != nil {
		return nil, err
	}
	r, err := h.swedenCandidateWithTrust(ctx, p.OrgID, p.ID, p.ClientID, cfg, p.Metadata, true, cachedTrust)
	if err != nil {
		return nil, err
	}
	r.provider = p
	h.swedenDynamicMu.Lock()
	defer h.swedenDynamicMu.Unlock()
	if h.swedenDynamic == nil || h.swedenDynamic.provider.Revision <= p.Revision {
		h.swedenDynamic = r
	}
	return r, nil
}

func (h *OIDCHandler) federationDigestKey() []byte {
	key := h.cfg.Auth.EncryptionKey
	if key == "" {
		key = h.cfg.Auth.AdminSecret
	}
	if len(key) < 32 {
		return nil
	}
	return federationMAC([]byte(key), []byte("clavex/federated-subject/hmac-sha256/v1"))
}

func federationMAC(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func (h *OIDCHandler) validDigestKey(p *repository.FederationProvider) bool {
	key := h.federationDigestKey()
	return len(key) > 0 && subtle.ConstantTimeCompare(p.DigestKeyCheck, federationMAC(key, []byte("clavex/federated-subject/key-check/v1"))) == 1
}

// verifiedFederatedIdentity carries the verified protocol namespace and the
// v1 lookup key. It deliberately never holds a raw identifier after encoding.
type verifiedFederatedIdentity struct {
	Issuer          string
	Protocol        string
	Format          string
	Scope           string
	NameQualifier   string
	SPNameQualifier string
	Digest          []byte
	Assurance       string
	AuthenticatedAt time.Time
}

func (h *OIDCHandler) swedenIdentity(provider *repository.FederationProvider, r *swedenConnectRuntime, identity swedenconnect.Identity) (verifiedFederatedIdentity, error) {
	if identity.NameIDFormat != swedenconnect.PersistentNameID || identity.NameID == "" || len(identity.NameID) > 1024 {
		return verifiedFederatedIdentity{}, repository.ErrFederationAuthority
	}
	// The Sweden Connect verifier permits explicit equal qualifiers or their
	// omission. The canonical effective qualifiers are the trusted issuer/SP.
	i := verifiedFederatedIdentity{Issuer: r.config.IdP, Protocol: "saml2", Format: identity.NameIDFormat, Scope: r.sp.EntityID,
		NameQualifier: r.config.IdP, SPNameQualifier: r.sp.EntityID, Assurance: identity.Context, AuthenticatedAt: identity.AuthenticationTime}
	key := h.federationDigestKey()
	if len(key) == 0 {
		return i, repository.ErrFederationAuthority
	}
	b, _ := json.Marshal([]string{provider.OrgID.String(), provider.ID.String(), i.Protocol, i.Issuer, i.Format,
		i.Scope, i.NameQualifier, i.SPNameQualifier, identity.NameID})
	i.Digest = federationMAC(key, b)
	clear(b)
	return i, nil
}

func (i verifiedFederatedIdentity) addBinding(ctx context.Context, tx pgx.Tx, org, provider, user, actor uuid.UUID) (uuid.UUID, error) {
	var id uuid.UUID
	err := tx.QueryRow(ctx, `INSERT INTO federated_identity_bindings
		(org_id,provider_id,user_id,created_by,issuer,protocol,subject_format,sp_scope,name_qualifier,sp_name_qualifier,digest_version,subject_digest)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,1,$11) RETURNING id`,
		org, provider, user, actor, i.Issuer, i.Protocol, i.Format, i.Scope, i.NameQualifier, i.SPNameQualifier, i.Digest).Scan(&id)
	return id, err
}

func (h *OIDCHandler) resolveSwedenBinding(ctx context.Context, p *repository.FederationProvider, identity verifiedFederatedIdentity) (uuid.UUID, uuid.UUID, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var id, user uuid.UUID
	err := h.pool.QueryRow(ctx, `SELECT id,user_id FROM federated_identity_bindings
		WHERE org_id=$1 AND provider_id=$2 AND digest_version=1 AND subject_digest=$3 AND revoked_at IS NULL`,
		p.OrgID, p.ID, identity.Digest).Scan(&id, &user)
	return id, user, err
}

func certFingerprint(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

func swedenAdminOrg(c echo.Context) (uuid.UUID, error) {
	org, err := uuid.Parse(c.Param("org_id"))
	if err != nil {
		return org, echo.ErrBadRequest
	}
	return org, nil
}

func (h *OIDCHandler) swedenActor(c echo.Context) (uuid.UUID, error) {
	claims := middleware.GetClaims(c)
	// The public admin transport leaves the subject unset for API keys.
	if claims == nil || !claims.IsAdmin {
		return uuid.Nil, echo.ErrForbidden
	}
	id, err := uuid.Parse(claims.Subject)
	if err != nil || id == uuid.Nil {
		return uuid.Nil, echo.ErrForbidden
	}
	user, err := h.users.GetByID(c.Request().Context(), id)
	if err != nil || user == nil || !user.IsActive ||
		(!claims.IsSuperAdmin && user.OrgID.String() != claims.OrgID) {
		return uuid.Nil, echo.ErrForbidden
	}
	return id, nil
}

func swedenDecode(c echo.Context, dst any) error {
	req := c.Request()
	req.Body = http.MaxBytesReader(c.Response().Writer, req.Body, 32<<10)
	d := json.NewDecoder(req.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return echo.ErrBadRequest
	}
	var tail json.RawMessage
	if err := d.Decode(&tail); !errors.Is(err, io.EOF) {
		return echo.ErrBadRequest
	}
	return nil
}

func swedenDBErr(err error) error {
	if err == nil {
		return nil
	}
	var he *echo.HTTPError
	if errors.As(err, &he) {
		return he
	}
	if errors.Is(err, repository.ErrFederationAuthority) || errors.Is(err, pgx.ErrNoRows) {
		return echo.ErrConflict
	}
	var state interface{ SQLState() string }
	if errors.As(err, &state) && strings.HasPrefix(state.SQLState(), "23") {
		return echo.ErrConflict
	}
	return echo.ErrServiceUnavailable
}

func (h *OIDCHandler) swedenFeed(ctx context.Context, source string) ([]byte, error) {
	if source == swedenMountedTrustRef {
		return readSwedenFile(h.swedenConnect.config.FeedFile, swedenconnect.MetadataLimit)
	}
	if source != swedenOfficialFeed {
		return nil, errors.New("unapproved metadata source")
	}
	client := safehttp.Client(5*time.Second, false)
	defer client.CloseIdleConnections()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("metadata source did not return a feed")
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, swedenconnect.MetadataLimit+1))
	if err != nil || len(data) > swedenconnect.MetadataLimit {
		return nil, errors.New("invalid metadata feed size")
	}
	return data, nil
}

func (cfg swedenProviderConfig) hasManagedKeys() bool {
	for _, ref := range []string{cfg.SigningRef, cfg.EncryptionRef, cfg.NextSigningRef, cfg.NextEncryptionRef, cfg.PreviousSigningRef, cfg.PreviousEncryptionRef} {
		if _, ok := repository.ManagedCredentialID(ref); ok {
			return true
		}
	}
	return false
}

func (h *OIDCHandler) swedenKey(ctx context.Context, org, provider uuid.UUID, ref string, purpose repository.FederationKeyPurpose) (swedenProvisionedKey, error) {
	kind := "signing"
	if purpose == repository.SAMLDecryption {
		kind = "encryption"
	}
	if id, ok := repository.ManagedCredentialID(ref); ok {
		c, err := repository.NewSigningKeyRepository(h.pool).ResolveFederationCredential(ctx, org, provider, id, purpose)
		if err != nil {
			return swedenProvisionedKey{}, err
		}
		enc, err := federation.CredentialEncryptor(h.cfg.Auth.KeyEncryptionKey)
		if err != nil {
			return swedenProvisionedKey{}, err
		}
		key, cert, err := federation.OpenCredential(enc, c)
		return swedenProvisionedKey{kind, key, cert}, err
	}
	legacy := h.swedenConnect
	var result swedenProvisionedKey
	switch ref {
	case "sweden-connect:next-signing":
		result = swedenProvisionedKey{"signing", nil, legacy.sp.NextSigningCertificate}
	case "sweden-connect:previous-encryption":
		result = swedenProvisionedKey{"encryption", legacy.sp.PreviousEncryptionKey, legacy.sp.PreviousEncryptionCertificate}
	default:
		result = legacy.custody[ref]
	}
	if result.purpose != kind || result.cert == nil {
		return swedenProvisionedKey{}, errors.New("unknown or wrong-purpose federation credential")
	}
	return result, nil
}

// Presence of a managed reference makes changes to the credential slots go
// through the dedicated rotation endpoint, including rejection of PEM fallback.
func (a swedenProviderConfig) sameCredentialSlots(b swedenProviderConfig) bool {
	return a.SigningRef == b.SigningRef && a.EncryptionRef == b.EncryptionRef &&
		a.SigningFingerprint == b.SigningFingerprint && a.EncryptionFingerprint == b.EncryptionFingerprint &&
		a.NextSigningRef == b.NextSigningRef && a.NextEncryptionRef == b.NextEncryptionRef &&
		a.PreviousSigningRef == b.PreviousSigningRef && a.PreviousSigningFingerprint == b.PreviousSigningFingerprint &&
		a.PreviousSigningRetireAt.Equal(b.PreviousSigningRetireAt) &&
		a.PreviousEncryptionRef == b.PreviousEncryptionRef && a.PreviousEncryptionRetireAt.Equal(b.PreviousEncryptionRetireAt)
}
