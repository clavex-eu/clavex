package handler

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/swedenconnect"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"
)

type swedenProviderChange struct {
	ExpectedRevision int64                `json:"expected_revision"`
	Enabled          bool                 `json:"enabled"`
	Tombstoned       bool                 `json:"tombstoned"`
	Config           swedenProviderConfig `json:"configuration"`
}

func (h *OIDCHandler) SwedenProvider(c echo.Context) error {
	org, err := swedenAdminOrg(c)
	if err != nil {
		return err
	}
	legacy := h.swedenConnect
	if legacy == nil || legacy.config.TenantID != org.String() {
		return echo.ErrNotFound
	}
	active, p, err := h.federationDB().Runtime(c.Request().Context())
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	if p == nil {
		cfg, err := h.legacySwedenProvider()
		if err != nil {
			return err
		}
		return c.JSON(http.StatusOK, map[string]any{"sql_authority": active, "configuration": cfg, "client_id": legacy.config.ClientID})
	}
	if p.OrgID != org {
		return echo.ErrNotFound
	}
	pins := make([]string, 0, len(legacy.anchors))
	for pin := range legacy.anchors {
		pins = append(pins, pin)
	}
	slices.Sort(pins)
	custody := map[string]map[string]string{}
	for ref, key := range legacy.custody {
		custody[ref] = map[string]string{"purpose": key.purpose, "sha256": certFingerprint(key.cert.Raw)}
	}
	credentials, err := h.federationKeys().ListFederationCredentials(c.Request().Context(), &org, &p.ID)
	if err != nil {
		return echo.ErrServiceUnavailable
	}

	return c.JSON(http.StatusOK, map[string]any{
		"custody": custody, "managed_credentials": credentials, "trust_pins": pins, "sql_authority": active, "id": p.ID, "client_id": p.ClientID, "enabled": p.Enabled, "tombstoned": p.Tombstoned,
		"revision": p.Revision, "security_epoch": p.SecurityEpoch, "configuration": p.Configuration,
		"metadata_revision": p.MetadataRevision, "metadata_valid_until": p.ValidUntil, "refreshed_at": p.RefreshedAt,
	})
}

func (h *OIDCHandler) SwedenChangeProvider(c echo.Context) error {
	org, err := swedenAdminOrg(c)
	if err != nil {
		return err
	}
	actor, err := h.swedenActor(c)
	if err != nil {
		return err
	}
	var change swedenProviderChange
	if err := swedenDecode(c, &change); err != nil {
		return err
	}
	return h.changeSwedenProvider(c, org, actor, change, false)
}

func (h *OIDCHandler) SwedenRefreshProvider(c echo.Context) error {
	org, err := swedenAdminOrg(c)
	if err != nil {
		return err
	}
	actor, err := h.swedenActor(c)
	if err != nil {
		return err
	}
	var req struct {
		ExpectedRevision int64 `json:"expected_revision"`
	}
	if err := swedenDecode(c, &req); err != nil {
		return err
	}
	_, p, err := h.federationDB().Runtime(c.Request().Context())
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	if p == nil || p.OrgID != org {
		return echo.ErrNotFound
	}
	change := swedenProviderChange{ExpectedRevision: req.ExpectedRevision, Enabled: p.Enabled, Tombstoned: p.Tombstoned}
	if err := json.Unmarshal(p.Configuration, &change.Config); err != nil {
		return echo.ErrServiceUnavailable
	}
	return h.changeSwedenProvider(c, org, actor, change, true)
}

func (h *OIDCHandler) changeSwedenProvider(c echo.Context, org, actor uuid.UUID, change swedenProviderChange, refresh bool) error {
	ctx := c.Request().Context()
	active, p, err := h.federationDB().Runtime(ctx)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	if p == nil || p.OrgID != org {
		return echo.ErrNotFound
	}
	if !active || p.Tombstoned || change.ExpectedRevision != p.Revision || change.Tombstoned && change.Enabled || !h.validDigestKey(p) {
		return echo.ErrConflict
	}
	if h.swedenConnect == nil {
		return echo.ErrServiceUnavailable
	}
	var old swedenProviderConfig
	if err := json.Unmarshal(p.Configuration, &old); err != nil {
		return echo.ErrServiceUnavailable
	}
	if (old.hasManagedKeys() || change.Config.hasManagedKeys()) && !old.sameCredentialSlots(change.Config) {
		return echo.NewHTTPError(http.StatusConflict, "use the federation credential lifecycle to change managed references")
	}
	// Emergency disablement/tombstoning must work after metadata expiry.
	var candidate *swedenConnectRuntime
	var signers []string
	var previousFingerprint *string
	var previousUntil *time.Time
	feed := p.Metadata
	validUntil := p.ValidUntil
	var bump int
	switch {
	case !refresh && !change.Enabled && reflect.DeepEqual(change.Config, old) && c.QueryParam("validate") != "true":
		bump = 1
	default:
		feed, err = h.swedenFeed(ctx, change.Config.MetadataSource)
		if err == nil {
			candidate, err = h.swedenCandidate(ctx, org, p.ID, p.ClientID, change.Config, feed, refresh || old.sameCredentialSlots(change.Config))
		}
		sameTrust := old.Issuer == change.Config.Issuer && old.TrustPin == change.Config.TrustPin && old.MetadataSource == change.Config.MetadataSource
		if err != nil && !refresh && sameTrust {
			feed = p.Metadata
			candidate, err = h.swedenCandidate(ctx, org, p.ID, p.ClientID, change.Config, feed, refresh || old.sameCredentialSlots(change.Config))
		}
		if err != nil {
			return echo.NewHTTPError(http.StatusUnprocessableEntity, "candidate configuration or signed metadata is invalid")
		}
		validUntil = candidate.cached.ValidUntil
		signers, previousFingerprint, previousUntil = swedenAuthorityKeys(candidate)
		if old.Issuer == change.Config.Issuer && old.TrustPin == change.Config.TrustPin && validUntil.Before(p.ValidUntil) {
			return echo.NewHTTPError(http.StatusConflict, "metadata expiry regressed")
		}
		oldWithoutUI, newWithoutUI := old, change.Config
		oldWithoutUI.UI, newWithoutUI.UI = swedenconnect.MetadataUI{}, swedenconnect.MetadataUI{}
		if !reflect.DeepEqual(oldWithoutUI, newWithoutUI) || p.Enabled != change.Enabled {
			bump = 1
		}
		if !bytes.Equal(p.Metadata, feed) {
			last, err := h.swedenCandidate(ctx, org, p.ID, p.ClientID, old, p.Metadata, true)
			if err != nil || trustSignerRemoved(last, candidate) {
				bump = 1
			}
		}
	}
	if c.QueryParam("validate") == "true" {
		return c.JSON(http.StatusOK, map[string]bool{"valid": true})
	}
	cfg, err := json.Marshal(change.Config)
	if err != nil {
		return echo.ErrBadRequest
	}
	digest := sha256.Sum256(feed)
	err = h.federationDB().Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE federation_providers SET configuration=$5,enabled=$6,tombstoned=$7,
			revision=revision+1,security_epoch=security_epoch+$8,metadata=$9,metadata_digest=$10,
			metadata_revision=metadata_revision+CASE WHEN metadata_digest=$10 THEN 0 ELSE 1 END,
			metadata_valid_until=$11,refreshed_at=clock_timestamp(),
			idp_signers=COALESCE($12,idp_signers),
			previous_encryption_fingerprint=CASE WHEN $12::text[] IS NULL THEN previous_encryption_fingerprint ELSE $13 END,
			previous_encryption_until=CASE WHEN $12::text[] IS NULL THEN previous_encryption_until ELSE $14 END
			WHERE org_id=$1 AND id=$2 AND revision=$3 AND security_epoch=$4 AND NOT tombstoned`,
			org, p.ID, p.Revision, p.SecurityEpoch, cfg, change.Enabled, change.Tombstoned, bump, feed, digest[:], validUntil, signers, previousFingerprint, previousUntil)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return echo.ErrConflict
		}
		return h.federationDB().Audit(ctx, org, actor, p.ID, "provider.updated")
	})
	if err != nil {
		return swedenDBErr(err)
	}
	return h.SwedenProvider(c)
}

func swedenAuthorityKeys(r *swedenConnectRuntime) ([]string, *string, *time.Time) {
	signers := make([]string, 0, len(r.cached.SigningCertificates))
	for _, cert := range r.cached.SigningCertificates {
		signers = append(signers, certFingerprint(cert.Raw))
	}
	if r.sp.PreviousEncryptionCertificate == nil {
		return signers, nil, nil
	}
	fingerprint := certFingerprint(r.sp.PreviousEncryptionCertificate.Raw)
	return signers, &fingerprint, &r.sp.PreviousEncryptionRetireAt
}

func trustSignerRemoved(old, current *swedenConnectRuntime) bool {
	for _, cert := range old.cached.SigningCertificates {
		if !slices.ContainsFunc(current.cached.SigningCertificates, cert.Equal) {
			return true
		}
	}
	return old.cached.RedirectSSO != current.cached.RedirectSSO
}

func (h *OIDCHandler) SwedenImport(c echo.Context) error {
	org, err := swedenAdminOrg(c)
	if err != nil {
		return err
	}
	actor, err := h.swedenActor(c)
	if err != nil {
		return err
	}
	legacy := h.swedenConnect
	if legacy == nil || legacy.config.TenantID != org.String() || legacy.config.EnrolledNameID == "" {
		return echo.ErrNotFound
	}
	cfg, err := h.legacySwedenProvider()
	if err != nil {
		return err
	}
	ctx := c.Request().Context()
	active, prior, err := h.federationDB().Runtime(ctx)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	if active {
		return echo.ErrConflict
	}
	user := uuid.MustParse(legacy.config.EnrolledUserID)
	if err := h.eligibleSwedenEnrollment(ctx, org, user); err != nil {
		return err
	}
	client, err := h.clients.GetForOrg(ctx, legacy.config.ClientID, org)
	if err != nil || !client.IsActive || !client.RequirePKCE {
		return echo.ErrConflict
	}
	feed, err := readSwedenFile(legacy.config.FeedFile, swedenconnect.MetadataLimit)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	candidate, err := h.swedenCandidate(ctx, org, uuid.Nil, client.ClientID, cfg, feed, false)
	if err != nil {
		return echo.NewHTTPError(http.StatusUnprocessableEntity, "mounted configuration or trust is invalid")
	}
	key := h.federationDigestKey()
	if len(key) == 0 {
		return echo.ErrServiceUnavailable
	}
	check := federationMAC(key, []byte("clavex/federated-subject/key-check/v1"))
	digest := sha256.Sum256(feed)
	raw, err := json.Marshal(cfg)
	if err != nil {
		return echo.ErrInternalServerError
	}
	provider := &repository.FederationProvider{ID: uuid.New(), OrgID: org}
	if prior != nil {
		provider.ID = prior.ID
	}
	identity, err := h.swedenIdentity(provider, candidate, swedenconnect.Identity{NameID: legacy.config.EnrolledNameID, NameIDFormat: swedenconnect.PersistentNameID})
	if err != nil {
		return echo.ErrConflict
	}
	signers, previousFingerprint, previousUntil := swedenAuthorityKeys(candidate)
	preview := map[string]any{"tenant_id": org, "client_id": client.ClientID, "user_id": user, "configuration": cfg,
		"signing_sha256": certFingerprint(candidate.sp.SigningCertificate.Raw), "encryption_sha256": certFingerprint(candidate.sp.EncryptionCertificate.Raw)}
	if c.QueryParam("dry_run") == "true" {
		return c.JSON(http.StatusOK, preview)
	}
	err = h.federationDB().Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		active, err := repository.LockFederationCutover(ctx, tx)
		if err != nil {
			return err
		}
		if active {
			return echo.ErrConflict
		}
		if prior != nil {
			var ok bool
			err = tx.QueryRow(ctx, `SELECT EXISTS (
				SELECT 1 FROM federation_providers p JOIN federated_identity_bindings b ON b.provider_id=p.id AND b.org_id=p.org_id
				WHERE p.id=$1 AND p.org_id=$2 AND p.revision=1 AND p.configuration=$3::jsonb
				AND p.metadata_digest=$4 AND p.digest_key_check=$5
				AND b.user_id=$6 AND b.subject_digest=$7 AND b.revoked_at IS NULL)`,
				provider.ID, org, raw, digest[:], check, user, identity.Digest).Scan(&ok)
			if err != nil {
				return err
			}
			if !ok {
				return echo.ErrConflict
			}
			return nil
		}
		_, err = tx.Exec(ctx, `INSERT INTO federation_providers
			(id,org_id,client_id,selector,enabled,configuration,metadata,metadata_digest,metadata_valid_until,digest_key_check,idp_signers,previous_encryption_fingerprint,previous_encryption_until)
			VALUES ($1,$2,$3,'sweden-connect',true,$4,$5,$6,$7,$8,$9,$10,$11)`,
			provider.ID, org, client.ClientID, raw, feed, digest[:], candidate.cached.ValidUntil, check, signers, previousFingerprint, previousUntil)
		if err != nil {
			return err
		}
		if _, err := repository.InsertFederatedBinding(ctx, tx, org, provider.ID, user, actor, identity); err != nil {
			return err
		}
		return h.federationDB().Audit(ctx, org, actor, provider.ID, "provider.imported")
	})
	if err != nil {
		return swedenDBErr(err)
	}
	return h.SwedenProvider(c)
}

func (h *OIDCHandler) SwedenActivate(c echo.Context) error {
	org, err := swedenAdminOrg(c)
	if err != nil {
		return err
	}
	actor, err := h.swedenActor(c)
	if err != nil {
		return err
	}
	ctx := c.Request().Context()
	var req struct {
		ExpectedRevision int64 `json:"expected_revision"`
	}
	if err := swedenDecode(c, &req); err != nil {
		return err
	}
	active, p, err := h.federationDB().Runtime(ctx)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	if p == nil || p.OrgID != org {
		return echo.ErrNotFound
	}
	legacy := h.swedenConnect
	if active || req.ExpectedRevision != p.Revision || !h.validDigestKey(p) || legacy == nil || legacy.config.EnrolledNameID == "" {
		return echo.ErrConflict
	}
	var cfg swedenProviderConfig
	if err := json.Unmarshal(p.Configuration, &cfg); err != nil {
		return echo.ErrConflict
	}
	runtime, err := h.swedenCandidate(ctx, org, p.ID, p.ClientID, cfg, p.Metadata, false)
	if err != nil {
		return echo.ErrConflict
	}
	expected, err := h.legacySwedenProvider()
	if err != nil || !reflect.DeepEqual(expected, cfg) {
		return echo.ErrConflict
	}
	subject, err := h.swedenIdentity(p, runtime, swedenconnect.Identity{NameID: legacy.config.EnrolledNameID, NameIDFormat: swedenconnect.PersistentNameID})
	if err != nil {
		return echo.ErrConflict
	}
	localUser := uuid.MustParse(legacy.config.EnrolledUserID)
	err = h.federationDB().Transaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		active, err := repository.LockFederationCutover(ctx, tx)
		if err != nil {
			return err
		}
		if active {
			return echo.ErrConflict
		}
		if err := h.eligibleSwedenEnrollment(ctx, org, localUser); err != nil {
			return err
		}
		var binding uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT id FROM federated_identity_bindings WHERE
			org_id=$1 AND provider_id=$2 AND user_id=$3 AND digest_version=1 AND subject_digest=$4 AND revoked_at IS NULL`,
			org, p.ID, localUser, subject.Digest).Scan(&binding); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO federation_authority(singleton)
			SELECT true FROM federation_providers WHERE id=$1 AND org_id=$2 AND revision=$3 AND enabled
			AND NOT tombstoned AND metadata_valid_until>clock_timestamp()
			AND EXISTS (SELECT 1 FROM oidc_clients c WHERE c.org_id=$2 AND c.client_id=federation_providers.client_id AND c.is_active AND c.require_pkce)`, p.ID, org, p.Revision)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return echo.ErrConflict
		}
		return h.federationDB().Audit(ctx, org, actor, p.ID, "authority.activated")
	})
	if err != nil {
		return swedenDBErr(err)
	}
	return h.SwedenProvider(c)
}

func (h *OIDCHandler) eligibleSwedenEnrollment(ctx context.Context, org, user uuid.UUID) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	eligible, err := h.federationDB().EligibleUser(ctx, org, user)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	if !eligible {
		return echo.ErrForbidden
	}
	return nil
}

func (h *OIDCHandler) swedenAdminProvider(c echo.Context) (*repository.FederationProvider, error) {
	org, err := swedenAdminOrg(c)
	if err != nil {
		return nil, err
	}
	active, p, err := h.federationDB().Runtime(c.Request().Context())
	if err != nil {
		return nil, echo.ErrServiceUnavailable
	}
	if !active || p == nil || p.OrgID != org {
		return nil, echo.ErrNotFound
	}
	return p, nil
}

func (h *OIDCHandler) SwedenEnroll(c echo.Context) error {
	p, err := h.swedenAdminProvider(c)
	if err != nil {
		return err
	}
	if h.swedenConnect == nil {
		return echo.ErrServiceUnavailable
	}
	return h.federationEnrollment(c, p, h.swedenConnect.config.ExternalBase+"/swedenconnect/enrollment/start")
}

func (h *OIDCHandler) federationEnrollment(c echo.Context, p *repository.FederationProvider, start string) error {
	actor, err := h.swedenActor(c)
	if err != nil {
		return err
	}
	var req struct {
		UserID uuid.UUID `json:"user_id"`
	}
	if err := swedenDecode(c, &req); err != nil {
		return err
	}
	row, err := h.federationDB().NewEnrollment(c.Request().Context(), p, req.UserID, actor, nil)
	if errors.Is(err, repository.ErrFederationAuthority) {
		return echo.ErrForbidden
	}
	if err != nil {
		return swedenDBErr(err)
	}
	c.Response().Header().Set("Cache-Control", "no-store")
	return c.JSON(http.StatusCreated, struct {
		repository.FederationEnrollment
		StartURL string `json:"start_url"`
	}{row, start})
}

func (h *OIDCHandler) SwedenDecide(c echo.Context) error {
	p, err := h.swedenAdminProvider(c)
	if err != nil {
		return err
	}
	return h.federationDecide(c, p)
}

func (h *OIDCHandler) federationDecide(c echo.Context, p *repository.FederationProvider) error {
	actor, err := h.swedenActor(c)
	if err != nil {
		return err
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		return echo.ErrBadRequest
	}
	var req struct {
		Approve            *bool `json:"approve"`
		AuthorizeAttribute bool  `json:"authorize_attribute,omitempty"`
	}
	if err := swedenDecode(c, &req); err != nil {
		return err
	}
	cieSelector := "cie:" + p.OrgID.String() + ":" + p.UpstreamRegistrationID.String()
	if req.Approve == nil || (req.AuthorizeAttribute && p.Selector != "spid:"+p.OrgID.String() && p.Selector != cieSelector) {
		return echo.ErrBadRequest
	}
	if err := h.federationDB().DecideEnrollment(c.Request().Context(), p, id, actor, nil, *req.Approve, req.AuthorizeAttribute); err != nil {
		return swedenDBErr(err)
	}
	return c.NoContent(http.StatusNoContent)
}

func (h *OIDCHandler) SwedenRevoke(c echo.Context) error {
	p, err := h.swedenAdminProvider(c)
	if err != nil {
		return err
	}
	return h.federationRevoke(c, p)
}

func (h *OIDCHandler) federationRevoke(c echo.Context, p *repository.FederationProvider) error {
	actor, err := h.swedenActor(c)
	if err != nil {
		return err
	}
	id, err := uuid.Parse(c.Param("id"))
	if err != nil {
		return echo.ErrBadRequest
	}
	if err := h.federationDB().RevokeBinding(c.Request().Context(), p, id, actor); err != nil {
		return swedenDBErr(err)
	}
	return c.NoContent(http.StatusNoContent)
}

func (h *OIDCHandler) SwedenEnrollmentStatus(c echo.Context) error {
	p, err := h.swedenAdminProvider(c)
	if err != nil {
		return err
	}
	return h.federationEnrollmentStatus(c, p)
}

func (h *OIDCHandler) federationEnrollmentStatus(c echo.Context, p *repository.FederationProvider) error {
	ctx, cancel := context.WithTimeout(c.Request().Context(), 2*time.Second)
	defer cancel()
	var enrollments, bindings, audit json.RawMessage
	err := h.pool.QueryRow(ctx, `SELECT
		(SELECT COALESCE(jsonb_agg(to_jsonb(x)),'[]') FROM
		 (SELECT id,user_id,CASE WHEN state IN ('new','started','verified') AND expires_at<=clock_timestamp()
		   THEN 'expired' ELSE state END AS state, expires_at,created_by,decided_by,decided_at,
 CASE WHEN expires_at>clock_timestamp() THEN left(evidence->>'Digest',12) END AS evidence_reference,
 CASE WHEN expires_at>clock_timestamp() THEN evidence->>'Issuer' END AS issuer,
 CASE WHEN expires_at>clock_timestamp() THEN evidence->>'Format' END AS subject_format,
 CASE WHEN expires_at>clock_timestamp() THEN evidence->>'Assurance' END AS assurance,
 CASE WHEN expires_at>clock_timestamp() THEN evidence->>'AuthenticatedAt' END AS authenticated_at, CASE WHEN expires_at>clock_timestamp() THEN evidence ? 'VerifiedAttributeDigest' END AS verified_attribute FROM federated_identity_enrollments
		  WHERE org_id=$1 AND provider_id=$2 AND local_proof_digest IS NULL ORDER BY expires_at DESC LIMIT 100) x),
		(SELECT COALESCE(jsonb_agg(to_jsonb(x)),'[]') FROM
		 (SELECT id,user_id,issuer,subject_format,sp_scope, verified_attribute_digest IS NOT NULL AS verified_attribute_matching,created_at,created_by,revoked_at,revoked_by FROM federated_identity_bindings
		  WHERE org_id=$1 AND provider_id=$2 ORDER BY created_at DESC LIMIT 100) x),
		(SELECT COALESCE(jsonb_agg(to_jsonb(x)),'[]') FROM
		 (SELECT action,resource_id,user_id,created_at FROM audit.audit_logs WHERE org_id=$1
		  AND resource_type='federation' ORDER BY created_at DESC LIMIT 100) x)`, p.OrgID, p.ID).Scan(&enrollments, &bindings, &audit)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	return c.JSON(http.StatusOK, map[string]any{"enrollments": enrollments, "bindings": bindings, "audit": audit})
}

// SwedenEnrollmentBrowserStart accepts only the opaque, short-lived admin
// challenge. The challenge is carried to authorize in a host-only cookie.
func (h *OIDCHandler) SwedenEnrollmentBrowserStart(c echo.Context) error {
	r, err := h.resolveSweden(c.Request().Context())
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	if r == nil || r.provider == nil || c.Request().Host != r.origin.Host {
		return echo.ErrNotFound
	}
	req := c.Request()
	if req.URL.RawQuery != "" {
		return echo.ErrBadRequest
	}
	req.Body = http.MaxBytesReader(c.Response().Writer, req.Body, 1024)
	if err := req.ParseForm(); err != nil || len(req.PostForm) != 1 || len(req.PostForm["challenge"]) != 1 {
		return echo.ErrBadRequest
	}
	challenge := req.PostForm.Get("challenge")
	if len(challenge) != 52 || strings.ContainsFunc(challenge, func(ch rune) bool { return !(ch >= 'A' && ch <= 'Z' || ch >= '2' && ch <= '7') }) {
		return echo.ErrBadRequest
	}
	ctx, cancel := context.WithTimeout(req.Context(), 2*time.Second)
	defer cancel()
	org, err := h.orgs.GetByID(ctx, r.provider.OrgID)
	if err != nil || !org.IsActive {
		return echo.ErrForbidden
	}
	client, err := h.clients.GetForOrg(ctx, r.provider.ClientID, r.provider.OrgID)
	if err != nil || !client.IsActive || !client.RequirePKCE || len(client.RedirectURIs) == 0 {
		return echo.ErrForbidden
	}
	codeChallenge := sha256.Sum256([]byte(rand.Text() + rand.Text()))
	q := url.Values{"response_type": {"code"}, "client_id": {client.ClientID}, "redirect_uri": {client.RedirectURIs[0]},
		"scope": {"openid"}, "state": {rand.Text()}, "nonce": {rand.Text()},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(codeChallenge[:])}, "code_challenge_method": {"S256"},
		"prompt": {"login"}, "federation_enrollment": {"1"}}
	c.SetCookie(&http.Cookie{Name: swedenEnrollmentCookie, Value: challenge, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 60})
	c.Response().Header().Set("Cache-Control", "no-store")
	c.Response().Header().Set("Referrer-Policy", "no-referrer")
	return c.Redirect(http.StatusSeeOther, r.origin.String()+"/"+url.PathEscape(org.Slug)+"/authorize?"+q.Encode())
}
