package handler

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/federation"
	"github.com/clavex-eu/clavex/internal/models"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/clavex-eu/clavex/internal/session"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jws"
)

type upstreamFederationRuntime struct {
	rp        federation.RPEntity
	op        federation.UpstreamOP
	peer, own federation.UpstreamChain
	resolver  *federation.Resolver
	proof     models.UpstreamFederationProof
	scope     string
}

func (h *OIDCHandler) rpEntity(ctx context.Context, reg *models.IdentityProvider, org *models.Organization, policy repository.NationalBrokerPolicy) (federation.RPEntity, federation.AuthorityView, error) {
	var entity federation.RPEntity
	view, err := h.openIDFederationAuthority(ctx, org)
	if err != nil || !view.Config.Enabled || policy.Federation == nil ||
		!slices.Contains(view.Config.TrustAnchors, policy.Federation.Anchor) || len(view.Config.AuthorityHints) == 0 {
		return entity, view, repository.ErrFederationAuthority
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	key, err := repository.NewSigningKeyRepository(h.pool).ResolveOpenIDFederationSigner(ctx, &reg.OrgID, policy.Federation.SigningCredentialID)
	if err != nil {
		return entity, view, err
	}
	enc, err := federation.CredentialEncryptor(h.cfg.Auth.KeyEncryptionKey)
	if err != nil {
		return entity, view, err
	}
	signer, _, err := federation.OpenCredential(enc, key)
	if err != nil {
		return entity, view, err
	}
	redirect, err := h.brokerCallbackURL(org.Slug, reg)
	if err != nil {
		return entity, view, err
	}
	return federation.RPEntity{ID: strings.TrimSuffix(redirect, "/callback") + "/federation", Redirect: redirect,
		Name: reg.Name, Scopes: strings.Join(strings.Fields(reg.Scopes), " "), Mode: policy.Federation.Mode,
		Hints: view.Config.AuthorityHints, Signer: signer, KID: "federation:" + key.ID.String()}, view, nil
}

func (h *OIDCHandler) prepareUpstreamFederation(ctx context.Context, reg *models.IdentityProvider, slug string, p *repository.FederationProvider, policy repository.NationalBrokerPolicy, renew bool) (*upstreamFederationRuntime, error) {
	ctx, cancel := context.WithTimeout(ctx, 22*time.Second)
	defer cancel()
	org, err := h.orgs.GetBySlug(ctx, slug)
	if err != nil || !org.IsActive || org.ID != reg.OrgID {
		return nil, repository.ErrFederationAuthority
	}
	entity, view, err := h.rpEntity(ctx, reg, org, policy)
	if err != nil {
		return nil, err
	}
	resolver := view.UpstreamResolver(org.Slug, org.ConformanceMode)
	op, peer, err := resolver.ResolveUpstreamOP(ctx, policy.Issuer, entity.Mode, policy.Federation.Anchor, policy.Federation.RequiredTrustMarks)
	if err != nil {
		return nil, err
	}
	own, err := resolver.ResolveLocalRP(ctx, entity, peer.Anchor)
	if err != nil {
		return nil, err
	}
	effectiveScope := upstreamEffectiveScope(op, own)
	scope := strings.Fields(effectiveScope)
	if !slices.Contains(scope, "openid") {
		return nil, repository.ErrFederationAuthority
	}

	proof := models.UpstreamFederationProof{AuthorityVersion: view.Version, ExpiresAt: time.Unix(min(peer.ExpiresAt, own.ExpiresAt), 0),
		SigningCredentialID: policy.Federation.SigningCredentialID, ClientID: entity.ID, Mode: entity.Mode, MetadataDigest: upstreamAdmissionDigest(op, peer, own, effectiveScope), SecurityEpoch: p.SecurityEpoch}
	if entity.Mode == "explicit" {
		db := h.federationDB()
		lease, err := db.UpstreamFederationLease(ctx, p)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
		if lease.Epoch != p.SecurityEpoch || lease.AuthorityVersion != view.Version || lease.Digest != proof.MetadataDigest || !lease.Expires.After(time.Now()) {
			if !renew {
				return nil, repository.ErrFederationAuthority
			}
			attempt, err := db.ReserveUpstreamRegistration(ctx, p, view.Version)
			if err != nil {
				return nil, err
			}
			registration, err := resolver.RegisterUpstreamRP(ctx, entity, op, peer, own)
			if err != nil {
				return nil, err
			}
			if slices.ContainsFunc(strings.Fields(registration.Scope), func(s string) bool { return !slices.Contains(scope, s) }) {
				return nil, repository.ErrFederationAuthority
			}
			lease = repository.UpstreamFederationLease{ClientID: registration.ClientID, Scope: registration.Scope, Epoch: p.SecurityEpoch,
				AuthorityVersion: view.Version, Digest: proof.MetadataDigest, Expires: time.Unix(registration.ExpiresAt, 0)}
			if err = db.CompleteUpstreamRegistration(ctx, p, attempt, lease); err != nil {
				return nil, err
			}
		}
		effectiveScope = lease.Scope
		proof.ClientID = lease.ClientID
		if lease.Expires.Before(proof.ExpiresAt) {
			proof.ExpiresAt = lease.Expires
		}
	}
	return &upstreamFederationRuntime{rp: entity, op: op, peer: peer, own: own, resolver: resolver, proof: proof, scope: effectiveScope}, nil
}

func (u *upstreamFederationRuntime) assertion(audience string) (string, error) {
	now := time.Now().Unix()
	raw, err := federation.SignRPJWT(u.rp.Signer, u.rp.KID, "JWT", map[string]any{
		"iss": u.proof.ClientID, "sub": u.proof.ClientID, "aud": audience, "iat": now, "exp": now + 60, "jti": rand.Text()}, nil)
	return string(raw), err
}

func (u *upstreamFederationRuntime) authorize(ctx context.Context, params url.Values) (string, error) {
	now := time.Now().Unix()
	claims := map[string]any{"iss": u.proof.ClientID, "aud": u.op.Issuer, "iat": now, "exp": now + 90, "jti": rand.Text()}
	for key, values := range params {
		claims[key] = values[0]
	}
	var headers map[string]any
	if u.proof.Mode == "automatic" && u.op.PAR != "" {
		headers = map[string]any{"trust_chain": u.own.Statements, "peer_trust_chain": u.peer.Statements}
	}
	raw, err := federation.SignRPJWT(u.rp.Signer, u.rp.KID, "oauth-authz-req+jwt", claims, headers)
	if err != nil {
		return "", err
	}
	target, _ := url.Parse(u.op.Authorization)
	query := target.Query()
	query.Set("client_id", u.proof.ClientID)
	if u.op.RequirePAR || len(raw) > 2800 && u.op.PAR != "" {
		assertion, err := u.assertion(u.op.PAR)
		if err != nil {
			return "", err
		}
		form := url.Values{"client_id": {u.proof.ClientID}, "request": {string(raw)},
			"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {assertion}}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.op.PAR, strings.NewReader(form.Encode()))
		if err != nil {
			return "", err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		var reply struct {
			URI     string `json:"request_uri"`
			Expires int64  `json:"expires_in"`
		}
		if err = readBrokerResponse(u.resolver.ProtocolHTTPClient(), req, &reply, http.StatusCreated); err != nil ||
			!strings.HasPrefix(reply.URI, "urn:ietf:params:oauth:request_uri:") && !strings.HasPrefix(reply.URI, "urn:ietf:params:oauth:request-uri:") ||
			len(reply.URI) > 1024 || reply.Expires <= 0 {
			return "", errNationalBrokerProof
		}
		query.Set("request_uri", reply.URI)
	} else {
		query.Set("request", string(raw))
		query.Set("response_type", "code")
		query.Set("scope", params.Get("scope"))
	}
	target.RawQuery = query.Encode()
	return target.String(), nil
}

func (u *upstreamFederationRuntime) exchange(ctx context.Context, reg *models.IdentityProvider, policy repository.NationalBrokerPolicy, code, redirect string, data *session.IDPState) (nationalBrokerClaims, map[string]any, error) {
	assertion, err := u.assertion(u.op.Token)
	if err != nil {
		return nationalBrokerClaims{}, nil, err
	}
	form := url.Values{"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {assertion}}
	verify := func(raw, access string) (nationalBrokerClaims, error) {
		msg, err := jws.Parse([]byte(raw))
		if err != nil || len(msg.Signatures()) != 1 || strings.Count(raw, ".") != 2 {
			return nationalBrokerClaims{}, errNationalBrokerProof
		}
		hdr := msg.Signatures()[0].ProtectedHeaders()
		if hdr.KeyID() == "" || !slices.Contains(u.op.IDTokenAlgs, hdr.Algorithm().String()) {
			return nationalBrokerClaims{}, errNationalBrokerProof
		}
		keys, err := u.resolver.UpstreamProtocolKeys(ctx, u.op, u.peer)
		if err != nil {
			return nationalBrokerClaims{}, err
		}
		var selected any
		for i := 0; i < keys.Len(); i++ {
			key, _ := keys.Key(i)
			if key.KeyID() != hdr.KeyID() {
				continue
			}
			if selected != nil || key.KeyUsage() == "enc" || key.Algorithm() != nil && key.Algorithm().String() != "" && key.Algorithm().String() != hdr.Algorithm().String() {
				return nationalBrokerClaims{}, errNationalBrokerProof
			}
			if err := key.Raw(&selected); err != nil {
				return nationalBrokerClaims{}, err
			}
		}
		der, err := x509.MarshalPKIXPublicKey(selected)
		if err != nil {
			return nationalBrokerClaims{}, err
		}
		policy.Algorithm = hdr.Algorithm().String()
		policy.PublicKeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
		return verifyNationalBrokerToken(raw, access, code, data.Nonce, u.proof.ClientID, policy, time.Now(), data.StartedAt, data.EnrollmentID != uuid.Nil)
	}
	resolved := *reg
	resolved.ClientID = u.proof.ClientID
	resolved.TokenURL = u.op.Token
	resolved.UserinfoURL = &u.op.UserInfo
	return exchangeVerifiedBrokerResponse(ctx, u.resolver.ProtocolHTTPClient(), &resolved, code, "", redirect, data.CodeVerifier, form, verify)
}

func (h *OIDCHandler) UpstreamRPEntityConfiguration(c echo.Context) error {
	ctx := c.Request().Context()
	org, err := h.orgs.GetBySlug(ctx, c.Param("org_slug"))
	id, idErr := uuid.Parse(c.Param("id"))
	if err != nil || idErr != nil || !org.IsActive {
		return echo.ErrNotFound
	}
	reg, err := h.brokerRegistration(ctx, org.ID, id, "oidc")
	if err != nil || !reg.IsActive {
		return echo.ErrNotFound
	}
	p, policy, err := h.federationDB().BrokerProvider(ctx, reg.OrgID, reg.ID, reg.ProviderType)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	if p == nil || !p.Enabled || policy.Federation == nil {
		return echo.ErrNotFound
	}
	entity, _, err := h.rpEntity(ctx, reg, org, policy)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	raw, err := entity.Configuration()
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	c.Response().Header().Set("Cache-Control", "no-store")
	return c.Blob(http.StatusOK, federation.ContentType, raw)
}

func (h *OIDCHandler) UpstreamRPStatus(c echo.Context) error {
	reg, err := h.adminBrokerRegistration(c)
	if err != nil {
		return err
	}
	ctx := c.Request().Context()
	p, policy, err := h.federationDB().BrokerProvider(ctx, reg.OrgID, reg.ID, reg.ProviderType)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	if p == nil || !p.Enabled || policy.Federation == nil {
		return echo.ErrNotFound
	}
	org, err := h.orgs.GetByID(ctx, reg.OrgID)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	entity, view, err := h.rpEntity(ctx, reg, org, policy)
	if err != nil {
		return echo.ErrServiceUnavailable
	}
	c.Response().Header().Set("Cache-Control", "no-store")
	result := map[string]any{"entity_id": entity.ID, "redirect_uri": entity.Redirect,
		"anchor": policy.Federation.Anchor, "authority_version": view.Version, "mode": entity.Mode}
	resolver := view.UpstreamResolver(org.Slug, org.ConformanceMode)
	op, chain, err := resolver.ResolveUpstreamOP(ctx, policy.Issuer, entity.Mode, policy.Federation.Anchor, policy.Federation.RequiredTrustMarks)
	if err != nil {
		result["configuration_status"] = "op_trust_unavailable"
		return c.JSON(http.StatusOK, result)
	}
	result["metadata"], result["chain"] = op, chain.Entities
	own, err := resolver.ResolveLocalRP(ctx, entity, chain.Anchor)
	if err != nil {
		result["configuration_status"] = "rp_admission_unavailable"
		return c.JSON(http.StatusOK, result)
	}
	result["configuration_status"] = "resolved"
	result["rp_chain"], result["expires_at"] = own.Entities, time.Unix(min(chain.ExpiresAt, own.ExpiresAt), 0)

	if entity.Mode == "explicit" {
		lease, err := h.federationDB().UpstreamFederationLease(ctx, p)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return echo.ErrServiceUnavailable
		}
		result["registration_valid"] = err == nil && lease.Expires.After(time.Now()) && lease.AuthorityVersion == view.Version && lease.Epoch == p.SecurityEpoch && lease.Digest == upstreamAdmissionDigest(op, chain, own, upstreamEffectiveScope(op, own))
		if err == nil {
			result["registration"] = lease
		}
	}
	c.Response().Header().Set("Cache-Control", "no-store")
	return c.JSON(http.StatusOK, result)
}

func (h *OIDCHandler) validateUpstreamRPPolicy(ctx context.Context, reg *models.IdentityProvider, policy repository.NationalBrokerPolicy) error {
	cfg := policy.Federation
	if cfg == nil || reg.ProviderType != "oidc" || cfg.SigningCredentialID == uuid.Nil ||
		(cfg.Mode != "automatic" && cfg.Mode != "explicit") || len(cfg.RequiredTrustMarks) > 8 || !brokerTrustCompatible(reg, policy) {
		return echo.NewHTTPError(http.StatusUnprocessableEntity, "federation requires a managed signing credential and a restrictive OIDC identity policy")
	}
	issuer, ok := brokerHTTPS(policy.Issuer)
	if !ok || issuer.RawQuery != "" {
		return echo.ErrUnprocessableEntity
	}
	if err := federation.ValidateRequiredMarks(cfg.RequiredTrustMarks); err != nil {
		return echo.ErrUnprocessableEntity
	}
	org, err := h.orgs.GetByID(ctx, reg.OrgID)
	if err != nil || !org.IsActive {
		return echo.ErrNotFound
	}
	if _, _, err = h.rpEntity(ctx, reg, org, policy); err != nil {
		return echo.NewHTTPError(http.StatusUnprocessableEntity, "check tenant signing custody, enabled federation authority, selected anchor and authority hints")
	}
	return nil
}

func upstreamEffectiveScope(op federation.UpstreamOP, own federation.UpstreamChain) string {
	scope := strings.Fields(own.Scope)
	if op.Scopes != nil {
		scope = slices.DeleteFunc(scope, func(v string) bool { return !slices.Contains(op.Scopes, v) })
	}
	return strings.Join(scope, " ")
}

func upstreamAdmissionDigest(op federation.UpstreamOP, peer, own federation.UpstreamChain, scope string) string {
	sum := sha256.Sum256([]byte(op.Digest() + "\x00" + strings.Join(peer.Entities, "\x00") + "\x01" + strings.Join(own.Entities, "\x00") + "\x01" + scope))
	return hex.EncodeToString(sum[:])
}
